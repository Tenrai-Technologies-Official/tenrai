use crate::{
    jobs::Job,
    stats::{BlockStatus, FoundBlock, Stats},
};
use std::{
    collections::{BTreeSet, VecDeque},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};
use tenrai_mining::{
    console::Tally,
    node::{NodeClient, Submission},
};
use tenrai_primitives::Hash384;
use tenrai_traidag::WorkHeader;
use tokio::{
    sync::Notify,
    time::{Duration, sleep},
};

const COMPLETED_CANDIDATES: usize = 4_096;
const CANDIDATE_RETRY_INITIAL_MILLIS: u64 = 100;
const CANDIDATE_RETRY_MAX_DELAY: Duration = Duration::from_millis(1_600);
const CANDIDATE_RETRY_MAX_SHIFT: u32 = 4;

/// Newest blocks go to the node first; when full, the oldest gives way: it has the least window left.
struct Waiting<T> {
    items: Mutex<VecDeque<T>>,
    ready: Notify,
    capacity: usize,
}

impl<T> Waiting<T> {
    fn new(capacity: usize) -> Self {
        Self {
            items: Mutex::new(VecDeque::new()),
            ready: Notify::new(),
            capacity: capacity.max(1),
        }
    }

    /// Returns the item that gave way.
    fn push(&self, item: T) -> Option<T> {
        let mut items = self
            .items
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let evicted = (items.len() >= self.capacity)
            .then(|| items.pop_front())
            .flatten();
        items.push_back(item);
        drop(items);
        self.ready.notify_one();
        evicted
    }

    async fn pop(&self) -> T {
        loop {
            let ready = self.ready.notified();
            tokio::pin!(ready);
            ready.as_mut().enable();
            let newest = self
                .items
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .pop_back();
            if let Some(item) = newest {
                return item;
            }
            ready.await;
        }
    }
}

pub(crate) struct CandidateQueue {
    waiting: Waiting<Candidate>,
    state: Mutex<CandidateState>,
    found: Arc<Tally>,
    stats: Arc<Stats>,
}

struct Candidate {
    found: FoundBlock,
    job: Job,
    header: WorkHeader,
}

#[derive(Default)]
struct CandidateState {
    pending: BTreeSet<Hash384>,
    completed: BTreeSet<Hash384>,
    completion_order: VecDeque<Hash384>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CandidateEnqueue {
    Queued,
    Duplicate,
    Closed,
}

impl CandidateQueue {
    pub(crate) fn start(
        node: NodeClient,
        found: Arc<Tally>,
        stats: Arc<Stats>,
        registration_height: Arc<AtomicU64>,
        workers: usize,
        capacity: usize,
    ) -> Arc<Self> {
        let queue = Arc::new(Self {
            waiting: Waiting::new(capacity),
            state: Mutex::new(CandidateState::default()),
            found: Arc::clone(&found),
            stats: Arc::clone(&stats),
        });
        for _ in 0..workers {
            tokio::spawn(run_worker(
                Arc::clone(&queue),
                node.clone(),
                Arc::clone(&found),
                Arc::clone(&stats),
                Arc::clone(&registration_height),
            ));
        }
        queue
    }

    pub(crate) fn enqueue(
        &self,
        login: &str,
        address: &str,
        worker: &str,
        job: Job,
        header: WorkHeader,
    ) -> CandidateEnqueue {
        let id = header.block_id();
        let Ok(mut state) = self.state.lock() else {
            return CandidateEnqueue::Closed;
        };
        if !state.reserve(id) {
            return CandidateEnqueue::Duplicate;
        }
        drop(state);

        let candidate = Candidate {
            found: FoundBlock {
                login: login.to_owned(),
                address: address.to_owned(),
                worker: worker.to_owned(),
                id,
                height: job.anchor_height(),
            },
            job,
            header,
        };
        if let Some(evicted) = self.waiting.push(candidate) {
            let reason = "newer blocks took its place while the node was busy";
            self.stats.block(
                &evicted.found,
                BlockStatus::Rejected,
                Some(reason.to_owned()),
            );
            self.found.rejected(reason.to_owned());
            self.finish(evicted.found.id);
        }
        CandidateEnqueue::Queued
    }

    async fn next(&self) -> Candidate {
        self.waiting.pop().await
    }

    fn finish(&self, id: Hash384) {
        if let Ok(mut state) = self.state.lock() {
            state.finish(id);
        }
    }
}

impl CandidateState {
    fn reserve(&mut self, id: Hash384) -> bool {
        if self.pending.contains(&id) || self.completed.contains(&id) {
            return false;
        }
        self.pending.insert(id)
    }

    fn finish(&mut self, id: Hash384) {
        self.pending.remove(&id);
        if !self.completed.insert(id) {
            return;
        }
        self.completion_order.push_back(id);
        while self.completion_order.len() > COMPLETED_CANDIDATES {
            if let Some(expired) = self.completion_order.pop_front() {
                self.completed.remove(&expired);
            }
        }
    }
}

async fn run_worker(
    queue: Arc<CandidateQueue>,
    node: NodeClient,
    found: Arc<Tally>,
    stats: Arc<Stats>,
    registration_height: Arc<AtomicU64>,
) {
    loop {
        let candidate = queue.next().await;
        let block = &candidate.found;
        let answer = submit(
            &node,
            &candidate.header,
            candidate.job.body(),
            candidate.job.registration_window_end(),
            &registration_height,
        )
        .await;
        tracing::debug!(
            "block {} at height {} from {}: {answer:?}",
            &block.id.to_hex()[..16],
            block.height,
            block.worker
        );
        match answer {
            // A duplicate acknowledges a retry of the same queued candidate.
            CandidateSubmission::Submitted(Submission::Accepted | Submission::Known) => {
                stats.block(block, BlockStatus::Accepted, None);
                found.accepted(true, Some(block.height));
            }
            CandidateSubmission::Submitted(Submission::Stale(reason)) => {
                stats.block(block, BlockStatus::Stale, Some(reason));
                found.stale();
            }
            CandidateSubmission::Expired => {
                let reason = "the registration window closed while the node was busy";
                stats.block(block, BlockStatus::Stale, Some(reason.to_owned()));
                found.stale();
            }
            CandidateSubmission::Submitted(Submission::Rejected(reason)) => {
                stats.block(block, BlockStatus::Rejected, Some(reason.clone()));
                found.rejected(reason);
            }
        };
        queue.finish(block.id);
    }
}

#[derive(Debug)]
enum CandidateSubmission {
    Submitted(Submission),
    Expired,
}

enum SubmissionDecision {
    Terminal(Submission),
    Retry(tenrai_mining::node::NodeError),
}

struct CandidateRetry {
    registration_window_end: u64,
    failures: u32,
}

enum RetryDecision {
    Retry { attempt: u32, delay: Duration },
    Expired,
}

impl CandidateRetry {
    const fn new(registration_window_end: u64) -> Self {
        Self {
            registration_window_end,
            failures: 0,
        }
    }

    const fn registration_window_open(&self, registration_height: u64) -> bool {
        registration_height <= self.registration_window_end
    }

    fn after_failure(&mut self, registration_height: u64) -> RetryDecision {
        if !self.registration_window_open(registration_height) {
            return RetryDecision::Expired;
        }
        self.failures = self.failures.saturating_add(1);
        RetryDecision::Retry {
            attempt: self.failures,
            delay: candidate_retry_delay(self.failures),
        }
    }
}

fn submission_decision(
    answer: Result<Submission, tenrai_mining::node::NodeError>,
) -> SubmissionDecision {
    match answer {
        Ok(answer) => SubmissionDecision::Terminal(answer),
        Err(error) => SubmissionDecision::Retry(error),
    }
}

async fn submit(
    node: &NodeClient,
    header: &WorkHeader,
    body: &tenrai_traidag::WorkBody,
    registration_window_end: u64,
    registration_height: &AtomicU64,
) -> CandidateSubmission {
    // Keep the candidate's queue reservation during retries.
    let mut retry = CandidateRetry::new(registration_window_end);
    loop {
        if !retry.registration_window_open(registration_height.load(Ordering::Acquire)) {
            return CandidateSubmission::Expired;
        }
        match submission_decision(node.submit(header, body).await) {
            SubmissionDecision::Terminal(answer) => return CandidateSubmission::Submitted(answer),
            SubmissionDecision::Retry(error) => {
                match retry.after_failure(registration_height.load(Ordering::Acquire)) {
                    RetryDecision::Retry { attempt, delay } => {
                        tracing::debug!(
                            "candidate submission retry {attempt} in {}ms: {error}",
                            delay.as_millis()
                        );
                        sleep(delay).await;
                    }
                    RetryDecision::Expired => return CandidateSubmission::Expired,
                }
            }
        }
    }
}

fn candidate_retry_delay(attempt: u32) -> Duration {
    let shift = attempt.saturating_sub(1).min(CANDIDATE_RETRY_MAX_SHIFT);
    Duration::from_millis(CANDIDATE_RETRY_INITIAL_MILLIS * (1_u64 << shift))
        .min(CANDIDATE_RETRY_MAX_DELAY)
}

#[cfg(test)]
#[path = "tests/candidates.rs"]
mod tests;
