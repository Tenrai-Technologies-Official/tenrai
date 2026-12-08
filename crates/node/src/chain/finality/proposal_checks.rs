use super::super::engine::{CutBuilder, CutEngineError, PreparedProposalCandidate};
use std::collections::VecDeque;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use tenrai_primitives::Hash384;
use tenrai_traidag::{FinalizedHead, ProposalEnvelope};

/// Checks waiting at most. Each holds a copy of the engine and a proposal; past this a proposal
/// waits deferred until a check ends.
const QUEUED: usize = 4;

/// A check that runs longer than this counts as hung: its thread is given up and a new one takes
/// the next checks. A replay reads a cut's state from the store and takes seconds on a slow disk;
/// its waits on other threads' work end on their own long before this.
#[cfg(not(test))]
const HUNG_AFTER: Duration = Duration::from_secs(30);
#[cfg(test)]
pub(super) const HUNG_AFTER: Duration = Duration::from_millis(300);

/// Threads given up on that still run. While one does, no other is given up: a second hang points
/// at the store rather than at one check, and more threads would only hold more engine copies.
const MAX_GIVEN_UP: usize = 1;

/// How long after a thread failed to start the next start is tried.
const START_RETRY: Duration = Duration::from_secs(5);

/// What the watchdog sees of the check threads: when each one's check began and whether it ended,
/// read without any lock the threads take.
#[derive(Default)]
pub(crate) struct ChecksHealth {
    workers: Mutex<Vec<Arc<Shared>>>,
}

impl ChecksHealth {
    /// `threads` threads whose checks began when the watchdog's clock started and still run.
    #[cfg(test)]
    pub(super) fn hung_for_test(threads: usize) -> Arc<Self> {
        let workers = (0..threads)
            .map(|_| {
                let shared = Shared::default();
                shared.busy_since.store(1, Ordering::Release);
                Arc::new(shared)
            })
            .collect();
        Arc::new(Self {
            workers: Mutex::new(workers),
        })
    }

    /// How long the checks have hung on two threads at once beyond `HUNG_AFTER`; none while a
    /// thread is idle, has ended, or has not hung that long.
    pub(crate) fn stalled_for(&self) -> Option<Duration> {
        let workers = self.workers.try_lock().ok()?;
        let busy = workers
            .iter()
            .filter(|worker| !worker.thread_ended.load(Ordering::Acquire))
            .map(|worker| worker.busy_since.load(Ordering::Acquire))
            .collect::<Vec<_>>();
        if busy.len() < 2 || busy.contains(&0) {
            return None;
        }
        let youngest = busy.into_iter().max()?;
        let hung = Duration::from_millis(super::watchdog::millis_now().saturating_sub(youngest));
        hung.checked_sub(HUNG_AFTER)
    }
}

/// How long the service waits for a check underway when it stops, before it leaves the thread.
#[cfg(not(test))]
const LONGEST_STOP_WAIT: Duration = Duration::from_secs(10);
#[cfg(test)]
const LONGEST_STOP_WAIT: Duration = Duration::from_millis(200);

/// Replays proposed cuts on a thread of their own, so the finality service never replays one
/// itself: a replay reads the cut's state node by node from the store and takes seconds on a slow
/// disk, and meanwhile the service keeps taking votes, certificates, timeouts and installs. A
/// thread whose check hangs is given up and replaced; its results count for nothing.
pub(super) struct ProposalChecks {
    done: tokio::sync::mpsc::UnboundedSender<CheckedProposal>,
    health: Arc<ChecksHealth>,
    worker: Option<Worker>,
    given_up: Vec<Worker>,
    /// The number of the newest thread; each result carries the number of the thread that ran it.
    generation: u64,
    failed_start: Option<Instant>,
    /// When the checks first hung on a thread while the one given up on hung as well.
    stalled_since: Option<Instant>,
    #[cfg(test)]
    submitted: usize,
}

/// A proposal to replay on a copy of the engine taken at `head`.
pub(super) struct Check {
    pub(super) builder: CutBuilder,
    pub(super) envelope: ProposalEnvelope,
    pub(super) head: FinalizedHead,
}

/// The replay of one proposal, bound to the head the copy was taken at and the thread that ran it.
pub(super) struct CheckedProposal {
    pub(super) envelope: ProposalEnvelope,
    pub(super) head: FinalizedHead,
    pub(super) generation: u64,
    pub(super) result: Result<PreparedProposalCandidate, CheckFailure>,
}

/// What a look at the threads found.
pub(super) enum Watched {
    Fine,
    /// A hung thread was given up; the checks it held have to be asked for again.
    MovedToNewThread,
    /// The checks hang on a second thread while the one given up on hangs too.
    Stalled,
}

pub(super) enum CheckFailure {
    /// The replay refused the proposal or could not run it yet.
    Engine(CutEngineError),
    /// A newer head was asked for before this check started, so it did not run.
    Skipped,
    /// The replay panicked; the thread goes on with the next check.
    Panicked,
}

struct Worker {
    generation: u64,
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

#[derive(Default)]
struct Shared {
    queue: Mutex<Queue>,
    wake: Condvar,
    ended: Condvar,
    /// When the check underway began, on the watchdog's clock; 0 while none runs.
    busy_since: AtomicU64,
    thread_ended: AtomicBool,
}

#[derive(Default)]
struct Queue {
    checks: VecDeque<Check>,
    /// The head of the newest check asked for; older ones are skipped.
    newest: Option<FinalizedHead>,
    closed: bool,
    /// When the check underway started.
    busy_since: Option<Instant>,
    /// Set once the thread has left its loop.
    ended: bool,
}

impl ProposalChecks {
    pub(super) fn start(done: tokio::sync::mpsc::UnboundedSender<CheckedProposal>) -> Self {
        let mut checks = Self {
            done,
            health: Arc::default(),
            worker: None,
            given_up: Vec::new(),
            generation: 0,
            failed_start: None,
            stalled_since: None,
            #[cfg(test)]
            submitted: 0,
        };
        checks.ensure_worker();
        checks
    }

    /// Starts a thread when none runs, at most once per `START_RETRY` after a failed start.
    fn ensure_worker(&mut self) -> bool {
        if self
            .worker
            .as_ref()
            .is_some_and(|worker| !worker.shared.lock().ended)
        {
            return true;
        }
        if let Some(ended) = self.worker.take() {
            ended.join();
        }
        if self
            .failed_start
            .is_some_and(|failed| failed.elapsed() < START_RETRY)
        {
            return false;
        }
        let generation = self.generation.saturating_add(1);
        let shared = Arc::new(Shared::default());
        let serving = Arc::clone(&shared);
        let done = self.done.clone();
        let thread = std::thread::Builder::new()
            .name("proposal-check".into())
            .spawn(move || {
                tenrai_platform::favor_this_thread();
                serving.serve(generation, &done);
            });
        match thread {
            Ok(thread) => {
                self.generation = generation;
                self.failed_start = None;
                self.worker = Some(Worker {
                    generation,
                    shared,
                    thread: Some(thread),
                });
                self.publish_health();
                true
            }
            Err(error) => {
                tracing::warn!(%error, "no thread for checking proposals; proposals wait until one starts");
                self.failed_start = Some(Instant::now());
                false
            }
        }
    }

    /// Whether a thread takes a check for `head` now. False while none runs or its queue holds
    /// `QUEUED` checks for that head: the proposal then waits deferred.
    pub(super) fn has_room(&mut self, head: FinalizedHead) -> bool {
        if !self.ensure_worker() {
            return false;
        }
        self.worker.as_ref().is_some_and(|worker| {
            let queue = worker.shared.lock();
            !queue.closed
                && queue
                    .checks
                    .iter()
                    .filter(|queued| queued.head == head)
                    .count()
                    < QUEUED
        })
    }

    /// Queues a check; false when no thread takes it now.
    pub(super) fn submit(&mut self, check: Check) -> bool {
        if !self.has_room(check.head) {
            return false;
        }
        let Some(worker) = &self.worker else {
            return false;
        };
        let mut queue = worker.shared.lock();
        queue.newest = Some(check.head);
        let head = check.head;
        queue.checks.retain(|queued| queued.head == head);
        queue.checks.push_back(check);
        drop(queue);
        worker.shared.wake.notify_one();
        #[cfg(test)]
        {
            self.submitted += 1;
        }
        true
    }

    /// What the watchdog reads of the threads.
    pub(super) fn health(&self) -> Arc<ChecksHealth> {
        Arc::clone(&self.health)
    }

    fn publish_health(&self) {
        let workers = self
            .given_up
            .iter()
            .chain(&self.worker)
            .map(|worker| Arc::clone(&worker.shared))
            .collect();
        *self
            .health
            .workers
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = workers;
    }

    /// Whether `generation` names the thread that takes the checks now: only its results count.
    pub(super) fn ran(&self, generation: u64) -> bool {
        self.worker
            .as_ref()
            .is_some_and(|worker| worker.generation == generation)
    }

    /// Gives up a thread whose check hangs and starts another, unless a thread given up before
    /// still runs: then no thread is added, the checks count as stalled, and the watchdog, which
    /// reads the same threads on its own, stops the node once that lasts.
    pub(super) fn watch(&mut self) -> Watched {
        let before = self.given_up.len();
        self.given_up.retain_mut(|worker| {
            let ended = worker.shared.lock().ended;
            if ended {
                worker.join_now();
            }
            !ended
        });
        if self.given_up.len() != before {
            self.publish_health();
        }
        let hung_for = self.worker.as_ref().and_then(|worker| {
            worker
                .shared
                .lock()
                .busy_since
                .map(|since| since.elapsed())
                .filter(|busy| *busy >= HUNG_AFTER)
        });
        let Some(hung_for) = hung_for else {
            self.stalled_since = None;
            return Watched::Fine;
        };
        if self.given_up.len() >= MAX_GIVEN_UP {
            if self.stalled_since.is_none() {
                self.stalled_since = Some(Instant::now());
                tracing::error!(
                    seconds = hung_for.as_secs(),
                    "proposal checks hang on a second thread while the first still hangs; \
                 proposals wait, and the node stops for a restart unless one ends"
                );
            }
            return Watched::Stalled;
        }
        let Some(worker) = self.worker.take() else {
            return Watched::Fine;
        };
        tracing::error!(
            generation = worker.generation,
            seconds = hung_for.as_secs(),
            "a proposal check hangs; its thread is given up and a new one takes the next checks"
        );
        worker.close();
        self.given_up.push(worker);
        self.ensure_worker();
        self.publish_health();
        Watched::MovedToNewThread
    }

    #[cfg(test)]
    pub(super) fn submitted(&self) -> usize {
        self.submitted
    }

    /// Threads given up on that still run.
    #[cfg(test)]
    pub(super) fn given_up(&self) -> usize {
        self.given_up.len()
    }

    /// Checks that cannot start a thread, as after every start failed.
    #[cfg(test)]
    pub(super) fn stopped(done: tokio::sync::mpsc::UnboundedSender<CheckedProposal>) -> Self {
        Self {
            done,
            health: Arc::default(),
            worker: None,
            given_up: Vec::new(),
            generation: 0,
            failed_start: Some(Instant::now()),
            stalled_since: None,
            submitted: 0,
        }
    }
}

impl Drop for ProposalChecks {
    /// Drops the waiting checks and waits a while for one underway, so nothing reads the store
    /// once the service is gone; a thread that hangs is left behind.
    fn drop(&mut self) {
        for worker in self.given_up.iter().chain(&self.worker) {
            worker.close();
        }
        if let Some(worker) = self.worker.take() {
            worker.join();
        }
    }
}

impl Worker {
    /// Takes no more checks and drops the waiting ones; the check underway ends unreported.
    fn close(&self) {
        let mut queue = self.shared.lock();
        queue.closed = true;
        queue.checks.clear();
        drop(queue);
        self.shared.wake.notify_all();
    }

    /// Waits up to `LONGEST_STOP_WAIT` for the thread to end and joins it if it did.
    fn join(mut self) {
        let queue = self.shared.lock();
        let (queue, _) = self
            .shared
            .ended
            .wait_timeout_while(queue, LONGEST_STOP_WAIT, |queue| !queue.ended)
            .unwrap_or_else(PoisonError::into_inner);
        let ended = queue.ended;
        drop(queue);
        if ended {
            self.join_now();
        }
    }

    fn join_now(&mut self) {
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The next check and whether a newer head made it stale; `None` once closed.
    fn next(&self) -> Option<(Check, bool)> {
        let mut queue = self.lock();
        queue.busy_since = None;
        self.busy_since.store(0, Ordering::Release);
        loop {
            if queue.closed {
                return None;
            }
            if let Some(check) = queue.checks.pop_front() {
                let stale = queue.newest.is_some_and(|newest| newest != check.head);
                queue.busy_since = Some(Instant::now());
                self.busy_since
                    .store(super::watchdog::millis_now(), Ordering::Release);
                return Some((check, stale));
            }
            queue = self
                .wake
                .wait(queue)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    fn serve(&self, generation: u64, done: &tokio::sync::mpsc::UnboundedSender<CheckedProposal>) {
        let _ended = Ended(self);
        while let Some((check, stale)) = self.next() {
            let Check {
                builder,
                envelope,
                head,
            } = check;
            let result = if stale {
                Err(CheckFailure::Skipped)
            } else {
                let replay = catch_unwind(AssertUnwindSafe(|| {
                    builder.build(|engine| engine.prepare_proposal_candidate(envelope.clone()))
                }));
                match replay {
                    Ok(replayed) => replayed.map_err(CheckFailure::Engine),
                    Err(_) => {
                        tracing::error!(
                            candidate = %envelope.candidate().id(),
                            "the replay of a proposed cut panicked"
                        );
                        Err(CheckFailure::Panicked)
                    }
                }
            };
            if self.lock().closed {
                break;
            }
            let checked = CheckedProposal {
                envelope,
                head,
                generation,
                result,
            };
            if done.send(checked).is_err() {
                break;
            }
        }
    }
}

/// Marks the thread as ended when it leaves its loop, also by a panic.
struct Ended<'a>(&'a Shared);

impl Drop for Ended<'_> {
    fn drop(&mut self) {
        self.0.busy_since.store(0, Ordering::Release);
        self.0.thread_ended.store(true, Ordering::Release);
        let mut queue = self.0.lock();
        queue.closed = true;
        queue.ended = true;
        queue.busy_since = None;
        drop(queue);
        self.0.ended.notify_all();
    }
}

impl CheckedProposal {
    /// The proposal's candidate and the head the check ran on.
    pub(super) fn key(&self) -> (Hash384, Hash384) {
        (self.envelope.candidate().id(), self.head.cut_id())
    }
}
