use crate::jobs::{Job, SharedTenQContext};
use anyhow::{Context, Result};
use std::{
    collections::VecDeque,
    sync::{
        Arc, RwLock as StdRwLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tenrai_mining::{
    MiningTemplate, TenQContext, TenQMode,
    node::{NodeChain, NodeClient, NodeError, NodeOutage, Outage, waited, watch_cuts},
};
use tenrai_primitives::{
    Address,
    params::mining::{NODE_PATIENCE, WAIT_REMINDER},
};
use tenrai_traidag::{Network, RewardLock, consensus_profile::canonical::operating_work};
use tokio::{
    sync::{OwnedSemaphorePermit, RwLock, Semaphore, mpsc, oneshot, watch},
    time::{Instant as TokioInstant, MissedTickBehavior, interval, timeout_at},
};

const TEMPLATE_QUEUE_CAPACITY: usize = 256;
const TEMPLATE_REPLY_TIMEOUT: Duration = Duration::from_secs(20);
const HEIGHT_REFRESH: Duration = Duration::from_secs(5);
/// After a failed template request the node is asked again this much later, not at the work rate.
const NODE_RETRY: Duration = Duration::from_secs(1);

pub(crate) struct TemplateSource {
    pub(crate) node: NodeClient,
    pub(crate) chain: NodeChain,
    pub(crate) tenq_mode: TenQMode,
    pub(crate) tenq_prefetch: bool,
}

/// Bounded, rate-limited source of distinct node template leases.
pub(crate) struct TemplateAllocator {
    requests: mpsc::Sender<TemplateRequest>,
    request_slots: Arc<Semaphore>,
    latest: Arc<RwLock<Option<Job>>>,
    filler: Filler,
    registration_height: Arc<AtomicU64>,
    status: watch::Receiver<AllocatorStatus>,
}

struct TemplateRequest {
    reply: oneshot::Sender<std::result::Result<Job, String>>,
    _slot: OwnedSemaphorePermit,
}

/// A queued template request; the session keeps serving its miner while it waits.
pub(crate) struct WorkRequest {
    response: oneshot::Receiver<std::result::Result<Job, String>>,
    deadline: TokioInstant,
}

#[derive(Clone, Debug)]
pub(crate) enum AllocatorStatus {
    Running,
    Stopped(String),
}

impl TemplateAllocator {
    pub(crate) fn start(source: TemplateSource) -> Result<Arc<Self>> {
        let threads = std::thread::available_parallelism().map_or(1, |count| count.get());
        let hasher = TenQContext::new(
            source.chain.consensus_network(),
            source.chain.chain_id,
            source.tenq_mode,
        )?
        .with_build_threads(threads)
        .with_prefetch(source.tenq_prefetch);
        // The source body is shared; each session binds its own payout before mining.
        let template_payout = Address::new(RewardLock::key_mldsa65([0; 40])?);
        let latest = Arc::new(RwLock::new(None));
        let filler = Filler::default();
        let registration_height = Arc::new(AtomicU64::new(source.chain.height.saturating_add(1)));
        let (sender, receiver) = mpsc::channel(TEMPLATE_QUEUE_CAPACITY);
        let (status_sender, status) = watch::channel(AllocatorStatus::Running);
        let allocator = Arc::new(Self {
            requests: sender,
            request_slots: Arc::new(Semaphore::new(TEMPLATE_QUEUE_CAPACITY)),
            latest: Arc::clone(&latest),
            filler: Arc::clone(&filler),
            registration_height: Arc::clone(&registration_height),
            status,
        });
        start_height_tracker(source.node.clone(), Arc::clone(&registration_height));
        let worker = tokio::spawn(run(
            source,
            template_payout,
            Arc::new(StdRwLock::new(hasher)),
            receiver,
            latest,
            filler,
            registration_height,
        ));
        tokio::spawn(async move {
            let reason = match worker.await {
                Ok(Ok(())) => "the template request channel closed".to_owned(),
                Ok(Err(error)) => format!("{error:#}"),
                Err(error) => format!("the template task failed: {error}"),
            };
            tracing::error!("template allocator stopped: {reason}");
            let _ = status_sender.send(AllocatorStatus::Stopped(reason));
        });
        Ok(allocator)
    }

    pub(crate) fn request(&self) -> Result<WorkRequest> {
        if let AllocatorStatus::Stopped(reason) = &*self.status.borrow() {
            anyhow::bail!("the template allocator stopped: {reason}");
        }
        let slot = Arc::clone(&self.request_slots)
            .try_acquire_owned()
            .map_err(|_| anyhow::anyhow!("the template allocator is busy"))?;
        let (reply, response) = oneshot::channel();
        self.requests
            .try_send(TemplateRequest { reply, _slot: slot })
            .map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => {
                    anyhow::anyhow!("the template allocator is busy")
                }
                mpsc::error::TrySendError::Closed(_) => {
                    anyhow::anyhow!("the template allocator stopped")
                }
            })?;
        Ok(WorkRequest {
            response,
            deadline: TokioInstant::now() + TEMPLATE_REPLY_TIMEOUT,
        })
    }

    pub(crate) fn latest(&self) -> Arc<RwLock<Option<Job>>> {
        Arc::clone(&self.latest)
    }

    /// An empty template any number of blocks may share, for a session whose body is spent.
    pub(crate) fn filler(&self) -> Option<Job> {
        self.filler.read().ok()?.clone()
    }

    pub(crate) fn registration_height(&self) -> u64 {
        self.registration_height.load(Ordering::Acquire)
    }

    /// Shares the monotonic consensus registration height with bounded consumers.
    pub(crate) fn registration_height_source(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.registration_height)
    }

    pub(crate) fn status(&self) -> watch::Receiver<AllocatorStatus> {
        self.status.clone()
    }
}

async fn run(
    source: TemplateSource,
    template_payout: Address,
    hasher: SharedTenQContext,
    mut requests: mpsc::Receiver<TemplateRequest>,
    latest: Arc<RwLock<Option<Job>>>,
    filler: Filler,
    registration_height: Arc<AtomicU64>,
) -> Result<()> {
    let period = allocation_interval(source.chain.consensus_network());
    let mut ticker = interval(period);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut pending = VecDeque::new();
    let mut outage = NodeOutage::new(NODE_PATIENCE, WAIT_REMINDER);
    let mut retry_at: Option<TokioInstant> = None;

    loop {
        tokio::select! {
            request = requests.recv() => match request {
                Some(request) => {
                    discard_cancelled_requests(&mut pending);
                    if !request.reply.is_closed() {
                        pending.push_back(request);
                    }
                }
                None => return Ok(()),
            },
            _ = ticker.tick(), if !pending.is_empty() => {
                let Some(request) = next_ready_request(&mut pending, retry_at) else {
                    continue;
                };
                let response =
                    issue_template(&source, &template_payout, Arc::clone(&hasher), false).await;
                match response {
                    Ok(job) => {
                        retry_at = None;
                        if let Some(failed) = outage.recovered() {
                            tracing::info!("miners get new work again after {}", waited(failed));
                        }
                        registration_height.fetch_max(job.registration_height(), Ordering::AcqRel);
                        *latest.write().await = Some(job.clone());
                        let _ = request.reply.send(Ok(job.clone()));
                        refill(&source, &template_payout, &hasher, &filler, &job).await;
                    }
                    Err(error) => {
                        retry_at = Some(TokioInstant::now() + NODE_RETRY);
                        if failed(&source.node, &mut outage, &error).await {
                            *latest.write().await = None;
                        }
                        let _ = request.reply.send(Err(format!("{error:#}")));
                    }
                }
            }
        }
    }
}

/// Miners keep their jobs through a brief failure. A longer one is logged once, then at most once
/// a minute; returns true when new work stops now.
async fn failed(node: &NodeClient, outage: &mut NodeOutage, error: &anyhow::Error) -> bool {
    match outage.failed() {
        Outage::Brief | Outage::Quiet => {
            tracing::debug!("no template from the node: {error:#}");
            false
        }
        Outage::Paused => {
            tracing::warn!("no new work for miners: {}", why(node, error).await);
            true
        }
        Outage::Lasting(failed) => {
            tracing::info!(
                "still no new work for miners after {}: {}",
                waited(failed),
                why(node, error).await
            );
            false
        }
    }
}

async fn why(node: &NodeClient, error: &anyhow::Error) -> String {
    match error.downcast_ref::<NodeError>() {
        Some(error) => node.why_waiting(error).await,
        None => format!("{error:#}"),
    }
}

impl WorkRequest {
    pub(crate) fn try_ready(&mut self) -> Option<std::result::Result<Job, String>> {
        if TokioInstant::now() >= self.deadline {
            return None;
        }
        self.response.try_recv().ok()
    }

    pub(crate) async fn wait(&mut self) -> std::result::Result<Job, String> {
        match timeout_at(self.deadline, &mut self.response).await {
            Ok(Ok(job)) => job,
            Ok(Err(_)) => Err("the template allocator stopped".to_owned()),
            Err(_) => Err("the template allocator timed out".to_owned()),
        }
    }
}

fn next_live_request(pending: &mut VecDeque<TemplateRequest>) -> Option<TemplateRequest> {
    while let Some(request) = pending.pop_front() {
        if !request.reply.is_closed() {
            return Some(request);
        }
    }
    None
}

/// Releases abandoned requests even when a node outage delays the next attempt.
fn next_ready_request(
    pending: &mut VecDeque<TemplateRequest>,
    retry_at: Option<TokioInstant>,
) -> Option<TemplateRequest> {
    discard_cancelled_requests(pending);
    if retry_at.is_some_and(|at| TokioInstant::now() < at) {
        return None;
    }
    next_live_request(pending)
}

fn discard_cancelled_requests(pending: &mut VecDeque<TemplateRequest>) {
    pending.retain(|request| !request.reply.is_closed());
}

type Filler = Arc<StdRwLock<Option<Job>>>;

/// While the mempool fills templates, an empty one is kept beside them, renewed when work moves on.
async fn refill(
    source: &TemplateSource,
    template_payout: &Address,
    hasher: &SharedTenQContext,
    filler: &Filler,
    served: &Job,
) {
    let next = if served.body().transactions().is_empty() {
        served.clone()
    } else {
        let current = filler.read().ok().and_then(|held| {
            held.as_ref()
                .map(|job| job.registration_height() >= served.registration_height())
        });
        if current == Some(true) {
            return;
        }
        match issue_template(source, template_payout, Arc::clone(hasher), true).await {
            Ok(job) => job,
            Err(error) => {
                tracing::debug!("no empty template: {error:#}");
                return;
            }
        }
    };
    if let Ok(mut held) = filler.write() {
        *held = Some(next);
    }
}

async fn issue_template(
    source: &TemplateSource,
    template_payout: &Address,
    hasher: SharedTenQContext,
    empty: bool,
) -> Result<Job> {
    let template = if empty {
        source
            .node
            .empty_mining_template(&source.chain, template_payout, "")
            .await?
    } else {
        source
            .node
            .mining_template(&source.chain, template_payout, "")
            .await?
    };
    let network = source.chain.network.as_str();
    tokio::task::spawn_blocking(move || prepare_job(hasher, template, network))
        .await
        .context("the TenQ template worker stopped")?
}

fn prepare_job(
    hasher: SharedTenQContext,
    template: MiningTemplate,
    network: &'static str,
) -> Result<Job> {
    let mut context = hasher
        .write()
        .map_err(|_| anyhow::anyhow!("the TenQ template worker is unavailable"))?;
    context.prepare_template(&template)?;
    drop(context);
    Ok(Job::new(template, hasher, network))
}

fn start_height_tracker(node: NodeClient, height: Arc<AtomicU64>) {
    let (updates, mut refreshes) = mpsc::channel(1);
    tokio::spawn(watch_cuts(node.url().clone(), updates));
    tokio::spawn(async move {
        let mut fallback = interval(HEIGHT_REFRESH);
        fallback.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                refresh = refreshes.recv() => {
                    if refresh.is_none() {
                        return;
                    }
                }
                _ = fallback.tick() => {}
            }
            match node.info().await {
                Ok(info) => {
                    height.fetch_max(info.finalized.height.saturating_add(1), Ordering::AcqRel);
                }
                Err(error) => tracing::debug!("cannot refresh mining height: {error}"),
            }
        }
    });
}

fn allocation_interval(network: Network) -> Duration {
    let rate = work_blocks_per_second(network);
    Duration::from_nanos(1_000_000_000_u64 / u64::from(rate.max(1)))
}

fn work_blocks_per_second(network: Network) -> u32 {
    operating_work(network).rate().work_blocks_per_second()
}

#[cfg(test)]
#[path = "tests/templates.rs"]
mod tests;
