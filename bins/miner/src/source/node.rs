use super::{build_threads, prepare, retire_epoch, short};
use crate::{
    cli::NodeSettings,
    job::{Job, SolutionReceiver, Work},
    stats::{Outcome, Stats},
};
use anyhow::{Context, Result};
use std::{
    collections::VecDeque,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tenrai_mining::{
    MiningTemplate, TenQContext, TenQMode, epoch_for_height,
    node::{NodeClient, NodeError, Submission, TemplateFeed},
    stratum::difficulty_of,
};
use tenrai_primitives::{Address, Hash384, params::mining::WAIT_REMINDER};
use tenrai_traidag::WorkHeader;
use tokio::sync::{Semaphore, mpsc};

const SUBMIT_RETRIES: u32 = 3;
const SUBMIT_RETRY_DELAY: Duration = Duration::from_millis(250);
/// Blocks on their way to the node at once; templates keep arriving meanwhile.
const SUBMISSIONS_IN_FLIGHT: usize = 8;
/// Blocks waiting for a submission slot; past this a stalled node makes the miner drop finds.
const SUBMISSIONS_WAITING: usize = 64;
/// Templates whose late finds are still submitted.
const RECENT_TEMPLATES: usize = 8;

struct Submitted {
    device: usize,
    block: String,
    height: u64,
    answer: Result<Submission, NodeError>,
}

pub(crate) async fn run(
    settings: &NodeSettings,
    (tenq_mode, tenq_prefetch): (TenQMode, bool),
    work: &Work,
    found: &mut SolutionReceiver,
    stats: &Stats,
    once: bool,
) -> Result<()> {
    let node = NodeClient::new(&settings.url)?;
    stats.link(|link| {
        link.mode = "node";
        link.url = Some(node.url().to_string());
        link.address = Some(settings.mining_address.clone());
        link.verification_words = tenrai_mining::verification_words(&settings.mining_address);
    });
    let chain = node.wait_for_chain(settings.chain_id).await?;
    let payout =
        Address::parse_for_network(&settings.mining_address, chain.network.address_network())
            .context("the mining address does not belong to the node's network")?;
    tracing::info!(
        "node {} serves the {} chain {} at height {}",
        node.url(),
        chain.network,
        chain.chain_id,
        chain.height
    );
    stats.link(|link| link.network = Some(chain.network.to_string()));
    let mut tenq = TenQContext::new(chain.consensus_network(), chain.chain_id, tenq_mode)?
        .with_build_threads(build_threads())
        .with_prefetch(tenq_prefetch);
    let mut feed = TemplateFeed::new(node.clone(), chain, payout, settings.tag.clone());
    let carried = feed.carried();
    let (events, mut templates) = mpsc::channel(4);
    tokio::spawn(async move { while events.send(feed.next().await).await.is_ok() {} });
    let mut recent: VecDeque<(u64, MiningTemplate)> = VecDeque::new();
    let mut spent: VecDeque<Hash384> = VecDeque::new();
    let in_flight = Arc::new(Semaphore::new(SUBMISSIONS_IN_FLIGHT));
    let waiting = Arc::new(AtomicUsize::new(0));
    let mut found_at: Option<Instant> = None;
    let mut dropped = Dropped::default();
    let (submitted, mut answers) = mpsc::channel::<Submitted>(SUBMISSIONS_IN_FLIGHT);
    loop {
        tokio::select! {
            Some(event) = templates.recv() => {
                let Some(template) = event else {
                    retire_epoch(work).await;
                    recent.clear();
                    stats.link(|link| link.disconnect());
                    continue;
                };
                let epoch = epoch_for_height(template.registration_height())?;
                if tenq.epoch() != Some(epoch) {
                    retire_epoch(work).await;
                }
                tenq = prepare(tenq, template.registration_height()).await?;
                let mut job = Job::new(
                    template.job_id().to_hex(),
                    template.header().pow_preimage(),
                    None,
                    template.target(),
                    Vec::new(),
                    tenq.clone(),
                );
                job.single_block = !template.body().transactions().is_empty();
                stats.link(|link| {
                    if !link.connected {
                        link.connect(node.url().as_str());
                    }
                    link.height = Some(template.registration_height() - 1);
                    link.epoch = Some(epoch);
                    link.light = tenq.dataset().is_none();
                    link.network_difficulty = Some(difficulty_of(&template.target()).as_f64());
                });
                recent.push_back((work.publish(Some(job)), template));
                if let Some(found) = found_at.take() {
                    tracing::debug!("new job {} ms after the last find", found.elapsed().as_millis());
                }
                if recent.len() > RECENT_TEMPLATES {
                    recent.pop_front();
                }
            }
            Some(solution) = found.recv() => {
                let Some((_, template)) = recent.iter().find(|(serial, _)| *serial == solution.serial) else {
                    continue;
                };
                // Refresh the template after a solution so it can pick up newer transactions.
                if template.body().transactions().is_empty() {
                    if work.is_current_serial(solution.serial) {
                        work.publish(None);
                        found_at = Some(Instant::now());
                        carried.mark_empty(template.job_id());
                    }
                } else {
                    let job = template.job_id();
                    if spent.contains(&job) {
                        tracing::debug!("another block of job {} would repeat its transactions", short(&job.to_hex()));
                        stats.record(solution.device, true, Outcome::Stale);
                        continue;
                    }
                    spent.push_back(job);
                    if spent.len() > RECENT_TEMPLATES {
                        spent.pop_front();
                    }
                    // Stop this job after its first block to avoid repeating transactions.
                    if work.is_current_serial(solution.serial) {
                        work.publish(None);
                    }
                    found_at = Some(Instant::now());
                    tracing::debug!("block of job {} found, its transactions are spent", short(&job.to_hex()));
                    carried.mark(job);
                }
                let header = template.candidate_header(solution.nonce);
                let block = short(&header.block_id().to_hex()).to_string();
                let height = template.registration_height() - 1;
                if waiting.fetch_add(1, Ordering::AcqRel) >= SUBMISSIONS_WAITING {
                    waiting.fetch_sub(1, Ordering::AcqRel);
                    dropped.note(&block);
                    stats.record(solution.device, true, Outcome::Stale);
                    continue;
                }
                let (node, template, submitted) = (node.clone(), template.clone(), submitted.clone());
                let (in_flight, waiting) = (Arc::clone(&in_flight), Arc::clone(&waiting));
                tokio::spawn(async move {
                    let permit = in_flight.acquire_owned().await;
                    let answer = submit(&node, &header, &template).await;
                    drop(permit);
                    waiting.fetch_sub(1, Ordering::AcqRel);
                    let device = solution.device;
                    let _ = submitted.send(Submitted { device, block, height, answer }).await;
                });
            }
            Some(Submitted { device, block, height, answer }) = answers.recv() => {
                let outcome = match answer {
                    Ok(Submission::Accepted) => {
                        tracing::debug!("block {block} accepted at height {height}");
                        Outcome::Accepted { block: true, height: Some(height) }
                    }
                    // A duplicate acknowledges an earlier submission whose reply was lost.
                    Ok(Submission::Known) => {
                        tracing::debug!("block {block} at height {height} was taken before its answer was lost");
                        Outcome::Accepted { block: true, height: Some(height) }
                    }
                    Ok(Submission::Stale(reason)) => {
                        tracing::debug!("block {block} at height {height} came too late: {reason}");
                        Outcome::Stale
                    }
                    Ok(Submission::Rejected(reason)) => Outcome::Rejected(reason),
                    Err(error @ (NodeError::Transport(_) | NodeError::ResponseJson(_) | NodeError::ResponseTooLarge(_) | NodeError::Busy)) => {
                        tracing::debug!("block {block} at height {height} not submitted: {error}");
                        Outcome::Lost
                    }
                    Err(error) => Outcome::Rejected(format!("not submitted: {error}")),
                };
                let accepted = matches!(outcome, Outcome::Accepted { .. });
                stats.record(device, true, outcome);
                if accepted && once {
                    return Ok(());
                }
            }
        }
    }
}

/// Blocks dropped because the node takes none; said once, then at most once a minute with the count.
#[derive(Default)]
struct Dropped {
    count: u64,
    said: Option<Instant>,
}

impl Dropped {
    fn note(&mut self, block: &str) {
        self.count += 1;
        if self.said.is_some_and(|at| at.elapsed() < WAIT_REMINDER) {
            tracing::debug!(
                "block {block} dropped: {SUBMISSIONS_WAITING} blocks already wait for the node"
            );
            return;
        }
        let blocks = if self.count == 1 { "block" } else { "blocks" };
        tracing::warn!(
            "{} {blocks} dropped: {SUBMISSIONS_WAITING} blocks already wait for the node",
            self.count
        );
        self.count = 0;
        self.said = Some(Instant::now());
    }
}

/// Sends the block again when the node could not be reached; its answers stay final.
async fn submit(
    node: &NodeClient,
    header: &WorkHeader,
    template: &MiningTemplate,
) -> Result<Submission, NodeError> {
    let mut attempt = 0;
    loop {
        match node.submit(header, template.body()).await {
            Err(
                error @ (NodeError::Transport(_)
                | NodeError::ResponseJson(_)
                | NodeError::ResponseTooLarge(_)
                | NodeError::Busy),
            ) if attempt < SUBMIT_RETRIES => {
                attempt += 1;
                tracing::debug!("block submission failed ({error}), trying again");
                tokio::time::sleep(SUBMIT_RETRY_DELAY).await;
            }
            answer => return answer,
        }
    }
}
