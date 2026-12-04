use super::{NodeChain, NodeClient, NodeError, NodeOutage, Outage, waited, watch_cuts};
use crate::{
    MiningTemplate,
    stratum::{difficulty_of, format_difficulty},
};
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tenrai_primitives::{
    Address, Hash384,
    params::{
        mining::{NODE_PATIENCE, WAIT_REMINDER},
        node::TEMPLATE_LEASE_TTL,
    },
};
use tokio::{
    sync::{Notify, mpsc},
    time::{self, Interval, MissedTickBehavior, interval_at},
};

const FALLBACK_REFRESH: Duration = Duration::from_secs(1);

/// Delivers templates when a cut finalizes or a worker finds a block.
/// Yields `None` when the node pauses mining, then resumes with a fresh template.
pub struct TemplateFeed {
    node: NodeClient,
    chain: NodeChain,
    payout: Address,
    tag: String,
    cuts: mpsc::Receiver<()>,
    fallback: Interval,
    latest: Option<MiningTemplate>,
    taken_at: Option<Instant>,
    carried: Carried,
    outage: NodeOutage,
    mined: bool,
    not_before: Option<Instant>,
}

/// The last job on which the miner found a block.
#[derive(Clone, Default)]
pub struct Carried {
    last: Arc<Mutex<CarriedJobs>>,
    found: Arc<Notify>,
}

#[derive(Default)]
struct CarriedJobs {
    transactions: Option<Hash384>,
    empty: Option<Hash384>,
}

impl Carried {
    pub fn mark(&self, job: Hash384) {
        if let Ok(mut last) = self.last.lock() {
            last.transactions = Some(job);
        }
        self.found.notify_one();
    }

    pub fn mark_empty(&self, job: Hash384) {
        if let Ok(mut last) = self.last.lock() {
            last.empty = Some(job);
        }
        self.found.notify_one();
    }

    /// Asks for new work at once without marking a job: a block found on a template without
    /// transactions carries nothing that later work must leave out.
    pub fn refresh(&self) {
        self.found.notify_one();
    }

    fn contains(&self, job: Hash384) -> bool {
        self.last
            .lock()
            .is_ok_and(|last| last.transactions == Some(job) || last.empty == Some(job))
    }
}

impl TemplateFeed {
    pub fn new(node: NodeClient, chain: NodeChain, payout: Address, tag: String) -> Self {
        let (refreshes, cuts) = mpsc::channel(1);
        tokio::spawn(watch_cuts(node.url().clone(), refreshes));
        // A plain interval ticks at once, which would fetch a second template right after the first.
        let mut fallback = interval_at(time::Instant::now() + FALLBACK_REFRESH, FALLBACK_REFRESH);
        fallback.set_missed_tick_behavior(MissedTickBehavior::Skip);
        Self {
            node,
            chain,
            payout,
            tag,
            cuts,
            fallback,
            latest: None,
            taken_at: None,
            carried: Carried::default(),
            outage: NodeOutage::new(NODE_PATIENCE, WAIT_REMINDER),
            mined: false,
            not_before: None,
        }
    }

    /// Shared record of jobs that produced a block.
    pub fn carried(&self) -> Carried {
        self.carried.clone()
    }

    pub async fn next(&mut self) -> Option<MiningTemplate> {
        loop {
            // Refresh on a finalized cut, timer tick or block find.
            // A find also retires an empty template.
            tokio::select! {
                _ = self.cuts.recv() => {}
                _ = self.fallback.tick() => {}
                () = self.carried.found.notified() => {}
            }
            if self.holds_transactions() || self.not_before.is_some_and(|at| Instant::now() < at) {
                continue;
            }
            let asked = Instant::now();
            let template = match self.fetch_work().await {
                Ok(template) => {
                    tracing::debug!("the node answered in {} ms", asked.elapsed().as_millis());
                    template
                }
                Err(NodeError::Throttled(wait)) => {
                    tracing::debug!("the node asks for {} ms before new work", wait.as_millis());
                    self.not_before = Some(Instant::now() + wait);
                    continue;
                }
                Err(error) => {
                    if self.failed(&error).await {
                        return None;
                    }
                    continue;
                }
            };
            if let Some(failed) = self.outage.recovered() {
                let mining = if self.mined { "resumes" } else { "starts" };
                tracing::info!(
                    "the node is ready after {}; mining {mining}",
                    waited(failed)
                );
            }
            if !self.is_new_work(&template) {
                continue;
            }
            let height = template.registration_height() - 1;
            let difficulty = format_difficulty(&difficulty_of(&template.target()));
            if self.latest.is_none() {
                tracing::info!(
                    "work available at height {height}, network difficulty {difficulty}"
                );
            } else {
                tracing::debug!("new work at height {height}, network difficulty {difficulty}");
            }
            self.mined = true;
            self.latest = Some(template.clone());
            self.taken_at = Some(Instant::now());
            return Some(template);
        }
    }

    async fn fetch_work(&self) -> Result<MiningTemplate, NodeError> {
        let template = self
            .node
            .mining_template(&self.chain, &self.payout, &self.tag)
            .await?;
        if !self.spent_again(&template) {
            return Ok(template);
        }
        let next = self
            .node
            .mining_template(&self.chain, &self.payout, &self.tag)
            .await?;
        if self.spent_again(&next) {
            return Ok(self.empty_or(next).await);
        }
        Ok(next)
    }

    fn spent_again(&self, template: &MiningTemplate) -> bool {
        !template.body().transactions().is_empty()
            && self.latest.as_ref().is_some_and(|latest| {
                latest.same_work(template) && self.carried.contains(latest.job_id())
            })
    }

    fn is_new_work(&self, template: &MiningTemplate) -> bool {
        self.latest.as_ref().is_none_or(|latest| {
            !latest.same_work(template)
                || (latest.body().transactions().is_empty()
                    && self.carried.contains(latest.job_id())
                    && latest.header().extranonce() != template.header().extranonce())
        })
    }

    async fn empty_or(&self, spent: MiningTemplate) -> MiningTemplate {
        match self
            .node
            .empty_mining_template(&self.chain, &self.payout, &self.tag)
            .await
        {
            Ok(empty) => empty,
            Err(error) => {
                tracing::debug!("no empty template from the node: {error}");
                spent
            }
        }
    }

    /// Keep a template until its transactions are carried in a block or its lease expires.
    fn holds_transactions(&self) -> bool {
        self.latest.as_ref().is_some_and(|latest| {
            !latest.body().transactions().is_empty() && !self.carried.contains(latest.job_id())
        }) && self
            .taken_at
            .is_some_and(|taken| taken.elapsed() < TEMPLATE_LEASE_TTL)
    }

    /// Keeps the current job through a brief failure; returns true when mining pauses now.
    async fn failed(&mut self, error: &NodeError) -> bool {
        match self.outage.failed() {
            Outage::Brief | Outage::Quiet => {
                tracing::debug!("no template from the node: {error}");
                false
            }
            Outage::Paused => {
                let why = self.node.why_waiting(error).await;
                if self.latest.take().is_some() {
                    tracing::warn!("mining paused until the node is ready: {why}");
                } else {
                    tracing::warn!("waiting for the node before mining: {why}");
                }
                true
            }
            Outage::Lasting(failed) => {
                let why = self.node.why_waiting(error).await;
                tracing::info!("still waiting for the node after {}: {why}", waited(failed));
                false
            }
        }
    }
}

#[cfg(test)]
#[path = "tests/feed.rs"]
mod tests;
