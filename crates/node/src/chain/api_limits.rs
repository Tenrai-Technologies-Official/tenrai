use serde::Deserialize;
use std::{sync::Arc, time::Duration};
use tenrai_primitives::params::node as params;
use thiserror::Error;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub(crate) const LANE_WAIT: Duration = Duration::from_secs(2);

/// Local resource budgets for HTTP work.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RpcLimits {
    #[serde(default = "default_status_slots")]
    pub status_slots: usize,
    #[serde(default = "default_state_query_slots")]
    pub state_query_slots: usize,
    #[serde(default = "default_proof_query_slots")]
    pub proof_query_slots: usize,
    #[serde(default = "default_stake_query_slots")]
    pub stake_query_slots: usize,
    #[serde(default = "default_submit_slots")]
    pub submit_slots: usize,
    #[serde(default = "default_mining_slots")]
    pub mining_slots: usize,
    #[serde(default = "default_mining_template_slots")]
    pub mining_template_slots: usize,
    #[serde(default = "default_event_stream_slots")]
    pub event_stream_slots: usize,
    #[serde(default = "default_event_replay_slots")]
    pub event_replay_slots: usize,
    #[serde(default = "default_transaction_status_stream_slots")]
    pub transaction_status_stream_slots: usize,
    #[serde(default = "default_per_ip_requests_per_second")]
    pub per_ip_requests_per_second: u32,
    #[serde(default = "default_private_rate")]
    pub per_ip_private_submissions_per_second: u32,
    #[serde(default = "default_per_ip_request_burst")]
    pub per_ip_request_burst: u32,
    #[serde(default = "default_per_ip_bucket_entries")]
    pub per_ip_bucket_entries: usize,
    #[serde(default = "default_per_ip_stream_slots")]
    pub per_ip_stream_slots: usize,
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
    #[serde(default = "default_per_ip_connections")]
    pub per_ip_connections: usize,
    #[serde(default = "default_worker_threads")]
    pub worker_threads: usize,
    #[serde(default = "default_blocking_threads")]
    pub blocking_threads: usize,
}

impl Default for RpcLimits {
    fn default() -> Self {
        Self {
            status_slots: default_status_slots(),
            state_query_slots: default_state_query_slots(),
            proof_query_slots: default_proof_query_slots(),
            stake_query_slots: default_stake_query_slots(),
            submit_slots: default_submit_slots(),
            mining_slots: default_mining_slots(),
            mining_template_slots: default_mining_template_slots(),
            event_stream_slots: default_event_stream_slots(),
            event_replay_slots: default_event_replay_slots(),
            transaction_status_stream_slots: default_transaction_status_stream_slots(),
            per_ip_requests_per_second: default_per_ip_requests_per_second(),
            per_ip_private_submissions_per_second: default_private_rate(),
            per_ip_request_burst: default_per_ip_request_burst(),
            per_ip_bucket_entries: default_per_ip_bucket_entries(),
            per_ip_stream_slots: default_per_ip_stream_slots(),
            max_connections: default_max_connections(),
            per_ip_connections: default_per_ip_connections(),
            worker_threads: default_worker_threads(),
            blocking_threads: default_blocking_threads(),
        }
    }
}

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum RpcLimitsError {
    #[error("RPC lane capacity must be positive")]
    Zero,
    #[error("RPC lane capacity exceeds the process safety limit")]
    TooLarge,
}

impl RpcLimits {
    pub fn validate(self) -> Result<Self, RpcLimitsError> {
        for capacity in [
            self.status_slots,
            self.state_query_slots,
            self.proof_query_slots,
            self.stake_query_slots,
            self.submit_slots,
            self.mining_slots,
            self.mining_template_slots,
            self.event_stream_slots,
            self.event_replay_slots,
            self.transaction_status_stream_slots,
        ] {
            if capacity == 0 {
                return Err(RpcLimitsError::Zero);
            }
            if capacity > params::RPC_MAX_LANE_SLOTS {
                return Err(RpcLimitsError::TooLarge);
            }
        }
        let per_ip_limited = self.per_ip_requests_per_second > 0;
        if (per_ip_limited && (self.per_ip_request_burst == 0 || self.per_ip_bucket_entries == 0))
            || self.per_ip_private_submissions_per_second == 0
            || self.worker_threads == 0
            || self.blocking_threads == 0
            || self.max_connections == 0
            || self.per_ip_connections == 0
        {
            return Err(RpcLimitsError::Zero);
        }
        if self.per_ip_requests_per_second > params::RPC_MAX_PER_IP_REQUESTS_PER_SECOND
            || self.per_ip_private_submissions_per_second
                > params::RPC_MAX_PER_IP_REQUESTS_PER_SECOND
            || self.per_ip_request_burst > params::RPC_MAX_PER_IP_REQUEST_BURST
            || self.per_ip_bucket_entries > params::RPC_MAX_PER_IP_BUCKET_ENTRIES
            || self.per_ip_stream_slots > params::RPC_MAX_PER_IP_STREAM_SLOTS
            || self.worker_threads > params::RPC_MAX_WORKER_THREADS
            || self.blocking_threads > params::RPC_MAX_BLOCKING_THREADS
            || self.max_connections > params::RPC_MAX_CONNECTIONS
            || self.per_ip_connections > self.max_connections
        {
            return Err(RpcLimitsError::TooLarge);
        }
        Ok(self)
    }
}

const fn default_status_slots() -> usize {
    params::RPC_STATUS_SLOTS
}

const fn default_state_query_slots() -> usize {
    params::RPC_STATE_QUERY_SLOTS
}

const fn default_proof_query_slots() -> usize {
    params::RPC_PROOF_QUERY_SLOTS
}

const fn default_stake_query_slots() -> usize {
    params::RPC_STAKE_QUERY_SLOTS
}

const fn default_submit_slots() -> usize {
    params::RPC_SUBMIT_SLOTS
}

const fn default_mining_slots() -> usize {
    params::RPC_MINING_SLOTS
}

const fn default_mining_template_slots() -> usize {
    params::RPC_MINING_TEMPLATE_SLOTS
}

const fn default_event_stream_slots() -> usize {
    params::RPC_EVENT_STREAM_SLOTS
}

const fn default_event_replay_slots() -> usize {
    params::RPC_EVENT_REPLAY_SLOTS
}

const fn default_transaction_status_stream_slots() -> usize {
    params::RPC_TRANSACTION_STATUS_STREAM_SLOTS
}

const fn default_per_ip_requests_per_second() -> u32 {
    params::RPC_PER_IP_REQUESTS_PER_SECOND
}

const fn default_private_rate() -> u32 {
    4
}

const fn default_per_ip_request_burst() -> u32 {
    params::RPC_PER_IP_REQUEST_BURST
}

const fn default_per_ip_bucket_entries() -> usize {
    params::RPC_PER_IP_BUCKET_ENTRIES
}

const fn default_per_ip_stream_slots() -> usize {
    params::RPC_PER_IP_STREAM_SLOTS
}

const fn default_max_connections() -> usize {
    params::RPC_CONNECTIONS
}

const fn default_per_ip_connections() -> usize {
    params::RPC_PER_IP_CONNECTIONS
}

const fn default_worker_threads() -> usize {
    params::RPC_WORKER_THREADS
}

const fn default_blocking_threads() -> usize {
    params::RPC_BLOCKING_THREADS
}

#[derive(Clone, Copy)]
pub(crate) enum RpcLane {
    Status,
    StateQuery,
    ProofQuery,
    StakeQuery,
    Submit,
    /// Mined blocks handed in.
    Mining,
    /// Separate template requests from block submissions.
    MiningTemplate,
    EventStream,
    EventReplay,
    TransactionStatusStream,
}

/// Separate lanes stop public requests from accumulating behind consensus work.
#[derive(Clone)]
pub(crate) struct RpcAdmission {
    status: Arc<Semaphore>,
    state_query: Arc<Semaphore>,
    proof_query: Arc<Semaphore>,
    stake_query: Arc<Semaphore>,
    submit: Arc<Semaphore>,
    mining: Arc<Semaphore>,
    mining_template: Arc<Semaphore>,
    event_stream: Arc<Semaphore>,
    event_replay: Arc<Semaphore>,
    transaction_status_stream: Arc<Semaphore>,
}

impl RpcAdmission {
    pub(crate) fn new(limits: RpcLimits) -> Result<Self, RpcLimitsError> {
        let limits = limits.validate()?;
        Ok(Self {
            status: Arc::new(Semaphore::new(limits.status_slots)),
            state_query: Arc::new(Semaphore::new(limits.state_query_slots)),
            proof_query: Arc::new(Semaphore::new(limits.proof_query_slots)),
            stake_query: Arc::new(Semaphore::new(limits.stake_query_slots)),
            submit: Arc::new(Semaphore::new(limits.submit_slots)),
            mining: Arc::new(Semaphore::new(limits.mining_slots)),
            mining_template: Arc::new(Semaphore::new(limits.mining_template_slots)),
            event_stream: Arc::new(Semaphore::new(limits.event_stream_slots)),
            event_replay: Arc::new(Semaphore::new(limits.event_replay_slots)),
            transaction_status_stream: Arc::new(Semaphore::new(
                limits.transaction_status_stream_slots,
            )),
        })
    }

    pub(crate) fn try_acquire(
        &self,
        lane: RpcLane,
    ) -> Result<OwnedSemaphorePermit, tokio::sync::TryAcquireError> {
        self.lane(lane).clone().try_acquire_owned()
    }

    pub(crate) async fn acquire(&self, lane: RpcLane) -> Option<OwnedSemaphorePermit> {
        tokio::time::timeout(LANE_WAIT, self.lane(lane).clone().acquire_owned())
            .await
            .ok()?
            .ok()
    }

    fn lane(&self, lane: RpcLane) -> &Arc<Semaphore> {
        match lane {
            RpcLane::Status => &self.status,
            RpcLane::StateQuery => &self.state_query,
            RpcLane::ProofQuery => &self.proof_query,
            RpcLane::StakeQuery => &self.stake_query,
            RpcLane::Submit => &self.submit,
            RpcLane::Mining => &self.mining,
            RpcLane::MiningTemplate => &self.mining_template,
            RpcLane::EventStream => &self.event_stream,
            RpcLane::EventReplay => &self.event_replay,
            RpcLane::TransactionStatusStream => &self.transaction_status_stream,
        }
    }
}

#[cfg(test)]
#[path = "tests/api_limits.rs"]
mod tests;
