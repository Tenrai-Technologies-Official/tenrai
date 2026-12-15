use crate::chain::follow::{CutAnnouncement, CutPayload, FollowError, NewerRules, RawWorkPayload};
use crate::chain::{
    bootstrap::{ChainStore, ChainStoreError},
    engine::{
        AuthorizedRawWorkAdmission, CutEngine, CutEngineError, PreparedRawWorkAdmission,
        SharedCutEngine, note_engine_lock, prefix::PrefixRun, sign_snapshot_bridge_with,
    },
    transaction_admission::TransactionCandidate,
};
use crate::p2p::availability::{
    AvailabilityChannelError, AvailabilityChannels, AvailabilityEvent, AvailabilityInbox,
    AvailabilityIngressResult, AvailabilityIngressResultInbox, AvailabilityOutbound,
    AvailabilityOutbox, AvailabilityWireLimits,
};
use crate::p2p::compact_work::{CompactWork, CompactWorkError, LiveWork, PartialWork, Rebuilt};
use crate::p2p::consensus::{
    ConsensusChannelError, ConsensusChannels, ConsensusEvent, ConsensusInbox,
    ConsensusIngressResult, ConsensusIngressResultInbox, ConsensusMessage, ConsensusOutbox,
    ConsensusWireLimits,
};
use crate::p2p::snapshot_bridge_relay::SnapshotBridgeHub;
use crate::p2p::timings::CutStep;
use crate::{DiskPressureMonitor, StorageCapability};
use std::{
    sync::{
        Arc, Mutex, TryLockError,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tenrai_auth::MlDsa65KeygenSeed;
use tenrai_primitives::{Hash384, MLDSA65_PUBLIC_KEY_BYTES, SpendLock};
use tenrai_traidag::tsp2::cut_items::Tsp2ItemId;
use tenrai_traidag::{
    ActiveCommittee, FinalizedHead, OutPoint, RuleSchedule, RulesAnnouncement, RulesRelation,
    SnapshotBridgeBody, SnapshotBridgeSignature, UtxoRecord, WorkBody, WorkHeader,
    transaction::EquivocationEvidence,
};
use tenrai_traidag_storage::{FinalizedStateStoreError, RetentionStoreError};
use thiserror::Error;
use tokio::sync::broadcast;

mod lifecycle;
mod live_admission;
mod own_vote_replay;
use own_vote_replay::OwnVoteReplay;
pub(crate) use own_vote_replay::{OwnReplayItem, OwnVoteRound, OwnVoteSnapshot};
mod serving;
mod status;
mod submission;
pub(crate) use submission::*;
mod errors;
pub(crate) use errors::*;

const EVENT_CHANNEL_CAPACITY: usize = 256;
const WANTED_WORK_CHANNEL_CAPACITY: usize = 8;
const HISTORY_RECOVERY_CHANNEL_CAPACITY: usize = 8;
const HISTORY_RECOVERY_MIN_INTERVAL: Duration = Duration::from_secs(60);
/// Coins of one fee key looked at when its heartbeat reserve is chosen.
const FEE_RESERVE_CANDIDATES: usize = 64;

/// Accounting, settlement and DAA commitments, compared as one value.
#[cfg(test)]
pub(crate) type CommittedRoots = ([u8; 48], [u8; 48], [u8; 48]);

#[cfg(test)]
thread_local! {
    static TEST_HEAD_BUSY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static TEST_SYNC_STATUS_BUSY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// P2P interface for the local node.
#[derive(Clone)]
pub struct NodeHost {
    engine: SharedCutEngine,
    /// The engine's store handle, for reads that must not wait behind the engine lock.
    chain: ChainStore,
    /// The engine's pooled blocks and transactions, served without its lock.
    served: Arc<crate::chain::served::ServedIndex>,
    /// What relayed blocks of each anchor were last checked against, for checks while a cut
    /// install holds the engine.
    kept_checks: Arc<live_admission::KeptChecks>,
    /// The last status read, which answers while a cut install holds the store.
    last_status: Arc<Mutex<Option<LocalSyncStatus>>>,
    metrics: Arc<crate::p2p::metrics::SwarmMetrics>,
    network: crate::p2p::network_status::NetworkStatusCell,
    work: broadcast::Sender<RawWorkPayload>,
    cuts: broadcast::Sender<CutAnnouncement>,
    transactions: broadcast::Sender<Hash384>,
    /// Transactions the local pool gave up for better paying ones.
    displaced_transactions: broadcast::Sender<Hash384>,
    wanted_work: broadcast::Sender<WantedWork>,
    swarm_peer: Arc<std::sync::OnceLock<libp2p::PeerId>>,
    history_recovery: broadcast::Sender<HistoryRecoveryNotice>,
    last_history_recovery: Arc<Mutex<Option<HistoryRecoveryEmission>>>,
    consensus: ConsensusChannels,
    own_votes: Arc<Mutex<OwnVoteReplay>>,
    availability: AvailabilityChannels,
    submissions: Arc<crate::api::submissions::Submissions>,
    timings: Arc<crate::p2p::timings::CutTimings>,
    disk_pressure: Option<DiskPressureMonitor>,
    unsynced_mining: Arc<AtomicBool>,
    mining_synced_at: Arc<Mutex<Option<Instant>>>,
    /// Highest successor QC or trusted-path snapshot bridge verified by this process.
    verified_sync_height: Arc<AtomicU64>,
    /// Runs the prefix of the next synced cut while the one before it installs; started with the
    /// first such cut.
    sync_prefixes: Arc<std::sync::OnceLock<crate::chain::finality::PrefixWorker>>,
    #[cfg(test)]
    test_status_claim: Arc<Mutex<Option<(u64, u64)>>>,
    #[cfg(test)]
    test_history_work_paused: Arc<AtomicBool>,
    #[cfg(test)]
    test_verified_backlog: Arc<AtomicBool>,
    #[cfg(test)]
    test_private_lies: Arc<Mutex<Option<PrivateLies>>>,
    #[cfg(test)]
    test_private_offers: Arc<std::sync::atomic::AtomicUsize>,
    /// Where the check of the history below this node's snapshot stands; none without one.
    history_check: Arc<Mutex<Option<crate::p2p::history_check::HistoryCheckReport>>>,
    validator_addresses: Arc<crate::p2p::validator_address::AddressBook>,
    overlay_hints: crate::p2p::overlay_hints::OverlayHintsCell,
    rules_notices: Arc<crate::p2p::rules_notice::RulesNotices>,
    equivocations: Arc<crate::p2p::equivocation_reports::EquivocationReports>,
    snapshot_bridges: Option<Arc<SnapshotBridgeHub>>,
    /// The key the finality service votes with; it signs snapshot bridges too.
    bridge_signer: Arc<Mutex<Option<MlDsa65KeygenSeed>>>,
    /// The blocks other committee members said they hold.
    holdings: Arc<Mutex<crate::chain::holdings::HoldingsBook>>,
    /// The heights each member signed it will not propose at, by validator ID.
    abstentions: Arc<Mutex<crate::p2p::abstention::AbstentionBook>>,
    abstained: Arc<tokio::sync::Notify>,
    member_finalized: Arc<tokio::sync::Notify>,
    /// Set when the node was asked to stop; services that then lose their channels just end.
    stopping: Arc<AtomicBool>,
}

/// Where one fetched sync body spent its time; summed per cut for the debug log.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct SyncWorkTimes {
    pub(crate) pow: Duration,
    pub(crate) prepare_wait: Duration,
    pub(crate) prepare: Duration,
    pub(crate) authorize: Duration,
    pub(crate) commit_wait: Duration,
    pub(crate) commit: Duration,
}

impl SyncWorkTimes {
    pub(crate) fn add(&mut self, other: Self) {
        self.pow = self.pow.saturating_add(other.pow);
        self.prepare_wait = self.prepare_wait.saturating_add(other.prepare_wait);
        self.prepare = self.prepare.saturating_add(other.prepare);
        self.authorize = self.authorize.saturating_add(other.authorize);
        self.commit_wait = self.commit_wait.saturating_add(other.commit_wait);
        self.commit = self.commit.saturating_add(other.commit);
    }
}

/// Admission result used to suppress duplicate fetches.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Acceptance {
    Accepted,
    Known,
}

/// One nonblocking snapshot used to advertise local sync progress.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct LocalSyncStatus {
    pub(crate) head: FinalizedHead,
    pub(crate) history_floor: u64,
    pub(crate) storage: StorageCapability,
}

/// A local anchored range could not be served by the selected recovery source.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HistoryRecoveryNotice {
    pub local_head: FinalizedHead,
    pub local_history_floor: u64,
    pub first_unserved_height: u64,
}

#[derive(Clone, Copy)]
struct HistoryRecoveryEmission {
    head: FinalizedHead,
    emitted_at: Instant,
}

/// Result of a nonblocking live-work admission attempt.
pub(crate) enum LiveWorkAdmission {
    Accepted(Acceptance),
    Busy(LiveWork),
    /// The work builds on a cut this node has not installed yet.
    Early(LiveWork),
    /// The mempool lacks some of the block's transactions; the peer that sent it has them.
    Incomplete(Box<PartialWork>),
    Rejected(HostError),
}

/// Result of preparing one owner-bound certified sync cut.
pub(crate) enum SyncCutPlan {
    Missing(Vec<Hash384>),
    Historical,
}

/// Result of checking a live cut ahead of the next local cut.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AheadCut {
    /// Its height was certified by the next local committee.
    Verified(u64),
    /// Already covered by the verified height or within sync grace.
    Unchecked,
    /// Another committee signed it. A bridge must verify the intervening epochs.
    OtherSet,
    /// Certificate verification failed.
    Refused,
}

#[derive(Debug, Error)]
pub enum HostError {
    #[error("the local durable vote replay cache conflicts with its signing context")]
    OwnVoteReplayState,
    #[error("the node lock is poisoned")]
    Poisoned,
    #[error("the node engine is busy")]
    Busy,
    #[error("local storage is under pressure")]
    StoragePressure,
    #[error("the cut names work this node does not hold")]
    MissingWork,
    #[error("the cut names private items this node does not hold yet")]
    MissingPrivateItems,
    #[error("the newly finalized cut is unavailable from local history")]
    FinalizedCutUnavailable,
    #[error("the local finality announcement does not match the canonical head")]
    FinalizedCutMismatch,
    #[error("a peer sent a transaction that does not decode")]
    MalformedTransaction,
    #[error("the peer follows other rules for this chain")]
    ConflictingRules,
    #[error(transparent)]
    Engine(#[from] crate::chain::engine::CutEngineError),
    #[error(transparent)]
    Chain(#[from] crate::chain::bootstrap::ChainStoreError),
    #[error(transparent)]
    HeartbeatSnapshot(#[from] crate::chain::heartbeat_snapshot::ValidatorHeartbeatSnapshotError),
    #[error(transparent)]
    EquivocationStatus(#[from] crate::chain::equivocation_status::EquivocationStatusError),
    #[error(transparent)]
    Mempool(#[from] crate::chain::mempool::MempoolError),
    #[error(transparent)]
    Work(#[from] crate::chain::work_pool::WorkPoolError),
    #[error(transparent)]
    CompactWork(#[from] CompactWorkError),
    #[error("the local address index is unreadable")]
    AddressIndex,
}

fn historical_cut(chain: &ChainStore, height: u64) -> Result<Option<CutAnnouncement>, HostError> {
    let floor = chain.sync_history_anchor_floor()?;
    historical_cut_after_floor(chain, height, floor, ChainStore::note_unservable_history)
}

#[cfg(test)]
fn try_historical_cut(
    chain: &ChainStore,
    height: u64,
) -> Result<Option<CutAnnouncement>, HostError> {
    let head = chain
        .try_finalized_head()
        .map_err(nonblocking_chain_error)?;
    if height > head.height() {
        return Ok(None);
    }
    let floor = chain
        .try_sync_history_anchor_floor()
        .map_err(nonblocking_chain_error)?;
    historical_cut_after_floor(
        chain,
        height,
        floor,
        ChainStore::try_note_unservable_history,
    )
}

fn historical_cut_after_floor(
    chain: &ChainStore,
    height: u64,
    floor: u64,
    note_unservable: fn(&ChainStore, u64) -> Result<(), ChainStoreError>,
) -> Result<Option<CutAnnouncement>, HostError> {
    if height <= floor {
        return Ok(None);
    }
    let rules = chain.rules();
    let genesis = chain.genesis();
    let Some(retained) = chain
        .store()
        .servable_historical_cut(genesis, rules, height)
        .map_err(CutEngineError::from)?
    else {
        note_unservable(chain, height).map_err(nonblocking_chain_error)?;
        return Ok(None);
    };
    Ok(Some(CutAnnouncement {
        candidate: retained.candidate,
        certificate: retained.certificate,
        parent_precommit_receipt: retained.parent_precommit_receipt,
        transition_proof: retained.transition_proof,
        registrations: retained.registrations,
        availability_receipt: retained.availability_receipt,
        private: retained.private,
    }))
}

fn historical_work(
    chain: &ChainStore,
    block_id: Hash384,
) -> Result<Option<RawWorkPayload>, HostError> {
    let rules = chain.rules();
    if let Some((header, body, _)) = chain
        .store()
        .retained_work(rules, block_id)
        .map_err(CutEngineError::from)?
    {
        return Ok(Some(RawWorkPayload { header, body }));
    }
    if let Some(record) = chain
        .store()
        .available_work_record(rules, block_id)
        .map_err(CutEngineError::from)?
    {
        return Ok(Some(RawWorkPayload {
            header: record.header().clone(),
            body: record.body().clone(),
        }));
    }
    if let Some((header, body)) = chain
        .store()
        .historical_available_work(rules, block_id)
        .map_err(CutEngineError::from)?
    {
        return Ok(Some(RawWorkPayload { header, body }));
    }
    let height = chain
        .finalized_head()?
        .height()
        .checked_add(1)
        .ok_or(FollowError::Height)
        .map_err(CutEngineError::from)?;
    chain
        .store()
        .voted_work_at(
            height,
            block_id,
            rules.at(height).execution_rules().work_body(),
        )
        .map_err(CutEngineError::from)
        .map(|work| work.map(|(header, body)| RawWorkPayload { header, body }))
        .map_err(HostError::from)
}

/// Blocks a validator needs to vote, and the swarm peers of members that signed for holding them.
#[derive(Clone, Debug)]
pub(crate) struct WantedWork {
    pub(crate) ids: Vec<Hash384>,
    pub(crate) holders: Vec<libp2p::PeerId>,
}

#[cfg(test)]
#[path = "tests/sync/host.rs"]
mod tests;

#[cfg(test)]
mod test_claims;
#[cfg(test)]
pub(crate) use test_claims::{PrivateLie, PrivateLies};
