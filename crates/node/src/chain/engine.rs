use super::bootstrap::{ChainStore, ChainStoreError};
use super::cut_stage::{CutWorkRole, CutWorkStage};
use super::events::{
    CutFinalizedEvent, EventCheckpoint, NodeEvent, checkpoint, finalized_cut, reward_reference,
    stake_payout_reference,
};
use super::mempool::{
    Arrival, Mempool, MempoolFee, TransactionFit, pool_capacity, template_window_capacity,
    transaction_fit,
};
use super::stake_cache::StakePayoutCache;
use super::transaction_admission::TransactionAdmissionError;
use super::transaction_status::TransactionStatusTracker;
use super::transaction_status_events::{
    TransactionStatusSubscription, TransactionStatusSubscriptionError,
    TransactionStatusSubscriptions,
};
use super::work_pool::{
    CacheLease, CheckedLiveWork, LiveCheck, VerifiedRawWork, WorkPool, WorkPoolError,
};
#[cfg(not(test))]
use rand_core::{OsRng, RngCore};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_client_api::{FinalizedCut, TransactionStatus};
use tenrai_primitives::Hash384;
use tenrai_primitives::params::{
    consensus::REGISTRATION_WINDOW_HEIGHTS,
    node::{ADDRESS_INDEX_STATE_HOLD, STATE_HISTORY_WINDOW},
};
use tenrai_traidag::state::{
    AnchoredWorkAuthorizationError, HistoricalAnchorState, HistoricalAnchorStateError,
    TransparentWorkReceipt,
};
use tenrai_traidag::{
    ActiveCommittee, AvailabilityAnchor, AvailabilityAnchors, AvailabilityCertificate,
    AvailabilityOutcome, AvailabilityOutcomeContext, AvailabilityProposal,
    AvailabilityProposalBody, AvailabilityQueue, AvailabilityReceipt, AvailabilitySelectionContext,
    AvailabilityTransition, AvailabilityTransitionError, AvailabilityVote, AvailabilityVoteBody,
    AvailabilityVotePhase, BlockStatus, Certificate, CertifiedCut, ConsensusCutVerifier,
    ConsensusCutVerifierError, ConsensusProfile, CutInputs, CutTransitionProof, EpochState,
    EvidenceAdmission, EvidenceVerificationContext, FeeSettlement, FinalizedAnchorDescriptor,
    FinalizedHead, HandoffDescriptor, KeyRegistry, Network, OutPoint, PaidStake, PaidWork,
    ParentPrecommitReceipt, PaymentError, PaymentRules, PosState, PrefixExecution, ProducedCut,
    ProducedCutError, ProposalEnvelope, ProposerPriorityError, ProposerPriorityState, QueueEntry,
    RegistrationQueue, ResolvedWorkAnchor, RoundContext, RoundError, RoundLimits, RoundState,
    StakeAdmissionError, UtxoMap, Vote, VoteBody, VotePhase, WireTransaction, WorkRegistration,
    derive_finalized_anchor, produce_cut_observed, select_execution_prefix,
};
use tenrai_traidag_storage::{
    AvailabilityProposalIntentSlot, AvailabilitySignerSafetyStoreError, CertifiedCutInstallError,
    CertifiedCutInstallLimits, CutExecutionRecord, CutRegistrationRecordError,
    FinalizedAnchorStoreError, FinalizedStateLocator, FinalizedStateStoreError,
    FinalizedTransactionLocationStoreError, HistoryError, MAX_CUT_EXECUTION_WORK_IDS,
    PrecheckedAvailability, RawCertifiedCutRecord, RawCertifiedCutRecordError, RetainedWorkError,
    RocksEpochSnapshotResolver, RocksEpochSnapshotResolverError, RocksEvidenceCommitteeResolver,
    SignerSafetyStoreError, StateWrite, TraiDagStore, ValidatedCutInstall,
    ValidatedCutInstallError, VoteIntentSlot,
};
use thiserror::Error;
use tokio::sync::broadcast;

mod types;
pub use types::*;
mod engine_lock;
pub use engine_lock::EngineLock;
mod availability;
mod candidates;
mod certify;
mod lifecycle;
mod verification;
pub(crate) use verification::LiveWorkEvidence;
mod views;
use certify::*;

/// How many recent cut identifiers remain available for inventory checks.
const MAX_SERVED_CUTS: usize = 4_096;

/// How many events a slow subscriber may fall behind before it must resync.
const EVENT_CHANNEL_CAPACITY: usize = 256;

/// Views the development validator may use for one height.
const DEVELOPMENT_VIEWS: u64 = 32;

#[derive(Clone, Copy, Debug, Default)]
pub struct CutTiming {
    pub build: std::time::Duration,
    pub certify: std::time::Duration,
    pub install: std::time::Duration,
}

/// What one installed cut produced.
#[derive(Debug)]
pub struct CutOutcome {
    pub head: FinalizedHead,
    pub timing: CutTiming,
    pub batch: tenrai_traidag_storage::CommitFootprint,
    pub paid: Vec<PaidWork>,
    pub fees: FeeSettlement,
    /// Relay payload for this cut.
    pub payload: super::follow::CutPayload,
    /// The node cache's share of the install, for the caller to apply after its engine lock.
    pub installed_nodes: tenrai_traidag_storage::InstalledNodes,
}

/// Authentication failure found after structural and PoW work checks.
#[derive(Debug, Error)]
pub enum RawWorkAuthorizationError {
    #[error("work block {block_id} has invalid authorization for transaction {transaction_id}")]
    Invalid {
        block_id: Hash384,
        transaction_id: Hash384,
        #[source]
        source: Box<AnchoredWorkAuthorizationError>,
    },
    #[error("work block {block_id} needs unavailable anchored state")]
    Unavailable {
        block_id: Hash384,
        #[source]
        source: Box<AnchoredWorkAuthorizationError>,
    },
    #[error(transparent)]
    HistoricalState(#[from] HistoricalAnchorStateError),
    #[error(transparent)]
    FinalizedState(#[from] FinalizedStateStoreError),
    #[error(transparent)]
    FinalizedAnchor(#[from] FinalizedAnchorStoreError),
    #[error(transparent)]
    Pos(#[from] tenrai_traidag::PosStateError),
    #[error(transparent)]
    EvidenceResolver(#[from] RocksEpochSnapshotResolverError),
}

impl RawWorkAuthorizationError {
    pub const fn is_invalid(&self) -> bool {
        matches!(self, Self::Invalid { .. })
    }
}

/// Cut builds slower than this show up in the debug log.
const SLOW_CUT_BUILD: std::time::Duration = std::time::Duration::from_secs(1);

/// An install holds the engine for writing; one this slow logs how long each step took.
const SLOW_CUT_INSTALL: std::time::Duration = std::time::Duration::from_secs(1);

/// Waiting for the engine lock or holding it this long is logged with the call site, so a
/// stalled node shows what kept it.
const SLOW_ENGINE_LOCK: std::time::Duration = std::time::Duration::from_secs(1);

pub(crate) fn note_engine_lock(
    at: &'static std::panic::Location<'static>,
    asked: std::time::Instant,
    granted: std::time::Instant,
) {
    let waited = granted.saturating_duration_since(asked);
    let held = granted.elapsed();
    crate::block_trace::note_lock(waited, held);
    if waited >= SLOW_ENGINE_LOCK || held >= SLOW_ENGINE_LOCK {
        tracing::debug!(
            target: "tenrai_node::chain::engine::slow_lock",
            %at,
            waited = waited.as_millis(),
            held = held.as_millis(),
            "engine lock was slow"
        );
    }
    if tracing::enabled!(tracing::Level::DEBUG) {
        super::engine_lock_stats::note(at, waited, held);
    }
}

/// Milliseconds of CPU the calling thread used since `since`, an earlier `thread_cpu_time`
/// reading; 0 where the platform does not report it. Set against the wall time of a step it
/// shows how long the step waited, for a lock, for the disk or for a free core.
pub(crate) fn cpu_millis_since(since: Option<std::time::Duration>) -> u128 {
    tenrai_platform::thread_cpu_time()
        .zip(since)
        .map_or(0, |(now, since)| now.saturating_sub(since).as_millis())
}

/// The steps of one install or replay, for the debug log.
pub(super) struct StepClock {
    started: std::time::Instant,
    last: std::time::Instant,
    steps: Vec<(&'static str, u128)>,
}

impl StepClock {
    pub(super) fn new(started: std::time::Instant) -> Self {
        Self {
            started,
            last: started,
            steps: Vec::new(),
        }
    }

    pub(super) fn done(&mut self, step: &'static str) {
        let now = std::time::Instant::now();
        self.steps
            .push((step, now.saturating_duration_since(self.last).as_millis()));
        self.last = now;
    }

    pub(super) fn report(&self) -> String {
        self.steps
            .iter()
            .map(|(step, millis)| format!("{step}={millis}"))
            .collect::<Vec<_>>()
            .join(" ")
    }

    fn slow(&self, over: std::time::Duration) -> Option<String> {
        (self.started.elapsed() >= over).then(|| self.report())
    }
}

/// Immutable context used to authenticate one raw work body.
struct RawWorkAuthorizationSnapshot {
    chain: ChainStore,
    anchor: ResolvedWorkAnchor,
    locator: FinalizedStateLocator,
    evidence_state: tenrai_traidag::ResolvedFinalizedState,
    evaluation_height: u64,
    payments: super::payment_checks::PaymentChecks,
    warm_ahead: warm_ahead::WarmRequests,
}

#[derive(Clone, Copy)]
enum RawWorkAdmissionPhase {
    Availability,
    Registration,
}

/// Work checked for structure and PoW against one finalized head.
pub(crate) struct PreparedRawWorkAdmission {
    snapshot: RawWorkAuthorizationSnapshot,
    head: FinalizedHead,
    availability_height: u64,
    verified: VerifiedRawWork,
    cache_lease: CacheLease,
}

/// Work whose body authorization was checked outside the engine lock.
pub(crate) struct AuthorizedRawWorkAdmission(PreparedRawWorkAdmission);

impl PreparedRawWorkAdmission {
    pub(crate) const fn evaluation_height(&self) -> u64 {
        self.snapshot.evaluation_height
    }

    pub(crate) fn block_id(&self) -> Hash384 {
        self.verified.header.block_id()
    }

    pub(crate) const fn registration_end(&self) -> u64 {
        let anchor = self.snapshot.anchor;
        anchor
            .finalized_height()
            .saturating_add(anchor.registration_window_heights())
    }

    pub(crate) fn authorize(self) -> Result<AuthorizedRawWorkAdmission, RawWorkAuthorizationError> {
        authorize_raw_work(&self.snapshot, &self.verified.header, &self.verified.body)?;
        Ok(AuthorizedRawWorkAdmission(self))
    }
}

/// Restores the durable registration queue at startup.
fn restore_queue(chain: &ChainStore) -> Result<RegistrationQueue, CutEngineError> {
    Ok(chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())?
        .registration_queue()?)
}

fn restore_availability_queue(chain: &ChainStore) -> Result<AvailabilityQueue, CutEngineError> {
    Ok(chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())?
        .availability_queue()?)
}

/// Narrows a local proposal to the candidates a quorum already holds; `None` keeps them all.
pub(crate) type QuorumFilter<'a> =
    dyn Fn(&ActiveCommittee, &[Hash384]) -> Option<BTreeSet<Hash384>> + 'a;

/// Each failed view halves the blocks a local proposal names. Validators that lack them fetch
/// fewer before the wait ends, and a proposal without blocks always completes, so a height
/// still finalizes when block data cannot spread fast enough.
pub(crate) fn proposal_block_cap(max_entries: u32, view: u64) -> u32 {
    u32::try_from(view)
        .ok()
        .and_then(|view| max_entries.checked_shr(view))
        .unwrap_or(0)
}

/// Limit proposed backlog after a slow cut so the next cut can recover its cadence.
/// Validators still check proposals against the consensus limits.
#[derive(Clone, Copy, Debug, Default)]
struct CutPace {
    installed_at: Option<std::time::Instant>,
    late: bool,
}

impl CutPace {
    /// A cut is late from a fifth over its interval.
    fn installed(&mut self, now: std::time::Instant, interval: Duration) {
        self.late = self.installed_at.is_some_and(|last| {
            now.saturating_duration_since(last) > interval.saturating_mul(6) / 5
        });
        self.installed_at = Some(now);
    }

    /// The blocks a proposal may name out of `max_entries`, which is twice a steady cut.
    const fn block_cap(self, max_entries: u32) -> u32 {
        if self.late {
            max_entries.saturating_mul(5) / 8
        } else {
            max_entries
        }
    }
}

/// How long a block is held before a local proposal names it, so that the other validators
/// have received it by then: two fifths of a cut, one second on mainnet.
fn work_settle_time(profile: ConsensusProfile) -> Duration {
    let cut_millis = profile.operating_work().rate().target_cut_interval_millis();
    Duration::from_millis(u64::from(cut_millis)) * 2 / 5
}

#[derive(Clone, Copy)]
struct MiningAnchor {
    descriptor: FinalizedAnchorDescriptor,
    epoch_state_root: Hash384,
}

/// Work admission metadata derived and checked before the cut becomes durable.
#[derive(Clone, Copy)]
struct PreparedWorkAnchor {
    anchor: MiningAnchor,
    locator: FinalizedStateLocator,
    successor_daa: tenrai_traidag::DaaControllerState,
    upgrade: Option<(ConsensusProfile, TransactionFit)>,
}

/// A cut computed against one specific head, valid for no other.
pub struct PreparedCut {
    predecessor: FinalizedHead,
    head: FinalizedHead,
    install: tenrai_traidag_storage::CheckedCutInstall,
    work_anchor: PreparedWorkAnchor,
    certified: CertifiedCut,
    payload: super::follow::CutPayload,
    queue: tenrai_traidag::RegistrationQueue,
    availability_queue: AvailabilityQueue,
    work_ids: Vec<Hash384>,
    transaction_ids: Vec<Hash384>,
    applied_inputs: BTreeSet<OutPoint>,
    /// Who spent each input of an applied transaction, for the address index.
    spenders: tenrai_traidag_storage::CutSpenders,
    availability_transactions: Vec<(Hash384, Vec<Hash384>)>,
    registered_transactions: Vec<(Hash384, Vec<Hash384>)>,
    execution_receipts: Vec<TransparentWorkReceipt>,
    registrations: Vec<WorkRegistration>,
    staged_work: Vec<VerifiedRawWork>,
    availability_admitted: Vec<Hash384>,
    availability_retired: Vec<Hash384>,
    paid: Vec<PaidWork>,
    stake_income: u128,
    paid_stake: Vec<PaidStake>,
    fees: FeeSettlement,
    /// The private stage of the cut, under rules that run private transfers.
    private: Option<tenrai_traidag::tsp2::chain::Tsp2CutOutcome>,
}

impl PreparedCut {
    pub const fn predecessor(&self) -> &FinalizedHead {
        &self.predecessor
    }

    pub const fn head(&self) -> &FinalizedHead {
        &self.head
    }
}

/// Availability data bound into one candidate before registration.
pub(super) struct AvailabilityPlan {
    pub(super) transition: AvailabilityTransition,
    admitted: Vec<VerifiedRawWork>,
    receipt: AvailabilityReceipt,
}

pub(super) struct AvailabilityReconstruction {
    transition: AvailabilityTransition,
    admitted: Vec<VerifiedRawWork>,
}

impl AvailabilityPlan {
    fn from_receipt(receipt: AvailabilityReceipt, rebuilt: AvailabilityReconstruction) -> Self {
        Self {
            transition: rebuilt.transition,
            admitted: rebuilt.admitted,
            receipt,
        }
    }

    pub(super) fn outcome_id(&self) -> Hash384 {
        self.receipt.outcome().id()
    }

    pub(super) fn certificate_id(&self) -> Hash384 {
        self.receipt.certificate_id()
    }

    pub(super) fn receipt(&self) -> &AvailabilityReceipt {
        &self.receipt
    }

    /// The raw blocks the plan admits.
    pub(super) fn admitted_work(&self) -> Vec<super::follow::RawWorkPayload> {
        self.admitted
            .iter()
            .map(|raw| super::follow::RawWorkPayload {
                header: raw.header.clone(),
                body: raw.body.clone(),
            })
            .collect()
    }

    pub(super) fn admission_ids(&self) -> Vec<Hash384> {
        let mut block_ids = self
            .admitted
            .iter()
            .map(|work| work.header.block_id())
            .collect::<Vec<_>>();
        block_ids.sort_unstable();
        block_ids
    }

    pub(super) fn requires_artifacts(&self) -> bool {
        !self.transition.admitted().is_empty()
            || !self.transition.selected().is_empty()
            || !self.transition.retired_block_ids().is_empty()
            || self.transition.predecessor_queue_root() != AvailabilityQueue::empty_root()
            || !self.transition.post_queue().entries().is_empty()
    }
}

#[cfg(test)]
thread_local! {
    /// Proposed cuts this thread ran; tests check which proposals need no run.
    pub(crate) static PROPOSAL_RUNS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Candidates whose replays tests hold, as if their reads hung, with how many tests hold each:
/// tests that build the same candidate hold it at the same time.
#[cfg(test)]
static HELD_REPLAYS: std::sync::Mutex<std::collections::BTreeMap<Hash384, usize>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());
#[cfg(test)]
static REPLAYS_RELEASED: std::sync::Condvar = std::sync::Condvar::new();

#[cfg(test)]
pub(crate) fn hold_replays_of(candidate: Hash384) {
    *HELD_REPLAYS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .entry(candidate)
        .or_default() += 1;
}

#[cfg(test)]
pub(crate) fn release_replays_of(candidate: Hash384) {
    let mut held = HELD_REPLAYS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(count) = held.get_mut(&candidate) {
        *count -= 1;
        if *count == 0 {
            held.remove(&candidate);
        }
    }
    drop(held);
    REPLAYS_RELEASED.notify_all();
}

#[cfg(test)]
fn wait_while_replays_held(candidate: Hash384) {
    let mut held = HELD_REPLAYS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    while held.contains_key(&candidate) {
        held = REPLAYS_RELEASED
            .wait(held)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
    }
}

#[path = "engine_development_handoff.rs"]
mod development_handoff;
#[path = "engine_snapshot_bridge.rs"]
mod snapshot_bridge;
pub(crate) use snapshot_bridge::sign_snapshot_bridge_with;
#[path = "availability_parts.rs"]
pub(crate) mod availability_parts;
#[path = "prefix.rs"]
pub(crate) mod prefix;
#[path = "timed_reader.rs"]
mod timed_reader;
#[path = "warm_ahead.rs"]
pub(super) mod warm_ahead;
#[path = "warm_paths.rs"]
pub(super) mod warm_paths;

#[cfg(test)]
#[path = "tests/engine.rs"]
pub(crate) mod tests;

#[cfg(test)]
#[path = "tests/finality/availability_receipt.rs"]
mod availability_receipt_tests;
