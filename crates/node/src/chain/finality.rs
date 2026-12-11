use self::handoff::{HandoffLaneError, HandoffState};
use super::{
    bootstrap::ChainStore,
    engine::{
        CommitteeSeat, CutEngine, CutEngineError, PreparedProposalCandidate, SharedCutEngine,
        prefix::{CutPaths, PrefixRun},
    },
    work_pool::WorkPoolError,
};
use crate::p2p::{
    consensus::{ConsensusChannelError, ConsensusMessage, ConsensusWireLimits, vote_semantic_id},
    host::NodeHost,
};
use rand_core::{OsRng, RngCore};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::{Arc, RwLockReadGuard},
};
use tenrai_auth::ML_DSA65_SIGNING_RANDOMNESS_BYTES;
use tenrai_primitives::{Hash384, sha384_domain_hash};
use tenrai_traidag::tsp2::{cut_items::Tsp2CutItems, private_pool::Tsp2PoolError};
use tenrai_traidag::{
    AvailabilityCertificateError, AvailabilityProposal, AvailabilityProposalError,
    AvailabilityReceipt, AvailabilityReceiptError, AvailabilityVoteError, Certificate,
    CutTransitionProof, FinalizedHead, IncomingHandoffProof, Proposal, ProposalBody,
    ProposalEnvelope, ProposalEnvelopeLimits, ProposalEnvelopeParts, RoundAction, RoundError,
    RoundRecoveryState, RoundState, Vote, VoteBody, VotePhase, equivocation_evidence, nil_value,
    polc_digest, transaction::EquivocationEvidence,
};
use tenrai_traidag_storage::{
    AvailabilitySignerSafetyStoreError, MAX_VALIDATOR_OUTBOX_MESSAGES, MAX_VALIDATOR_OUTBOX_PAGE,
    MAX_VALIDATOR_PREPARED_PROPOSALS, PrecheckedAvailability, PreparedProposalSlot,
    ProposalIntentSlot, ProtectedRoundValueProof, ProtectedRoundValueStoreError,
    SignerSafetyStoreError, ValidatorJournalError, ValidatorOutboundClass,
    ValidatorOutboundMessage, validator_certificate_outbound_id,
    validator_handoff_certificate_outbound_id, validator_handoff_vote_outbound_id,
    validator_proposal_outbound_id, validator_vote_outbound_id,
};
use thiserror::Error;

mod messages;
mod receipts_and_handoff;
mod votes;

const FINALITY_VIEW_RETENTION: u64 = 32;
const MAX_FUTURE_VIEW_DELTA: u64 = 2;
/// Fixed local work budget; a distant progress signal never runs an unbounded schedule loop.
const MAX_VIEW_JOIN_STEPS_PER_TURN: u64 = 32;
const MAX_PREPARED_PROPOSALS: usize = FINALITY_VIEW_RETENTION as usize + 2;
/// Failed proposal replays remembered per head, so a repeated delivery is not replayed again.
const MAX_FAILED_CHECKS: usize = 64;
const MAX_PENDING_OUTBOUND: usize = 128;
const MAX_DEFERRED_MESSAGES: usize = 64;
const MAX_DEFERRED_BYTES: usize = 8 * 1024 * 1024;
const MAX_DEFERRED_RETRIES: usize = 4;
const MAX_STALE_PROPOSAL_CACHE: usize = 4;
const MAX_HELD_EQUIVOCATIONS: usize = 16;
const MAX_CERTIFIED_CATCHUP_CERTIFICATES: usize = MAX_STALE_PROPOSAL_CACHE;
const HANDOFF_SIGNER_ID_DOMAIN: &[u8] = b"TRAI_HANDOFF_SIGNER_ID_V1";

mod availability;
mod catchup;
mod handoff;
mod installer;
mod store_costs;
mod proposal_checks;
mod recovery;
mod service;
mod watchdog;
pub(crate) use service::PrefixWorker;
pub use service::{
    AttachedFinalityService, FinalityConfig, attach_finality_service, spawn_finality_service,
};

#[derive(Debug, Error)]
#[error(transparent)]
pub struct FinalityHandoffError(#[from] HandoffLaneError);

/// A non-canonical result from advancing the finality actor.
#[expect(
    clippy::large_enum_variant,
    reason = "a short-lived return value; boxing would add an allocation per cut and lose Copy"
)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FinalityProgress {
    Pending,
    Finalized(FinalizedHead),
}

#[derive(Debug, Error)]
pub enum FinalityError {
    #[error("finality engine lock was poisoned")]
    LockPoisoned,
    #[error("the authenticated consensus inbox is already attached")]
    InboxUnavailable,
    #[error("the authenticated consensus inbox closed")]
    InboxClosed,
    #[error("the authenticated availability inbox is already attached")]
    AvailabilityInboxUnavailable,
    #[error("the authenticated availability inbox closed")]
    AvailabilityInboxClosed,
    #[error("an availability ingress result is still awaiting delivery")]
    AvailabilityIngressResultPending,
    #[error("the availability ingress-result mailbox is unavailable")]
    AvailabilityIngressResultUnavailable,
    #[error("the availability ingress-result mailbox rejected a local result")]
    AvailabilityIngressResultInvalid,
    #[error("the finalized-cut notification stream closed")]
    CutFeedClosed,
    #[error("finality service startup requires a Tokio runtime")]
    RuntimeUnavailable,
    #[error("the finality service thread could not start or ended without its result")]
    ServiceThread,
    #[error("local finality outbound data is malformed")]
    OutboundMalformed,
    #[error("a certificate names no locally validated proposal")]
    MissingPreparedProposal,
    #[error("the bounded proposal cache is full")]
    ProposalCacheFull,
    #[error("the proposed cut failed its replay on this head: {0}")]
    ProposalReplayFailed(String),
    #[error("the bounded local finality outbox is full")]
    OutboundQueueFull,
    #[error("durable current-height finality traffic exceeds the replay window")]
    RecoveryOutboxOverflow,
    #[error("conflicting certified cuts were observed before finality")]
    ConflictingCertifiedCut,
    #[error("operating system randomness is unavailable")]
    Randomness,
    #[error("handoff traffic was received outside its activation boundary")]
    UnexpectedHandoff,
    #[error(transparent)]
    Engine(#[from] CutEngineError),
    #[error(transparent)]
    Chain(#[from] super::bootstrap::ChainStoreError),
    #[error(transparent)]
    Host(#[from] crate::p2p::host::HostError),
    #[error(transparent)]
    Round(#[from] RoundError),
    #[error(transparent)]
    Vote(#[from] tenrai_traidag::VoteError),
    #[error(transparent)]
    Proposal(#[from] tenrai_traidag::ProposalError),
    #[error(transparent)]
    ProposalEnvelope(#[from] tenrai_traidag::ProposalEnvelopeError),
    #[error(transparent)]
    SignerSafety(#[from] SignerSafetyStoreError),
    #[error(transparent)]
    ProtectedRoundValue(#[from] ProtectedRoundValueStoreError),
    #[error(
        "a saved round lock or valid value lacks its complete verified proposal and prevote proof"
    )]
    MissingProtectedRoundValue,
    #[error(transparent)]
    AvailabilitySignerSafety(#[from] AvailabilitySignerSafetyStoreError),
    #[error(transparent)]
    AvailabilityVote(#[from] AvailabilityVoteError),
    #[error(transparent)]
    AvailabilityProposal(#[from] AvailabilityProposalError),
    #[error(transparent)]
    AvailabilityCertificate(#[from] AvailabilityCertificateError),
    #[error(transparent)]
    AvailabilityReceipt(#[from] AvailabilityReceiptError),
    #[error("availability traffic does not match the active finality context")]
    AvailabilityContext,
    #[error("availability vote conflicts with an accepted signer vote")]
    AvailabilityVoteConflict,
    #[error("the bounded availability outcome cache is full")]
    AvailabilityOutcomeCacheFull,
    #[error(transparent)]
    Journal(#[from] ValidatorJournalError),
    #[error(transparent)]
    Handoff(#[from] FinalityHandoffError),
    #[error(transparent)]
    HandoffDescriptor(#[from] tenrai_traidag::HandoffDescriptorError),
}

impl From<HandoffLaneError> for FinalityError {
    fn from(error: HandoffLaneError) -> Self {
        Self::Handoff(FinalityHandoffError::from(error))
    }
}

impl FinalityError {
    fn requires_finality_halt(&self) -> bool {
        matches!(
            self,
            Self::ConflictingCertifiedCut | Self::Round(RoundError::ConflictingQuorum)
        )
    }

    fn is_recoverable_round_fault(&self) -> bool {
        matches!(
            self,
            Self::Round(
                RoundError::PrevotePending
                    | RoundError::PrecommitPending
                    | RoundError::PrevoteQuorumPending
                    | RoundError::PrecommitQuorumPending
            )
        )
    }

    fn is_local_proposal_build_unavailable(&self) -> bool {
        matches!(
            self,
            Self::Engine(
                CutEngineError::UnknownAnchorState
                    | CutEngineError::StakeSourceUnavailable { .. }
                    | CutEngineError::Pool(
                        WorkPoolError::MissingArtifact | WorkPoolError::MissingCache
                    )
            )
        )
    }

    /// The named work has not reached this node yet.
    fn is_missing_work(&self) -> bool {
        matches!(
            self,
            Self::Engine(CutEngineError::Pool(
                WorkPoolError::MissingArtifact | WorkPoolError::MissingCache
            ))
        )
    }

    /// The private items a proposal names that have not reached this node yet.
    fn missing_private_items(&self) -> Option<&Tsp2CutItems> {
        match self {
            Self::Engine(CutEngineError::PrivatePool(Tsp2PoolError::Missing(items))) => Some(items),
            _ => None,
        }
    }

    fn is_stale_availability_context(&self) -> bool {
        matches!(
            self,
            Self::Engine(
                CutEngineError::HeadMoved | CutEngineError::AvailabilityReceiptContextMismatch
            )
        )
    }

    fn is_recoverable_availability_fault(&self) -> bool {
        matches!(
            self,
            Self::Engine(
                CutEngineError::HeadMoved
                    | CutEngineError::AvailabilityReceiptContextMismatch
                    | CutEngineError::Pool(
                        WorkPoolError::MissingArtifact | WorkPoolError::MissingCache
                    )
            )
        )
    }
}

struct DeferredMessage {
    message: ConsensusMessage,
    encoded_len: usize,
}

/// Finality state kept apart from the canonical engine until a certificate arrives.
pub(crate) struct FinalityActor {
    engine: SharedCutEngine,
    /// The engine's store; journal writes need no engine lock.
    chain: ChainStore,
    seat: CommitteeSeat,
    config: FinalityConfig,
    wire: ConsensusWireLimits,
    observed_head: FinalizedHead,
    round: Option<RoundState>,
    /// An authenticated recovery proof still waits for its candidate data. No fresh signing.
    protected_recovery_pending: bool,
    /// At most the two cryptographically checked locked/valid proofs of this exact parent.
    protected_values: Vec<ProtectedRoundValueProof>,
    protected_values_context: Option<(tenrai_traidag::RoundContext, Hash384)>,
    durable_round_recovery: Option<RoundRecoveryState>,
    handoff: Option<HandoffState>,
    authorized_handoff: Option<IncomingHandoffProof>,
    availability_receipt: Option<AvailabilityReceipt>,
    /// Member reports used to select private items held by a quorum.
    private_holders: Option<Arc<std::sync::Mutex<super::holdings::HoldingsBook>>>,
    inactive_head: Option<FinalizedHead>,
    prepared: BTreeMap<Hash384, PreparedProposalCandidate>,
    /// The proposal whose new state went to the prefix worker for a check ahead of its install.
    prechecked: Option<Hash384>,
    blocked_certificates: BTreeSet<Hash384>,
    certified_catchup: BTreeMap<Hash384, BTreeMap<u64, Certificate>>,
    stale_proposals: BTreeMap<(Hash384, u64), ProposalEnvelope>,
    deferred: BTreeMap<Hash384, DeferredMessage>,
    deferred_bytes: usize,
    deferred_retry_after: Option<Hash384>,
    /// Reset for each ingress admission; bounded drops and payload-free hints set it.
    ingress_needs_retry: bool,
    /// Latest cryptographically checked view per current member, never full distant votes.
    future_view_progress: BTreeMap<u32, u64>,
    /// A fully verified quorum certificate independently proves this same-round view.
    certified_future_view: Option<u64>,
    pending_outbound: VecDeque<ConsensusMessage>,
    early_proposal_host: Option<NodeHost>,
    #[cfg(test)]
    before_local_prevote: Option<Box<dyn FnOnce() + Send>>,
    outbound_ids: BTreeSet<Hash384>,
    /// Double signatures of other validators, until the service hands them to the node.
    equivocations: Vec<EquivocationEvidence>,
    /// Who signed the certificate this node installed last, and its height.
    finalized_signers: Option<(u64, BTreeSet<u32>)>,
    /// The cut this actor installed last, to be announced as it is: reading it back from the
    /// store would read and decode every block it registers.
    installed_cut: Option<crate::chain::follow::CutAnnouncement>,
    /// Availability records of the newest prepared proposal, checked by the store while the
    /// votes on it are collected.
    prechecked_availability: Arc<std::sync::Mutex<Option<PrecheckedAvailability>>>,
    /// Optional worker for certified cut installs.
    installer: Option<installer::CutInstaller>,
    installing: Option<votes::Installing>,
    /// Replays proposals beside the service; an actor without them, as tests drive one alone,
    /// replays them itself.
    proposal_checks: Option<proposal_checks::ProposalChecks>,
    /// Proposals replaying on that thread now, by candidate and the head of the replay.
    checking: BTreeSet<(Hash384, Hash384)>,
    /// Set while a proposal waits deferred because no thread took its check.
    checks_waiting: bool,
    /// Replays that failed on that thread, by candidate and head, with the reason.
    failed_checks: BTreeMap<(Hash384, Hash384), String>,
}

impl FinalityActor {
    pub(crate) fn new(
        engine: SharedCutEngine,
        mut seat: CommitteeSeat,
        config: FinalityConfig,
    ) -> Result<Self, FinalityError> {
        let guard = engine.read().map_err(|_| FinalityError::LockPoisoned)?;
        let rules = guard.chain().rules();
        let head = guard
            .chain()
            .finalized_head()
            .map_err(CutEngineError::from)?;
        let round = match guard.finality_round(&mut seat, config.round_limits()) {
            Ok(round) => Some(round),
            Err(CutEngineError::InactiveSeat) => None,
            Err(error) => return Err(error.into()),
        };
        let handoff = round
            .is_some()
            .then(|| guard.handoff_descriptor())
            .transpose()?
            .flatten()
            .map(HandoffState::new);
        let inactive_head = round.is_none().then_some(head);
        if inactive_head.is_some() {
            tracing::debug!(
                height = head.height(),
                "this validator's seat is not active, it does not vote"
            );
        }
        guard
            .chain()
            .require_validator_signer_continuity(seat.seed.public_key().as_bytes())
            .map_err(CutEngineError::from)?;
        let chain = guard.chain().clone();
        drop(guard);
        Ok(Self {
            engine,
            chain,
            seat,
            config,
            wire: ConsensusWireLimits::for_rules(rules),
            observed_head: head,
            round,
            handoff,
            authorized_handoff: None,
            availability_receipt: None,
            inactive_head,
            prepared: BTreeMap::new(),
            prechecked: None,
            blocked_certificates: BTreeSet::new(),
            certified_catchup: BTreeMap::new(),
            stale_proposals: BTreeMap::new(),
            deferred: BTreeMap::new(),
            deferred_bytes: 0,
            deferred_retry_after: None,
            ingress_needs_retry: false,
            future_view_progress: BTreeMap::new(),
            certified_future_view: None,
            protected_recovery_pending: false,
            protected_values: Vec::new(),
            protected_values_context: None,
            durable_round_recovery: None,
            pending_outbound: VecDeque::new(),
            early_proposal_host: None,
            #[cfg(test)]
            before_local_prevote: None,
            outbound_ids: BTreeSet::new(),
            equivocations: Vec::new(),
            finalized_signers: None,
            private_holders: None,
            installed_cut: None,
            prechecked_availability: Arc::default(),
            installer: None,
            installing: None,
            proposal_checks: None,
            checking: BTreeSet::new(),
            checks_waiting: false,
            failed_checks: BTreeMap::new(),
        })
    }

    /// Start the installer and send completion to `done`.
    fn attach_installer(
        &mut self,
        done: tokio::sync::mpsc::UnboundedSender<installer::InstallDone>,
    ) {
        self.installer =
            installer::CutInstaller::start(Arc::clone(&self.engine), self.chain.clone(), done);
    }

    /// What the watchdog reads of the proposal check threads.
    fn proposal_checks_health(&self) -> Option<Arc<proposal_checks::ChecksHealth>> {
        self.proposal_checks
            .as_ref()
            .map(proposal_checks::ProposalChecks::health)
    }

    /// Start the proposal checks and send their results to `done`.
    fn attach_proposal_checks(
        &mut self,
        done: tokio::sync::mpsc::UnboundedSender<proposal_checks::CheckedProposal>,
    ) {
        self.proposal_checks = Some(proposal_checks::ProposalChecks::start(done));
    }

    /// Double signatures seen since the last call.
    pub(crate) fn take_equivocations(&mut self) -> Vec<EquivocationEvidence> {
        std::mem::take(&mut self.equivocations)
    }

    fn note_equivocation(&mut self, earlier: &Vote, later: &Vote) {
        let Some(evidence) = equivocation_evidence(earlier, later) else {
            return;
        };
        if self.equivocations.len() < MAX_HELD_EQUIVOCATIONS
            && !self.equivocations.contains(&evidence)
        {
            self.equivocations.push(evidence);
        }
    }

    pub(crate) fn round(&self) -> &RoundState {
        self.round
            .as_ref()
            .expect("finality tests require an active validator seat")
    }

    /// Keeps who signed the certificate of a cut installed here, also one the sync installed.
    pub(crate) fn note_finalized_signers(&mut self, height: u64, certificate: &Certificate) {
        if self
            .finalized_signers
            .as_ref()
            .is_some_and(|(known, _)| *known >= height)
        {
            return;
        }
        let signers = certificate
            .signatures()
            .iter()
            .map(|signed| signed.signer_index)
            .collect();
        self.finalized_signers = Some((height, signers));
    }

    /// The members whose precommits finalized `height`, from the certificate installed here.
    pub(crate) fn attach_private_holders(
        &mut self,
        holders: Arc<std::sync::Mutex<super::holdings::HoldingsBook>>,
    ) {
        self.private_holders = Some(holders);
    }

    pub(crate) fn finalized_signers(&self, height: u64) -> Option<&BTreeSet<u32>> {
        self.finalized_signers
            .as_ref()
            .filter(|(installed, _)| *installed == height)
            .map(|(_, signers)| signers)
    }

    pub(crate) const fn is_active(&self) -> bool {
        self.round.is_some()
    }

    /// Whether the open height is the handoff between two committees.
    pub(super) const fn in_handoff(&self) -> bool {
        self.handoff.is_some()
    }

    /// Whether availability is certified for the open height, which is what a proposal needs.
    pub(crate) const fn holds_availability_receipt(&self) -> bool {
        self.availability_receipt.is_some()
    }

    /// Latest view supported at or above it by more than the tolerated faulty weight.
    /// Full distant payloads are never retained, and each authenticated member counts once.
    fn view_join_target(&self) -> Result<Option<u64>, FinalityError> {
        let Some(round) = self
            .round
            .as_ref()
            .filter(|round| round.finalized().is_none() && self.installing.is_none())
        else {
            return Ok(None);
        };
        if self.handoff.is_some() {
            return Ok(None);
        }
        let held = self
            .future_view_progress
            .iter()
            .map(|(signer, view)| (*signer, *view))
            .chain(
                self.deferred
                    .values()
                    .filter_map(|entry| match &entry.message {
                        ConsensusMessage::Vote(vote) => {
                            Some((vote.signer_index(), vote.body().view()))
                        }
                        _ => None,
                    }),
            );
        let votes = round.view_to_join(held)?;
        Ok(votes
            .into_iter()
            .chain(
                self.certified_future_view
                    .filter(|view| *view > round.view()),
            )
            .max())
    }

    /// Advances a bounded part of authenticated view catch-up, preserving existing locks
    /// and durable signing high watermarks before any vote can leave the new view.
    pub(crate) fn join_later_view(&mut self) -> Result<Option<u64>, FinalityError> {
        let Some(target) = self.view_join_target()? else {
            return Ok(None);
        };
        let current = self.round().view();
        let next = target.min(current.saturating_add(MAX_VIEW_JOIN_STEPS_PER_TURN));
        self.round
            .as_mut()
            .expect("active finality round")
            .join_view(next)?;
        self.future_view_progress.retain(|_, view| *view > next);
        self.certified_future_view = self.certified_future_view.filter(|view| *view > next);
        self.persist_view_recovery()?;
        self.retry_deferred();
        Ok(Some(self.round().view()))
    }
}

#[cfg(test)]
#[path = "tests/finality/rounds.rs"]
mod tests;

#[cfg(test)]
#[path = "finality/availability_tests.rs"]
mod availability_tests;

#[cfg(test)]
#[path = "finality/simulation_tests.rs"]
mod simulation_tests;
