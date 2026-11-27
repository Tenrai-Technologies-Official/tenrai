use super::{
    ActiveCommittee, Certificate, CertificateError, Proposal, ProposalError, Vote, VoteBody,
    VoteError, VotePhase, nil_value,
};
use crate::{ProposerPriorityError, ProposerPriorityState};
use std::collections::{BTreeMap, BTreeSet};
use tenrai_primitives::Hash384;
use thiserror::Error;

mod proposal;
mod timeouts;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RoundContext {
    chain_id: Hash384,
    protocol_version: u16,
    height: u64,
}

impl RoundContext {
    pub const fn new(chain_id: Hash384, protocol_version: u16, height: u64) -> Self {
        Self {
            chain_id,
            protocol_version,
            height,
        }
    }

    pub const fn chain_id(self) -> Hash384 {
        self.chain_id
    }

    pub const fn protocol_version(self) -> u16 {
        self.protocol_version
    }

    pub const fn height(self) -> u64 {
        self.height
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RoundLimits {
    retained_views: u64,
    max_future_view_delta: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LockedValue {
    value_digest: Hash384,
    view: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ValidValue {
    value_digest: Hash384,
    view: u64,
}

/// Local recovery state that lets a validator resume its view counter after a restart.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RoundRecoveryState {
    context: RoundContext,
    validator_set_id: Hash384,
    view: u64,
    priority: Vec<u8>,
    completed_leaders: Vec<(u64, Hash384)>,
    locked: Option<LockedValue>,
    valid: Option<ValidValue>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RoundAction {
    SignVote { signer_index: u32, body: VoteBody },
    Finalize(Certificate),
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum RoundError {
    #[error("round limits are invalid")]
    InvalidLimits,
    #[error("local signer is outside the active committee")]
    UnknownLocalSigner,
    #[error("round is already finalized")]
    Finalized,
    #[error("round view counter overflowed")]
    ViewOverflow,
    #[error("stored local round recovery state is inconsistent")]
    InvalidRecoveryState,
    #[error("incoming consensus data is older than the retained view window")]
    StaleView,
    #[error("incoming consensus data is too far ahead of the local view")]
    FutureView,
    #[error("vote belongs to another round")]
    WrongVoteContext,
    #[error("vote phase is not valid in a cut round")]
    WrongVotePhase,
    #[error("proposal belongs to another round")]
    WrongProposalContext,
    #[error("duplicate vote")]
    DuplicateVote,
    #[error("validator equivocated in one vote slot")]
    Equivocation,
    #[error("local signer conflicts with its recorded vote intent")]
    LocalVoteConflict,
    #[error("recovered vote is not signed by the local signer")]
    RecoveredVoteNotLocal,
    #[error("duplicate proposal")]
    DuplicateProposal,
    #[error("proposer equivocated in one view")]
    ProposalEquivocation,
    #[error("local vote does not match the pending round action")]
    UnexpectedLocalVote,
    #[error("a precommit cannot time out before a local precommit intent exists")]
    PrecommitPending,
    #[error("a prevote cannot time out before a local prevote intent exists")]
    PrevotePending,
    #[error("a prevote timeout requires authenticated quorum power in the current view")]
    PrevoteQuorumPending,
    #[error("a precommit timeout requires authenticated quorum power in the current view")]
    PrecommitQuorumPending,
    #[error("conflicting quorum certificates were observed")]
    ConflictingQuorum,
    #[error("committee weight arithmetic overflowed")]
    WeightArithmetic,
    #[error(transparent)]
    Proposal(#[from] ProposalError),
    #[error(transparent)]
    Vote(#[from] VoteError),
    #[error(transparent)]
    Certificate(#[from] CertificateError),
    #[error(transparent)]
    Priority(#[from] ProposerPriorityError),
}

#[derive(Clone, Debug)]
pub struct RoundState {
    context: RoundContext,
    committee: ActiveCommittee,
    schedule: ViewSchedule,
    local_signer_index: u32,
    limits: RoundLimits,
    view: u64,
    proposals: BTreeMap<u64, Proposal>,
    prevotes: BTreeMap<u64, VoteSet>,
    precommits: BTreeMap<u64, VoteSet>,
    prevote_certificates: BTreeMap<u64, Certificate>,
    precommit_certificates: BTreeMap<u64, Certificate>,
    local_prevotes: BTreeMap<u64, Hash384>,
    local_precommits: BTreeMap<u64, Hash384>,
    proposal_timeouts: BTreeSet<u64>,
    prevote_timeouts: BTreeSet<u64>,
    locked: Option<LockedValue>,
    valid: Option<ValidValue>,
    finalized: Option<Certificate>,
    finality_emitted: bool,
}

/// Proposer schedule for the current height; lookahead is bounded by the view window.
#[derive(Clone, Debug)]
struct ViewSchedule {
    current_view: u64,
    current_priority: ProposerPriorityState,
    completed_leaders: BTreeMap<u64, Hash384>,
}

#[derive(Clone, Debug, Default)]
struct VoteSet {
    votes: BTreeMap<u32, Vote>,
    total_weight: u128,
    weights_by_value: BTreeMap<Hash384, u128>,
    quorum: Option<Hash384>,
}

impl RoundLimits {
    /// Local retention limits for one height; views themselves are unbounded `u64` counters.
    pub fn new(retained_views: u64, max_future_view_delta: u64) -> Result<Self, RoundError> {
        if retained_views == 0 || max_future_view_delta >= retained_views {
            return Err(RoundError::InvalidLimits);
        }
        Ok(Self {
            retained_views,
            max_future_view_delta,
        })
    }

    pub const fn retained_views(self) -> u64 {
        self.retained_views
    }

    pub const fn max_future_view_delta(self) -> u64 {
        self.max_future_view_delta
    }
}

impl ViewSchedule {
    fn new(priority: ProposerPriorityState) -> Self {
        Self {
            current_view: 0,
            current_priority: priority,
            completed_leaders: BTreeMap::new(),
        }
    }

    fn expected_proposer(
        &self,
        committee: &ActiveCommittee,
        view: u64,
    ) -> Result<Hash384, ProposerPriorityError> {
        if view < self.current_view {
            return self
                .completed_leaders
                .get(&view)
                .copied()
                .ok_or(ProposerPriorityError::ViewLimit);
        }

        let steps = view
            .checked_sub(self.current_view)
            .and_then(|offset| offset.checked_add(1))
            .ok_or(ProposerPriorityError::ViewOverflow)?;
        let mut priority = self.current_priority.clone();
        let mut leader = None;
        for _ in 0..steps {
            let advance = priority.advance(committee)?;
            leader = Some(advance.leader());
            priority = advance.into_next();
        }
        leader.ok_or(ProposerPriorityError::EmptyCommittee)
    }

    fn advance(&mut self, committee: &ActiveCommittee) -> Result<(), ProposerPriorityError> {
        let advance = self.current_priority.advance(committee)?;
        self.completed_leaders
            .insert(self.current_view, advance.leader());
        self.current_priority = advance.into_next();
        self.current_view = self
            .current_view
            .checked_add(1)
            .ok_or(ProposerPriorityError::ViewOverflow)?;
        Ok(())
    }

    fn retain_from(&mut self, minimum_view: u64) {
        self.completed_leaders
            .retain(|view, _| *view >= minimum_view);
    }
}

impl LockedValue {
    pub const fn new(value_digest: Hash384, view: u64) -> Self {
        Self { value_digest, view }
    }

    pub const fn value_digest(self) -> Hash384 {
        self.value_digest
    }

    pub const fn view(self) -> u64 {
        self.view
    }
}

impl ValidValue {
    pub const fn new(value_digest: Hash384, view: u64) -> Self {
        Self { value_digest, view }
    }

    pub const fn value_digest(self) -> Hash384 {
        self.value_digest
    }

    pub const fn view(self) -> u64 {
        self.view
    }
}

impl RoundRecoveryState {
    pub fn new(
        context: RoundContext,
        validator_set_id: Hash384,
        view: u64,
        priority: Vec<u8>,
        completed_leaders: Vec<(u64, Hash384)>,
        locked: Option<LockedValue>,
        valid: Option<ValidValue>,
    ) -> Self {
        Self {
            context,
            validator_set_id,
            view,
            priority,
            completed_leaders,
            locked,
            valid,
        }
    }

    pub const fn context(&self) -> RoundContext {
        self.context
    }

    pub const fn validator_set_id(&self) -> Hash384 {
        self.validator_set_id
    }

    pub const fn view(&self) -> u64 {
        self.view
    }

    pub fn priority(&self) -> &[u8] {
        &self.priority
    }

    pub fn completed_leaders(&self) -> &[(u64, Hash384)] {
        &self.completed_leaders
    }

    pub const fn locked(&self) -> Option<LockedValue> {
        self.locked
    }

    pub const fn valid(&self) -> Option<ValidValue> {
        self.valid
    }
}

#[path = "round_view_sync.rs"]
mod view_sync;

#[cfg(test)]
#[path = "tests/round.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/round_view_sync.rs"]
mod view_sync_tests;
