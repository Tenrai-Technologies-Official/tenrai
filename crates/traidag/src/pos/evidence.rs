use crate::{
    ActiveCommittee, GenesisDescriptor, RuleSchedule, Vote, VoteError, VotePhase,
    transaction::EquivocationEvidence,
};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use thiserror::Error;

/// Domain for the canonical identity of a vote-equivocation proof.
pub const EQUIVOCATION_EVIDENCE_DOMAIN: &[u8] = b"TRAI_EQUIVOCATION_EVIDENCE_V1";

/// A cut verifies at most one historical equivocation proof.
pub const MAX_EQUIVOCATION_EVIDENCE_PER_CUT: u8 = 1;

/// A committee selected from the evaluation state's retained evidence window.
#[derive(Clone, Debug)]
pub struct EvidenceCommitteeResolution {
    evaluation_height: u64,
    evidence_height: u64,
    committee: ActiveCommittee,
}

impl EvidenceCommitteeResolution {
    pub fn new(evaluation_height: u64, evidence_height: u64, committee: ActiveCommittee) -> Self {
        Self {
            evaluation_height,
            evidence_height,
            committee,
        }
    }

    pub const fn evaluation_height(&self) -> u64 {
        self.evaluation_height
    }

    pub const fn evidence_height(&self) -> u64 {
        self.evidence_height
    }

    pub fn committee(&self) -> &ActiveCommittee {
        &self.committee
    }
}

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum EvidenceCommitteeResolverError {
    #[error("the canonical historical committee is unavailable")]
    Unavailable,
    #[error("the canonical historical committee could not be verified")]
    Invalid,
}

/// Resolves a vote's committee from the evaluation state's retained evidence window.
pub trait EvidenceCommitteeResolver {
    fn resolve_evidence_committee(
        &self,
        evidence_height: u64,
    ) -> Result<Option<EvidenceCommitteeResolution>, EvidenceCommitteeResolverError>;
}

/// A proof that was checked against its historical certified committee.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedEquivocation {
    evidence: EquivocationEvidence,
    evidence_id: Hash384,
    validator_id: Hash384,
    validator_set_id: Hash384,
    evidence_height: u64,
    committee: ActiveCommittee,
}

/// Parsed evidence identity used before the selected proof is verified.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct EvidenceCandidate {
    evidence_id: Hash384,
    validator_id: Hash384,
    validator_set_id: Hash384,
    evidence_height: u64,
}

/// Result of the lightweight check performed while preparing a cut.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum EvidenceInspection {
    Candidate(EvidenceCandidate),
    OutsideWindow,
}

impl EvidenceCandidate {
    pub(crate) const fn validator_id(self) -> Hash384 {
        self.validator_id
    }

    #[cfg(test)]
    pub(crate) const fn from_verified_for_test(evidence: &VerifiedEquivocation) -> Self {
        Self {
            evidence_id: evidence.evidence_id,
            validator_id: evidence.validator_id,
            validator_set_id: evidence.validator_set_id,
            evidence_height: evidence.evidence_height,
        }
    }
}

/// Bounded slash data carried from PoS execution into settlement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct AppliedSlash {
    validator_id: Hash384,
    self_bond_position_id: Hash384,
    evidence_id: Hash384,
    evidence_height: u64,
    position_index_root: Hash384,
    position_count: u32,
    burned_principal_atoms: u128,
}

impl AppliedSlash {
    pub(crate) fn new(
        validator_id: Hash384,
        self_bond_position_id: Hash384,
        evidence_id: Hash384,
        evidence_height: u64,
        position_index_root: Hash384,
        position_count: u32,
        burned_principal_atoms: u128,
    ) -> Self {
        Self {
            validator_id,
            self_bond_position_id,
            evidence_id,
            evidence_height,
            position_index_root,
            position_count,
            burned_principal_atoms,
        }
    }

    pub(crate) const fn validator_id(self) -> Hash384 {
        self.validator_id
    }

    pub(crate) const fn self_bond_position_id(self) -> Hash384 {
        self.self_bond_position_id
    }

    pub(crate) const fn evidence_id(self) -> Hash384 {
        self.evidence_id
    }

    pub(crate) const fn evidence_height(self) -> u64 {
        self.evidence_height
    }

    pub(crate) const fn position_index_root(self) -> Hash384 {
        self.position_index_root
    }

    pub(crate) const fn position_count(self) -> u32 {
        self.position_count
    }

    pub(crate) const fn burned_principal_atoms(self) -> u128 {
        self.burned_principal_atoms
    }
}

impl VerifiedEquivocation {
    pub const fn evidence_id(&self) -> Hash384 {
        self.evidence_id
    }

    pub const fn validator_id(&self) -> Hash384 {
        self.validator_id
    }

    pub const fn validator_set_id(&self) -> Hash384 {
        self.validator_set_id
    }

    pub const fn evidence_height(&self) -> u64 {
        self.evidence_height
    }

    pub fn evidence(&self) -> &EquivocationEvidence {
        &self.evidence
    }

    pub(crate) fn matches_candidate(&self, candidate: EvidenceCandidate) -> bool {
        self.evidence_id == candidate.evidence_id
            && self.validator_id == candidate.validator_id
            && self.validator_set_id == candidate.validator_set_id
            && self.evidence_height == candidate.evidence_height
    }

    /// Rechecks both conflicting messages and signatures during cut execution.
    pub(crate) fn reverify(&self, chain_id: Hash384) -> Result<(), EvidenceVerificationError> {
        let checked = verify_messages(chain_id, &self.evidence, &self.committee)?;
        if checked.evidence_id != self.evidence_id
            || checked.validator_id != self.validator_id
            || checked.validator_set_id != self.validator_set_id
            || checked.evidence_height != self.evidence_height
        {
            return Err(EvidenceVerificationError::Identity);
        }
        Ok(())
    }
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum EvidenceVerificationError {
    #[error("evidence is not in its one canonical byte ordering")]
    NonCanonical,
    #[error("evidence contains malformed vote bytes")]
    MalformedVote,
    #[error("evidence vote height has no canonical predecessor")]
    GenesisHeight,
    #[error("evidence votes belong to another chain or protocol")]
    Profile,
    #[error("evidence votes do not share one consensus context")]
    Context,
    #[error("evidence is outside the canonical finalized-height window")]
    OutsideWindow,
    #[error("the evidence vote phase is not slashable")]
    UnsupportedPhase,
    #[error("evidence votes do not conflict")]
    NonConflicting,
    #[error("evidence committee does not match the signed validator set")]
    Committee,
    #[error("evidence committee resolution belongs to another evaluation context")]
    ResolutionContext,
    #[error("evidence no longer matches its verified identity")]
    Identity,
    #[error(transparent)]
    Resolver(#[from] EvidenceCommitteeResolverError),
    #[error(transparent)]
    Vote(#[from] VoteError),
}

/// Two signed votes of one signer for different values in one slot, in canonical order;
/// `None` when the pair is not slashable evidence.
pub fn equivocation_evidence(first: &Vote, second: &Vote) -> Option<EquivocationEvidence> {
    let (left, right) = (first.body(), second.body());
    if first.signer_index() != second.signer_index()
        || left.chain_id() != right.chain_id()
        || left.protocol_version() != right.protocol_version()
        || left.validator_set_id() != right.validator_set_id()
        || left.height() != right.height()
        || left.view() != right.view()
        || left.phase() != right.phase()
        || left.phase() == VotePhase::Handoff
        || left.height() == 0
        || left.value_digest() == right.value_digest()
    {
        return None;
    }
    let (first, second) = (first.encode(), second.encode());
    Some(if first < second {
        EquivocationEvidence::vote(first, second)
    } else {
        EquivocationEvidence::vote(second, first)
    })
}

/// Verifies two ordered signed votes against the committee at `height - 1`.
pub fn verify_equivocation(
    rules: RuleSchedule,
    genesis: GenesisDescriptor,
    evaluation_height: u64,
    resolver: &dyn EvidenceCommitteeResolver,
    evidence: &EquivocationEvidence,
) -> Result<VerifiedEquivocation, EvidenceVerificationError> {
    verify_equivocation_with_expiry(rules, genesis, evaluation_height, resolver, evidence, false)?
        .ok_or(EvidenceVerificationError::OutsideWindow)
}

/// Work can still carry a fully authorized transaction whose evidence has permanently expired.
/// Such evidence supplies no authenticated validator identity and may not be used to slash.
pub(crate) fn verify_work_equivocation(
    rules: RuleSchedule,
    genesis: GenesisDescriptor,
    evaluation_height: u64,
    resolver: &dyn EvidenceCommitteeResolver,
    evidence: &EquivocationEvidence,
) -> Result<Option<VerifiedEquivocation>, EvidenceVerificationError> {
    verify_equivocation_with_expiry(rules, genesis, evaluation_height, resolver, evidence, true)
}

fn verify_equivocation_with_expiry(
    rules: RuleSchedule,
    genesis: GenesisDescriptor,
    evaluation_height: u64,
    resolver: &dyn EvidenceCommitteeResolver,
    evidence: &EquivocationEvidence,
    allow_expiry: bool,
) -> Result<Option<VerifiedEquivocation>, EvidenceVerificationError> {
    let (first, _) = parse_and_compare(rules.chain_id(), evidence)?;
    let evidence_height = first.body().height();
    require_rules_of_height(rules, &first)?;
    if !evidence_is_within_window(
        evaluation_height,
        evidence_height,
        evidence_window(rules, evaluation_height),
    ) {
        // Age grows under each rule set, so check its first applicable height. An
        // upgrade that widens the window may otherwise turn an expired proof active.
        if allow_expiry
            && evidence_height < evaluation_height
            && !rules.upgrades().iter().any(|upgrade| {
                upgrade.height() > evaluation_height
                    && evidence_is_within_window(
                        upgrade.height(),
                        evidence_height,
                        upgrade
                            .profile()
                            .unbonding_policy()
                            .evidence_window_finalized_cuts(),
                    )
            })
        {
            return if rules.starts_from(genesis) {
                Ok(None)
            } else {
                Err(EvidenceVerificationError::ResolutionContext)
            };
        }
        return Err(EvidenceVerificationError::OutsideWindow);
    }
    let committee =
        resolve_committee(rules, genesis, resolver, evaluation_height, evidence_height)?;
    let checked = verify_messages(rules.chain_id(), evidence, &committee)?;
    Ok(Some(VerifiedEquivocation {
        evidence: evidence.clone(),
        evidence_id: checked.evidence_id,
        validator_id: checked.validator_id,
        validator_set_id: checked.validator_set_id,
        evidence_height: checked.evidence_height,
        committee,
    }))
}

/// Resolves the evidence target without verifying signatures; raw-work admission already did.
pub(crate) fn inspect_equivocation(
    rules: RuleSchedule,
    genesis: GenesisDescriptor,
    evaluation_height: u64,
    resolver: &dyn EvidenceCommitteeResolver,
    evidence: &EquivocationEvidence,
) -> Result<EvidenceInspection, EvidenceVerificationError> {
    let (first, _) = parse_and_compare(rules.chain_id(), evidence)?;
    let body = first.body();
    require_rules_of_height(rules, &first)?;
    if !evidence_is_within_window(
        evaluation_height,
        body.height(),
        evidence_window(rules, evaluation_height),
    ) {
        return Ok(EvidenceInspection::OutsideWindow);
    }
    let committee = resolve_committee(rules, genesis, resolver, evaluation_height, body.height())?;
    if committee.validator_set_id() != body.validator_set_id() {
        return Err(EvidenceVerificationError::Committee);
    }
    let validator_id = committee
        .validator(first.signer_index())
        .ok_or(EvidenceVerificationError::Committee)?
        .validator_id;
    Ok(EvidenceInspection::Candidate(EvidenceCandidate {
        evidence_id: evidence_id(evidence),
        validator_id,
        validator_set_id: body.validator_set_id(),
        evidence_height: body.height(),
    }))
}

fn evidence_is_within_window(evaluation_height: u64, evidence_height: u64, window: u64) -> bool {
    evidence_height <= evaluation_height && evaluation_height - evidence_height <= window
}

/// The cut that judges the evidence sets how far back it reaches.
fn evidence_window(rules: RuleSchedule, evaluation_height: u64) -> u64 {
    rules
        .at(evaluation_height)
        .unbonding_policy()
        .evidence_window_finalized_cuts()
}

/// A vote counts at its height only under the protocol version this chain ran there. Votes for
/// other rules belong to another continuation of the chain.
fn require_rules_of_height(
    rules: RuleSchedule,
    vote: &Vote,
) -> Result<(), EvidenceVerificationError> {
    let body = vote.body();
    (body.protocol_version() == rules.id_at(body.height()).protocol_version)
        .then_some(())
        .ok_or(EvidenceVerificationError::Profile)
}

fn resolve_committee(
    rules: RuleSchedule,
    genesis: GenesisDescriptor,
    resolver: &dyn EvidenceCommitteeResolver,
    evaluation_height: u64,
    evidence_height: u64,
) -> Result<ActiveCommittee, EvidenceVerificationError> {
    if !rules.starts_from(genesis) {
        return Err(EvidenceVerificationError::ResolutionContext);
    }
    let resolution = resolver
        .resolve_evidence_committee(evidence_height)?
        .ok_or(EvidenceCommitteeResolverError::Unavailable)?;
    if resolution.evaluation_height() != evaluation_height
        || resolution.evidence_height() != evidence_height
    {
        return Err(EvidenceVerificationError::ResolutionContext);
    }
    Ok(resolution.committee().clone())
}

struct CheckedMessages {
    evidence_id: Hash384,
    validator_id: Hash384,
    validator_set_id: Hash384,
    evidence_height: u64,
}

fn verify_messages(
    chain_id: Hash384,
    evidence: &EquivocationEvidence,
    committee: &ActiveCommittee,
) -> Result<CheckedMessages, EvidenceVerificationError> {
    let (first, second) = parse_and_compare(chain_id, evidence)?;
    let body = first.body();
    if committee.validator_set_id() != body.validator_set_id() {
        return Err(EvidenceVerificationError::Committee);
    }
    first.verify(committee)?;
    second.verify(committee)?;
    let validator_id = committee
        .validator(first.signer_index())
        .ok_or(EvidenceVerificationError::Committee)?
        .validator_id;
    Ok(CheckedMessages {
        evidence_id: evidence_id(evidence),
        validator_id,
        validator_set_id: body.validator_set_id(),
        evidence_height: body.height(),
    })
}

fn parse_and_compare(
    chain_id: Hash384,
    evidence: &EquivocationEvidence,
) -> Result<(Vote, Vote), EvidenceVerificationError> {
    if !evidence.is_canonical() {
        return Err(EvidenceVerificationError::NonCanonical);
    }
    let first = Vote::from_bytes(evidence.first_message())
        .map_err(|_| EvidenceVerificationError::MalformedVote)?;
    let second = Vote::from_bytes(evidence.second_message())
        .map_err(|_| EvidenceVerificationError::MalformedVote)?;
    let first_body = first.body();
    let second_body = second.body();
    if first_body.height() == 0 {
        return Err(EvidenceVerificationError::GenesisHeight);
    }
    if first_body.chain_id() != chain_id || second_body.chain_id() != chain_id {
        return Err(EvidenceVerificationError::Profile);
    }
    if first_body.protocol_version() != second_body.protocol_version()
        || first_body.validator_set_id() != second_body.validator_set_id()
        || first_body.height() != second_body.height()
        || first_body.view() != second_body.view()
        || first_body.phase() != second_body.phase()
        || first.signer_index() != second.signer_index()
    {
        return Err(EvidenceVerificationError::Context);
    }
    // Handoff votes need descriptor context that two-vote evidence does not carry.
    if first_body.phase() == crate::VotePhase::Handoff {
        return Err(EvidenceVerificationError::UnsupportedPhase);
    }
    if first_body.value_digest() == second_body.value_digest() {
        return Err(EvidenceVerificationError::NonConflicting);
    }
    Ok((first, second))
}

fn evidence_id(evidence: &EquivocationEvidence) -> Hash384 {
    sha384_domain_hash(
        EQUIVOCATION_EVIDENCE_DOMAIN,
        &[evidence.first_message(), evidence.second_message()],
    )
}

#[cfg(test)]
pub(crate) fn verified_for_test(
    rules: crate::PaymentRules,
    evidence: EquivocationEvidence,
    committee: ActiveCommittee,
) -> Result<VerifiedEquivocation, EvidenceVerificationError> {
    let checked = verify_messages(rules.chain_id(), &evidence, &committee)?;
    Ok(VerifiedEquivocation {
        evidence,
        evidence_id: checked.evidence_id,
        validator_id: checked.validator_id,
        validator_set_id: checked.validator_set_id,
        evidence_height: checked.evidence_height,
        committee,
    })
}

#[cfg(test)]
#[path = "tests/evidence.rs"]
mod tests;
