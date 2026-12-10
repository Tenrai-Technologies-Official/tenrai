use super::{
    ActiveCommittee, CUT_COMMITMENT_BYTES, Certificate, CertificateError, CutCommitment,
    STATE_COMMITMENT_BYTES, StateCommitment, VoteBody, VotePhase,
};
use crate::RuleSetId;
#[cfg(test)]
use crate::pos::PendingExitQueue;
use tenrai_primitives::Hash384;
use thiserror::Error;

pub const FINALIZED_HEAD_RECORD_BYTES: usize = 258;

/// A transition whose commitments agree before certificate verification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CutCandidate {
    commitment: CutCommitment,
    state: StateCommitment,
}

/// The durable summary used to validate the next certified transition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FinalizedHead {
    chain_id: Hash384,
    protocol_version: u16,
    height: u64,
    pacing_slot: u64,
    cut_id: Hash384,
    state_root: Hash384,
    validator_set_id: Hash384,
    params_hash: Hash384,
}

/// A parsed durable head record, not proof that the cut was certified.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecodedFinalizedHeadRecord {
    head: FinalizedHead,
}

/// A cut candidate authenticated by the committee that was in office at its height.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CertifiedCut {
    candidate: CutCandidate,
    certificate: Certificate,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum CutValidationError {
    #[error("cut and state protocol versions differ")]
    ProtocolVersion,
    #[error("cut and state heights differ")]
    Height,
    #[error("cut and state parameter hashes differ")]
    Parameters,
    #[error("cut does not follow the rules of its height")]
    Rules,
    #[error("cut post-state root does not match the state commitment")]
    StateRoot,
    #[error("cut does not follow the finalized head")]
    Predecessor,
    #[error("cut height does not advance the finalized head")]
    NonContiguousHeight,
    #[error("cut pacing slot is not the next finalized slot")]
    NonContiguousPacingSlot,
    #[error("cut validator set does not match the active committee")]
    Committee,
    #[error("certificate validation failed: {0}")]
    Certificate(#[from] CertificateError),
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum FinalizedHeadRecordError {
    #[error("finalized head record has the wrong length")]
    WrongLength,
    #[error("finalized head record does not match the certified cut")]
    CertifiedCutMismatch,
}

impl CutCandidate {
    pub fn new(
        commitment: CutCommitment,
        state: StateCommitment,
    ) -> Result<Self, CutValidationError> {
        if commitment.protocol_version() != state.protocol_version() {
            return Err(CutValidationError::ProtocolVersion);
        }
        if commitment.height() != state.height() {
            return Err(CutValidationError::Height);
        }
        if commitment.params_hash() != state.params_hash() {
            return Err(CutValidationError::Parameters);
        }
        if commitment.post_state_root() != state.root() {
            return Err(CutValidationError::StateRoot);
        }
        Ok(Self { commitment, state })
    }

    pub const fn commitment(self) -> CutCommitment {
        self.commitment
    }

    pub const fn state(self) -> StateCommitment {
        self.state
    }

    pub fn id(&self) -> Hash384 {
        self.commitment.id()
    }

    /// The commitment and the state it commits, without a certificate.
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(CUT_COMMITMENT_BYTES + STATE_COMMITMENT_BYTES);
        bytes.extend_from_slice(&self.commitment.encode());
        bytes.extend_from_slice(&self.state.encode());
        bytes
    }

    /// None unless `bytes` are exactly a commitment and the state it commits.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != CUT_COMMITMENT_BYTES + STATE_COMMITMENT_BYTES {
            return None;
        }
        let (commitment, state) = bytes.split_at(CUT_COMMITMENT_BYTES);
        let commitment = CutCommitment::from_bytes(commitment).ok()?;
        let state = StateCommitment::from_bytes(state).ok()?;
        Self::new(commitment, state).ok()
    }

    /// Whether this cut follows `previous` under `rules`, the rules of its own height.
    pub fn validate_successor(
        &self,
        previous: FinalizedHead,
        rules: RuleSetId,
    ) -> Result<(), CutValidationError> {
        self.follows(previous)?;
        if self.commitment.rules() != rules {
            return Err(CutValidationError::Rules);
        }
        Ok(())
    }

    /// Chain, parent, height and pacing slot continue `previous`. The rules are checked apart,
    /// because the cut that activates an upgrade names other rules than its parent.
    pub(crate) fn follows(&self, previous: FinalizedHead) -> Result<(), CutValidationError> {
        if self.commitment.chain_id() != previous.chain_id
            || self.commitment.previous_cut_id() != previous.cut_id
        {
            return Err(CutValidationError::Predecessor);
        }
        if previous.height.checked_add(1) != Some(self.commitment.height()) {
            return Err(CutValidationError::NonContiguousHeight);
        }
        if previous.pacing_slot.checked_add(1) != Some(self.commitment.pacing_slot()) {
            return Err(CutValidationError::NonContiguousPacingSlot);
        }
        Ok(())
    }
}

impl FinalizedHead {
    pub fn encode(self) -> [u8; FINALIZED_HEAD_RECORD_BYTES] {
        let mut bytes = [0; FINALIZED_HEAD_RECORD_BYTES];
        bytes[0..48].copy_from_slice(self.chain_id.as_bytes());
        bytes[48..50].copy_from_slice(&self.protocol_version.to_be_bytes());
        bytes[50..58].copy_from_slice(&self.height.to_be_bytes());
        bytes[58..66].copy_from_slice(&self.pacing_slot.to_be_bytes());
        bytes[66..114].copy_from_slice(self.cut_id.as_bytes());
        bytes[114..162].copy_from_slice(self.state_root.as_bytes());
        bytes[162..210].copy_from_slice(self.validator_set_id.as_bytes());
        bytes[210..258].copy_from_slice(self.params_hash.as_bytes());
        bytes
    }

    /// Parses storage bytes without treating them as a verified finality proof.
    pub fn decode_record(
        bytes: &[u8],
    ) -> Result<DecodedFinalizedHeadRecord, FinalizedHeadRecordError> {
        let bytes: &[u8; FINALIZED_HEAD_RECORD_BYTES] = bytes
            .try_into()
            .map_err(|_| FinalizedHeadRecordError::WrongLength)?;
        Ok(DecodedFinalizedHeadRecord {
            head: Self {
                chain_id: Hash384(bytes[0..48].try_into().expect("fixed finalized head field")),
                protocol_version: u16::from_be_bytes(
                    bytes[48..50]
                        .try_into()
                        .expect("fixed finalized head field"),
                ),
                height: u64::from_be_bytes(
                    bytes[50..58]
                        .try_into()
                        .expect("fixed finalized head field"),
                ),
                pacing_slot: u64::from_be_bytes(
                    bytes[58..66]
                        .try_into()
                        .expect("fixed finalized head field"),
                ),
                cut_id: Hash384(
                    bytes[66..114]
                        .try_into()
                        .expect("fixed finalized head field"),
                ),
                state_root: Hash384(
                    bytes[114..162]
                        .try_into()
                        .expect("fixed finalized head field"),
                ),
                validator_set_id: Hash384(
                    bytes[162..210]
                        .try_into()
                        .expect("fixed finalized head field"),
                ),
                params_hash: Hash384(
                    bytes[210..258]
                        .try_into()
                        .expect("fixed finalized head field"),
                ),
            },
        })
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

    pub const fn pacing_slot(self) -> u64 {
        self.pacing_slot
    }

    pub const fn cut_id(self) -> Hash384 {
        self.cut_id
    }

    pub const fn state_root(self) -> Hash384 {
        self.state_root
    }

    pub const fn validator_set_id(self) -> Hash384 {
        self.validator_set_id
    }

    pub const fn params_hash(self) -> Hash384 {
        self.params_hash
    }

    /// The rules this head was produced under.
    pub const fn rules(self) -> crate::RuleSetId {
        crate::RuleSetId {
            protocol_version: self.protocol_version,
            params_hash: self.params_hash,
        }
    }

    /// Structural conversion only; the certificate and predecessor still need checking.
    pub fn from_candidate(candidate: CutCandidate) -> Self {
        let commitment = candidate.commitment;
        Self {
            chain_id: commitment.chain_id(),
            protocol_version: commitment.protocol_version(),
            height: commitment.height(),
            pacing_slot: commitment.pacing_slot(),
            cut_id: candidate.id(),
            state_root: commitment.post_state_root(),
            validator_set_id: commitment.validator_set_id(),
            params_hash: commitment.params_hash(),
        }
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) const fn test_head(
        chain_id: Hash384,
        protocol_version: u16,
        height: u64,
        cut_id: Hash384,
        state_root: Hash384,
        validator_set_id: Hash384,
        params_hash: Hash384,
    ) -> Self {
        Self {
            chain_id,
            protocol_version,
            height,
            pacing_slot: 0,
            cut_id,
            state_root,
            validator_set_id,
            params_hash,
        }
    }
}

impl DecodedFinalizedHeadRecord {
    pub fn encode(self) -> [u8; FINALIZED_HEAD_RECORD_BYTES] {
        self.head.encode()
    }

    pub const fn chain_id(self) -> Hash384 {
        self.head.chain_id()
    }

    pub const fn protocol_version(self) -> u16 {
        self.head.protocol_version()
    }

    pub const fn height(self) -> u64 {
        self.head.height()
    }

    pub const fn pacing_slot(self) -> u64 {
        self.head.pacing_slot()
    }

    pub const fn cut_id(self) -> Hash384 {
        self.head.cut_id()
    }

    pub const fn state_root(self) -> Hash384 {
        self.head.state_root()
    }

    pub const fn validator_set_id(self) -> Hash384 {
        self.head.validator_set_id()
    }

    pub const fn params_hash(self) -> Hash384 {
        self.head.params_hash()
    }

    pub const fn rules(self) -> crate::RuleSetId {
        self.head.rules()
    }

    /// Returns the structurally decoded head.
    ///
    /// Callers that need consensus authority must still bind it to a verified cut.
    pub const fn into_head(self) -> FinalizedHead {
        self.head
    }

    /// Restores a head only when it agrees with an already verified cut.
    pub fn resolve(
        self,
        certified: &CertifiedCut,
    ) -> Result<FinalizedHead, FinalizedHeadRecordError> {
        let head = certified.head();
        if self.head != head {
            return Err(FinalizedHeadRecordError::CertifiedCutMismatch);
        }
        Ok(head)
    }
}

impl CertifiedCut {
    pub(crate) fn validate_certificate(
        candidate: CutCandidate,
        certificate: &Certificate,
        previous: FinalizedHead,
        rules: RuleSetId,
        committee: &ActiveCommittee,
    ) -> Result<(), CutValidationError> {
        candidate.validate_successor(previous, rules)?;
        let commitment = candidate.commitment;
        if commitment.validator_set_id() != committee.validator_set_id() {
            return Err(CutValidationError::Committee);
        }

        certificate.verify_expected(committee, precommit(candidate, certificate))?;
        Ok(())
    }

    /// Checks the committee signature for this chain and rules. Only the cut height is verified.
    pub(crate) fn validate_detached_certificate(
        candidate: CutCandidate,
        certificate: &Certificate,
        chain_id: Hash384,
        rules: RuleSetId,
        committee: &ActiveCommittee,
    ) -> Result<(), CutValidationError> {
        let commitment = candidate.commitment;
        if commitment.chain_id() != chain_id {
            return Err(CutValidationError::Predecessor);
        }
        if commitment.rules() != rules {
            return Err(CutValidationError::Rules);
        }
        if commitment.validator_set_id() != committee.validator_set_id() {
            return Err(CutValidationError::Committee);
        }
        certificate.verify_expected(committee, precommit(candidate, certificate))?;
        Ok(())
    }

    /// Whether `candidate` follows `previous` under a later protocol version than `rules`, the
    /// newest a release knows for that height, and `committee` certified it: the chain moved on
    /// to rules of a later release.
    pub fn certifies_later_rules(
        candidate: CutCandidate,
        certificate: &Certificate,
        previous: FinalizedHead,
        rules: RuleSetId,
        committee: &ActiveCommittee,
    ) -> bool {
        let commitment = candidate.commitment;
        commitment.protocol_version() > rules.protocol_version
            && candidate.follows(previous).is_ok()
            && commitment.validator_set_id() == committee.validator_set_id()
            && certificate
                .verify_expected(committee, precommit(candidate, certificate))
                .is_ok()
    }

    pub(crate) fn verify(
        candidate: CutCandidate,
        certificate: Certificate,
        previous: FinalizedHead,
        rules: RuleSetId,
        committee: &ActiveCommittee,
    ) -> Result<Self, CutValidationError> {
        Self::validate_certificate(candidate, &certificate, previous, rules, committee)?;
        Ok(Self {
            candidate,
            certificate,
        })
    }

    pub const fn candidate(&self) -> CutCandidate {
        self.candidate
    }

    pub fn certificate(&self) -> &Certificate {
        &self.certificate
    }

    pub fn head(&self) -> FinalizedHead {
        FinalizedHead::from_candidate(self.candidate)
    }
}

/// The precommit a certificate for `candidate` signs, in the view the certificate names.
fn precommit(candidate: CutCandidate, certificate: &Certificate) -> VoteBody {
    let commitment = candidate.commitment;
    VoteBody::new(
        commitment.chain_id(),
        commitment.protocol_version(),
        commitment.validator_set_id(),
        commitment.height(),
        certificate.body().view(),
        VotePhase::Precommit,
        candidate.id(),
    )
}

#[cfg(test)]
#[path = "tests/certified.rs"]
mod tests;
