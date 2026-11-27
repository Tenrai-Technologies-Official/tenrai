use super::{
    AvailabilityBatchLimits, AvailabilityReceipt, AvailabilityReceiptError, CUT_COMMITMENT_BYTES,
    Certificate, CertificateError, CutCandidate, CutCommitment, CutValidationError, PROPOSAL_BYTES,
    ParentPrecommitReceipt, ParentPrecommitReceiptError, Proposal, ProposalError,
    STATE_COMMITMENT_BYTES, StateCommitment, VOTE_BODY_BYTES, VoteBody, VotePhase, polc_digest,
};
use crate::{
    RuleSchedule,
    pos::{CutTransitionProof, CutTransitionProofError, MAX_CUT_TRANSITION_PROOF_BYTES},
    tsp2::cut_items::{TSP2_CUT_ITEMS_MAX_BYTES, Tsp2CutItems, Tsp2CutItemsError},
};
use std::collections::BTreeSet;
use tenrai_auth::ML_DSA65_SIGNATURE_BYTES;
use tenrai_primitives::Hash384;
use tenrai_wire::Decoder;
use thiserror::Error;

pub const PROPOSAL_ENVELOPE_VERSION: u16 = 3;

const POLC_NONE: u8 = 0;
const POLC_PRESENT: u8 = 1;
/// Starts the section a proposal has only when its cut runs private items, so every other proposal
/// keeps its bytes.
const PRIVATE_ITEMS: u8 = 1;
const FIXED_ENVELOPE_BYTES: usize =
    2 + PROPOSAL_BYTES + CUT_COMMITMENT_BYTES + STATE_COMMITMENT_BYTES;
const CERTIFICATE_SIGNATURE_BYTES: usize = 4 + ML_DSA65_SIGNATURE_BYTES;

/// Decode bounds derived from the finalized consensus profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProposalEnvelopeLimits {
    max_registration_ids: u32,
    availability_limits: AvailabilityBatchLimits,
    max_availability_signers: u32,
    max_polc_bytes: usize,
    max_polc_signers: u32,
    max_parent_precommit_signers: u32,
}

/// A proposal and the candidate data needed to verify or fetch it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProposalEnvelope {
    proposal: Proposal,
    candidate: CutCandidate,
    parent_precommit_receipt: ParentPrecommitReceipt,
    transition: CutTransitionProof,
    registration_ids: Vec<Hash384>,
    availability_receipt: AvailabilityReceipt,
    polc: Option<Certificate>,
    private: Tsp2CutItems,
}

/// The parts of a proposal envelope before they are checked against each other.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProposalEnvelopeParts {
    pub proposal: Proposal,
    pub candidate: CutCandidate,
    pub parent_precommit_receipt: ParentPrecommitReceipt,
    pub transition: CutTransitionProof,
    pub registration_ids: Vec<Hash384>,
    pub availability_receipt: AvailabilityReceipt,
    pub polc: Option<Certificate>,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum ProposalEnvelopeError {
    #[error("proposal envelope uses an unsupported version")]
    UnsupportedVersion,
    #[error("proposal envelope is not canonically encoded")]
    NonCanonicalEncoding,
    #[error("proposal envelope exceeds its decode bound")]
    EnvelopeLimit,
    #[error("proposal envelope bound arithmetic overflowed")]
    LimitArithmetic,
    #[error("proposal does not bind the enclosed cut candidate")]
    CandidateMismatch,
    #[error("proposal height does not match the candidate commitment")]
    ProposalHeightMismatch,
    #[error("cut transition proof does not match the candidate commitment")]
    TransitionMismatch,
    #[error("cut commitment does not bind the parent precommit receipt")]
    ParentPrecommitReceiptMismatch,
    #[error("proposal registrations exceed the profile limit")]
    RegistrationLimit,
    #[error("proposal contains a zero registration ID")]
    ZeroRegistration,
    #[error("proposal repeats a registration ID")]
    DuplicateRegistration,
    #[error("cut commitment does not bind the certified availability outcome")]
    AvailabilityOutcomeMismatch,
    #[error("cut commitment does not bind the certified availability certificate")]
    AvailabilityCertificateMismatch,
    #[error("certified availability context does not match the cut candidate")]
    AvailabilityContextMismatch,
    #[error("proposal proof-of-lock-change exceeds the byte limit")]
    PolcByteLimit,
    #[error("proposal proof-of-lock-change exceeds the signer limit")]
    PolcSignerLimit,
    #[error("proposal proof-of-lock-change tag is invalid")]
    PolcTag,
    #[error("proposal requires a proof-of-lock-change")]
    MissingPolc,
    #[error("proposal carries an unexpected proof-of-lock-change")]
    UnexpectedPolc,
    #[error("proposal proof-of-lock-change digest does not match")]
    PolcDigestMismatch,
    #[error("proposal proof-of-lock-change does not match the proposal context")]
    PolcVoteBodyMismatch,
    #[error("proposal payload is invalid: {0}")]
    Proposal(#[from] ProposalError),
    #[error("cut candidate is invalid: {0}")]
    Candidate(#[from] CutValidationError),
    #[error("cut transition proof is invalid: {0}")]
    Transition(#[from] CutTransitionProofError),
    #[error("certified availability receipt is invalid: {0}")]
    AvailabilityReceipt(#[from] AvailabilityReceiptError),
    #[error("parent precommit receipt is invalid: {0}")]
    ParentPrecommitReceipt(#[from] ParentPrecommitReceiptError),
    #[error("proposal proof-of-lock-change is invalid: {0}")]
    Certificate(#[from] CertificateError),
    #[error("proposal private section is malformed")]
    PrivateSection,
    #[error("proposal names invalid private items: {0}")]
    PrivateItems(#[from] Tsp2CutItemsError),
}

impl ProposalEnvelopeLimits {
    pub const fn new(
        max_registration_ids: u32,
        availability_limits: AvailabilityBatchLimits,
        max_availability_signers: u32,
        max_polc_bytes: usize,
        max_polc_signers: u32,
        max_parent_precommit_signers: u32,
    ) -> Self {
        Self {
            max_registration_ids,
            availability_limits,
            max_availability_signers,
            max_polc_bytes,
            max_polc_signers,
            max_parent_precommit_signers,
        }
    }

    /// Limits that every proposal of the chain meets, whichever rule set it follows.
    pub fn for_rules(rules: RuleSchedule) -> Result<Self, ProposalEnvelopeError> {
        let profile = rules.widest();
        let committee = rules.widest_committee_limits();
        let max_polc_signers = committee.max_active_validators;
        let max_parent_precommit_signers = committee.max_active_validators;
        let signer_bytes = usize::try_from(max_polc_signers)
            .map_err(|_| ProposalEnvelopeError::LimitArithmetic)?
            .checked_mul(CERTIFICATE_SIGNATURE_BYTES)
            .ok_or(ProposalEnvelopeError::LimitArithmetic)?;
        let max_polc_bytes = VOTE_BODY_BYTES
            .checked_add(4)
            .and_then(|bytes| bytes.checked_add(signer_bytes))
            .ok_or(ProposalEnvelopeError::LimitArithmetic)?;
        Ok(Self::new(
            profile.admission().registration_limits().blocks,
            profile.availability_batch_limits(),
            max_polc_signers,
            max_polc_bytes,
            max_polc_signers,
            max_parent_precommit_signers,
        ))
    }

    pub const fn max_registration_ids(self) -> u32 {
        self.max_registration_ids
    }

    pub const fn availability_limits(self) -> AvailabilityBatchLimits {
        self.availability_limits
    }

    pub const fn max_availability_signers(self) -> u32 {
        self.max_availability_signers
    }

    pub const fn max_polc_bytes(self) -> usize {
        self.max_polc_bytes
    }

    pub const fn max_polc_signers(self) -> u32 {
        self.max_polc_signers
    }

    pub const fn max_parent_precommit_signers(self) -> u32 {
        self.max_parent_precommit_signers
    }

    /// Maximum accepted wire size before parsing variable-length fields.
    pub fn max_encoded_bytes(self) -> Result<usize, ProposalEnvelopeError> {
        let registrations = usize::try_from(self.max_registration_ids)
            .map_err(|_| ProposalEnvelopeError::LimitArithmetic)?
            .checked_mul(48)
            .ok_or(ProposalEnvelopeError::LimitArithmetic)?;
        let availability_receipt = self.max_availability_receipt_bytes()?;
        let parent_precommit_receipt = self.max_parent_precommit_receipt_bytes()?;
        FIXED_ENVELOPE_BYTES
            .checked_add(4)
            .and_then(|bytes| bytes.checked_add(parent_precommit_receipt))
            .and_then(|bytes| bytes.checked_add(4))
            .and_then(|bytes| bytes.checked_add(MAX_CUT_TRANSITION_PROOF_BYTES))
            .and_then(|bytes| bytes.checked_add(4))
            .and_then(|bytes| bytes.checked_add(registrations))
            .and_then(|bytes| bytes.checked_add(4))
            .and_then(|bytes| bytes.checked_add(availability_receipt))
            .and_then(|bytes| bytes.checked_add(1))
            .and_then(|bytes| bytes.checked_add(4))
            .and_then(|bytes| bytes.checked_add(self.max_polc_bytes))
            .and_then(|bytes| bytes.checked_add(1))
            .and_then(|bytes| bytes.checked_add(TSP2_CUT_ITEMS_MAX_BYTES))
            .ok_or(ProposalEnvelopeError::LimitArithmetic)
    }

    fn max_availability_receipt_bytes(self) -> Result<usize, ProposalEnvelopeError> {
        let bytes = AvailabilityReceipt::max_encoded_bytes(
            self.availability_limits,
            self.max_availability_signers,
        )?;
        let bytes = usize::try_from(bytes).map_err(|_| ProposalEnvelopeError::LimitArithmetic)?;
        u32::try_from(bytes).map_err(|_| ProposalEnvelopeError::LimitArithmetic)?;
        Ok(bytes)
    }

    fn max_parent_precommit_receipt_bytes(self) -> Result<usize, ProposalEnvelopeError> {
        let bytes =
            ParentPrecommitReceipt::maximum_encoded_bytes(self.max_parent_precommit_signers)?;
        u32::try_from(bytes).map_err(|_| ProposalEnvelopeError::LimitArithmetic)?;
        Ok(bytes)
    }
}

impl ProposalEnvelope {
    pub fn new(
        parts: ProposalEnvelopeParts,
        limits: ProposalEnvelopeLimits,
    ) -> Result<Self, ProposalEnvelopeError> {
        let ProposalEnvelopeParts {
            proposal,
            candidate,
            parent_precommit_receipt,
            transition,
            registration_ids,
            availability_receipt,
            polc,
        } = parts;
        if proposal.body().candidate_id() != candidate.id() {
            return Err(ProposalEnvelopeError::CandidateMismatch);
        }
        if proposal.body().height() != candidate.commitment().height() {
            return Err(ProposalEnvelopeError::ProposalHeightMismatch);
        }
        let parent_precommit_receipt = ParentPrecommitReceipt::from_bytes(
            &parent_precommit_receipt.encode(),
            limits.max_parent_precommit_signers(),
        )?;
        if candidate.commitment().parent_precommit_receipt_id() != parent_precommit_receipt.id() {
            return Err(ProposalEnvelopeError::ParentPrecommitReceiptMismatch);
        }
        if candidate.commitment().transition_id() != transition.transition_id() {
            return Err(ProposalEnvelopeError::TransitionMismatch);
        }
        transition.encode()?;
        validate_registration_ids(&registration_ids, limits)?;
        let availability_receipt = AvailabilityReceipt::from_bytes(
            &availability_receipt.encode(),
            limits.availability_limits(),
            limits.max_availability_signers(),
        )?;
        validate_availability_receipt(&candidate, &availability_receipt)?;
        validate_polc(&proposal, polc.as_ref(), limits)?;

        Ok(Self {
            proposal,
            candidate,
            parent_precommit_receipt,
            transition,
            registration_ids,
            availability_receipt,
            polc,
            private: Tsp2CutItems::default(),
        })
    }

    /// The envelope of a cut that runs these private items. The candidate binds their effects, so
    /// a voter that builds the cut from other items gets another candidate.
    #[must_use]
    pub fn with_private(mut self, private: Tsp2CutItems) -> Self {
        self.private = private;
        self
    }

    pub fn from_bytes(
        bytes: &[u8],
        limits: ProposalEnvelopeLimits,
    ) -> Result<Self, ProposalEnvelopeError> {
        if bytes.len() > limits.max_encoded_bytes()? {
            return Err(ProposalEnvelopeError::EnvelopeLimit);
        }

        let mut decoder = Decoder::new(bytes);
        if decoder
            .u16()
            .map_err(|_| ProposalEnvelopeError::NonCanonicalEncoding)?
            != PROPOSAL_ENVELOPE_VERSION
        {
            return Err(ProposalEnvelopeError::UnsupportedVersion);
        }

        let proposal = Proposal::from_bytes(
            &decoder
                .fixed::<PROPOSAL_BYTES>()
                .map_err(|_| ProposalEnvelopeError::NonCanonicalEncoding)?,
        )?;
        let commitment = CutCommitment::from_bytes(
            &decoder
                .fixed::<CUT_COMMITMENT_BYTES>()
                .map_err(|_| ProposalEnvelopeError::NonCanonicalEncoding)?,
        )
        .map_err(|_| ProposalEnvelopeError::NonCanonicalEncoding)?;
        let state = StateCommitment::from_bytes(
            &decoder
                .fixed::<STATE_COMMITMENT_BYTES>()
                .map_err(|_| ProposalEnvelopeError::NonCanonicalEncoding)?,
        )
        .map_err(|_| ProposalEnvelopeError::NonCanonicalEncoding)?;
        let candidate = CutCandidate::new(commitment, state)?;

        let parent_precommit_receipt = ParentPrecommitReceipt::from_bytes(
            decoder
                .length_prefixed(limits.max_parent_precommit_receipt_bytes()?)
                .map_err(|_| ProposalEnvelopeError::EnvelopeLimit)?,
            limits.max_parent_precommit_signers(),
        )?;

        let transition = CutTransitionProof::from_bytes(
            decoder
                .length_prefixed(MAX_CUT_TRANSITION_PROOF_BYTES)
                .map_err(|_| ProposalEnvelopeError::NonCanonicalEncoding)?,
        )?;

        let registration_count = decoder
            .u32()
            .map_err(|_| ProposalEnvelopeError::NonCanonicalEncoding)?;
        if registration_count > limits.max_registration_ids() {
            return Err(ProposalEnvelopeError::RegistrationLimit);
        }
        let registration_count = usize::try_from(registration_count)
            .map_err(|_| ProposalEnvelopeError::RegistrationLimit)?;
        let registration_bytes = registration_count
            .checked_mul(48)
            .ok_or(ProposalEnvelopeError::NonCanonicalEncoding)?;
        if registration_bytes > decoder.remaining() {
            return Err(ProposalEnvelopeError::NonCanonicalEncoding);
        }
        let mut registration_ids = Vec::new();
        registration_ids
            .try_reserve_exact(registration_count)
            .map_err(|_| ProposalEnvelopeError::EnvelopeLimit)?;
        for _ in 0..registration_count {
            registration_ids.push(
                decoder
                    .hash384()
                    .map_err(|_| ProposalEnvelopeError::NonCanonicalEncoding)?,
            );
        }

        let availability_receipt = AvailabilityReceipt::from_bytes(
            decoder
                .length_prefixed(limits.max_availability_receipt_bytes()?)
                .map_err(|_| ProposalEnvelopeError::EnvelopeLimit)?,
            limits.availability_limits(),
            limits.max_availability_signers(),
        )?;

        let polc = match decoder
            .u8()
            .map_err(|_| ProposalEnvelopeError::NonCanonicalEncoding)?
        {
            POLC_NONE => None,
            POLC_PRESENT => {
                let encoded = decoder
                    .length_prefixed(limits.max_polc_bytes())
                    .map_err(|_| ProposalEnvelopeError::PolcByteLimit)?;
                let certificate = Certificate::from_bytes(encoded, limits.max_polc_signers())
                    .map_err(|error| match error {
                        CertificateError::TooManySigners => ProposalEnvelopeError::PolcSignerLimit,
                        other => ProposalEnvelopeError::Certificate(other),
                    })?;
                Some(certificate)
            }
            _ => return Err(ProposalEnvelopeError::PolcTag),
        };
        let private = if decoder.is_finished() {
            Tsp2CutItems::default()
        } else {
            if decoder
                .u8()
                .map_err(|_| ProposalEnvelopeError::NonCanonicalEncoding)?
                != PRIVATE_ITEMS
            {
                return Err(ProposalEnvelopeError::NonCanonicalEncoding);
            }
            let rest = decoder
                .bytes(decoder.remaining())
                .map_err(|_| ProposalEnvelopeError::NonCanonicalEncoding)?;
            let items = Tsp2CutItems::from_bytes(rest)?;
            // A proposal without private items has no section at all.
            if items.is_empty() {
                return Err(ProposalEnvelopeError::PrivateSection);
            }
            items
        };

        decoder
            .ensure_finished()
            .map_err(|_| ProposalEnvelopeError::NonCanonicalEncoding)?;
        Ok(Self::new(
            ProposalEnvelopeParts {
                proposal,
                candidate,
                parent_precommit_receipt,
                transition,
                registration_ids,
                availability_receipt,
                polc,
            },
            limits,
        )?
        .with_private(private))
    }

    pub fn encode(&self) -> Result<Vec<u8>, ProposalEnvelopeError> {
        let transition = self.transition.encode()?;
        let parent_precommit_receipt = self.parent_precommit_receipt.encode();
        let parent_precommit_receipt_len = u32::try_from(parent_precommit_receipt.len())
            .map_err(|_| ProposalEnvelopeError::LimitArithmetic)?;
        let registration_count = u32::try_from(self.registration_ids.len())
            .map_err(|_| ProposalEnvelopeError::RegistrationLimit)?;
        let registration_bytes = self
            .registration_ids
            .len()
            .checked_mul(48)
            .ok_or(ProposalEnvelopeError::LimitArithmetic)?;
        let availability_receipt = self.availability_receipt.encode();
        let availability_receipt_len = u32::try_from(availability_receipt.len())
            .map_err(|_| ProposalEnvelopeError::LimitArithmetic)?;
        let polc = self.polc.as_ref().map(Certificate::encode);
        let polc_bytes = match polc.as_ref() {
            Some(encoded) => 4_usize
                .checked_add(encoded.len())
                .ok_or(ProposalEnvelopeError::LimitArithmetic)?,
            None => 0,
        };
        let capacity = FIXED_ENVELOPE_BYTES
            .checked_add(4)
            .and_then(|length| length.checked_add(parent_precommit_receipt.len()))
            .and_then(|length| length.checked_add(4))
            .and_then(|length| length.checked_add(transition.len()))
            .and_then(|length| length.checked_add(4))
            .and_then(|length| length.checked_add(registration_bytes))
            .and_then(|length| length.checked_add(4))
            .and_then(|length| length.checked_add(availability_receipt.len()))
            .and_then(|length| length.checked_add(1))
            .and_then(|length| length.checked_add(polc_bytes))
            .ok_or(ProposalEnvelopeError::LimitArithmetic)?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(capacity)
            .map_err(|_| ProposalEnvelopeError::EnvelopeLimit)?;
        bytes.extend_from_slice(&PROPOSAL_ENVELOPE_VERSION.to_be_bytes());
        bytes.extend_from_slice(&self.proposal.encode());
        bytes.extend_from_slice(&self.candidate.commitment().encode());
        bytes.extend_from_slice(&self.candidate.state().encode());
        bytes.extend_from_slice(&parent_precommit_receipt_len.to_be_bytes());
        bytes.extend_from_slice(&parent_precommit_receipt);
        bytes.extend_from_slice(
            &u32::try_from(transition.len())
                .map_err(|_| ProposalEnvelopeError::LimitArithmetic)?
                .to_be_bytes(),
        );
        bytes.extend_from_slice(&transition);
        bytes.extend_from_slice(&registration_count.to_be_bytes());
        for registration_id in &self.registration_ids {
            bytes.extend_from_slice(registration_id.as_bytes());
        }
        bytes.extend_from_slice(&availability_receipt_len.to_be_bytes());
        bytes.extend_from_slice(&availability_receipt);
        match polc {
            None => bytes.push(POLC_NONE),
            Some(encoded) => {
                bytes.push(POLC_PRESENT);
                bytes.extend_from_slice(
                    &u32::try_from(encoded.len())
                        .map_err(|_| ProposalEnvelopeError::PolcByteLimit)?
                        .to_be_bytes(),
                );
                bytes.extend_from_slice(&encoded);
            }
        }
        if !self.private.is_empty() {
            bytes.push(PRIVATE_ITEMS);
            bytes.extend_from_slice(&self.private.encode());
        }
        Ok(bytes)
    }

    pub fn proposal(&self) -> &Proposal {
        &self.proposal
    }

    pub const fn candidate(&self) -> CutCandidate {
        self.candidate
    }

    pub fn parent_precommit_receipt(&self) -> &ParentPrecommitReceipt {
        &self.parent_precommit_receipt
    }

    pub fn transition(&self) -> &CutTransitionProof {
        &self.transition
    }

    pub fn registration_ids(&self) -> &[Hash384] {
        &self.registration_ids
    }

    pub fn availability_receipt(&self) -> &AvailabilityReceipt {
        &self.availability_receipt
    }

    pub fn polc(&self) -> Option<&Certificate> {
        self.polc.as_ref()
    }

    /// The private items the proposed cut runs; empty for almost every cut.
    pub fn private(&self) -> &Tsp2CutItems {
        &self.private
    }
}

fn validate_registration_ids(
    registration_ids: &[Hash384],
    limits: ProposalEnvelopeLimits,
) -> Result<(), ProposalEnvelopeError> {
    if u32::try_from(registration_ids.len())
        .map_err(|_| ProposalEnvelopeError::RegistrationLimit)?
        > limits.max_registration_ids()
    {
        return Err(ProposalEnvelopeError::RegistrationLimit);
    }
    let mut seen = BTreeSet::new();
    for registration_id in registration_ids {
        if *registration_id == Hash384::ZERO {
            return Err(ProposalEnvelopeError::ZeroRegistration);
        }
        if !seen.insert(*registration_id) {
            return Err(ProposalEnvelopeError::DuplicateRegistration);
        }
    }
    Ok(())
}

fn validate_availability_receipt(
    candidate: &CutCandidate,
    receipt: &AvailabilityReceipt,
) -> Result<(), ProposalEnvelopeError> {
    let commitment = candidate.commitment();
    if commitment.availability_outcome_id() != receipt.outcome().id() {
        return Err(ProposalEnvelopeError::AvailabilityOutcomeMismatch);
    }
    if commitment.availability_certificate_id() == Hash384::ZERO
        || commitment.availability_certificate_id() != receipt.certificate_id()
    {
        return Err(ProposalEnvelopeError::AvailabilityCertificateMismatch);
    }
    let context = receipt.outcome().context();
    if context.chain_id() != commitment.chain_id()
        || context.protocol_version() != commitment.protocol_version()
        || context.params_hash() != commitment.params_hash()
        || context.validator_set_id() != commitment.validator_set_id()
        || context.target_height() != commitment.height()
    {
        return Err(ProposalEnvelopeError::AvailabilityContextMismatch);
    }
    Ok(())
}

fn validate_polc(
    proposal: &Proposal,
    polc: Option<&Certificate>,
    limits: ProposalEnvelopeLimits,
) -> Result<(), ProposalEnvelopeError> {
    match (proposal.body().valid_round(), polc) {
        (None, None) => Ok(()),
        (None, Some(_)) => Err(ProposalEnvelopeError::UnexpectedPolc),
        (Some(_), None) => Err(ProposalEnvelopeError::MissingPolc),
        (Some(round), Some(certificate)) => {
            if u32::try_from(certificate.signatures().len())
                .map_err(|_| ProposalEnvelopeError::PolcSignerLimit)?
                > limits.max_polc_signers()
            {
                return Err(ProposalEnvelopeError::PolcSignerLimit);
            }
            if certificate.encode().len() > limits.max_polc_bytes() {
                return Err(ProposalEnvelopeError::PolcByteLimit);
            }
            if polc_digest(certificate) != proposal.body().polc_digest() {
                return Err(ProposalEnvelopeError::PolcDigestMismatch);
            }
            let expected = VoteBody::new(
                proposal.body().chain_id(),
                proposal.body().protocol_version(),
                proposal.body().validator_set_id(),
                proposal.body().height(),
                round,
                VotePhase::Prevote,
                proposal.body().candidate_id(),
            );
            (certificate.body() == expected)
                .then_some(())
                .ok_or(ProposalEnvelopeError::PolcVoteBodyMismatch)
        }
    }
}

#[cfg(test)]
#[path = "tests/proposal_envelope.rs"]
mod tests;
