use tenrai_primitives::{
    Hash384,
    params::{
        consensus::{
            MAX_REGISTRATION_BLOCK_CAP, WORK_AUTHORIZATIONS, WORK_BODY_BYTES, WORK_PAYLOAD_MASS,
        },
        staking::MAX_VALIDATOR_RECORDS,
    },
};
use tenrai_traidag::pos::{
    CUT_TRANSITION_PROOF_HEADER_BYTES, CutTransitionProof, CutTransitionProofError,
    MAX_CUT_TRANSITION_PROOF_BYTES,
};
use tenrai_traidag::{
    AVAILABILITY_OUTCOME_HEADER_BYTES, AVAILABILITY_PROPOSAL_BODY_FRAME_BYTES,
    AVAILABILITY_PROPOSAL_TRAILER_BYTES, AVAILABILITY_RECEIPT_FRAME_BYTES,
    AVAILABILITY_VOTE_BODY_BYTES, AvailabilityBatchLimits, AvailabilityReceipt,
    AvailabilityReceiptError, CUT_COMMITMENT_BYTES, Certificate, CertificateError, CutCandidate,
    CutCommitment, CutCommitmentError, CutValidationError, PARENT_PRECOMMIT_RECEIPT_MIN_BYTES,
    ParentPrecommitReceipt, ParentPrecommitReceiptError, STATE_COMMITMENT_BYTES, StateCommitment,
    StateCommitmentError, VOTE_BODY_BYTES, VOTE_BYTES, VotePhase,
};
use thiserror::Error;

const RECORD_LENGTH_PREFIX_BYTES: usize = 4;

pub const RAW_CERTIFIED_CUT_RECORD_PREFIX_BYTES: usize =
    CUT_COMMITMENT_BYTES + STATE_COMMITMENT_BYTES;
pub const RAW_CERTIFIED_CUT_RECORD_MIN_BYTES: usize = RAW_CERTIFIED_CUT_RECORD_PREFIX_BYTES
    + RECORD_LENGTH_PREFIX_BYTES
    + VOTE_BODY_BYTES
    + 4
    + RECORD_LENGTH_PREFIX_BYTES
    + AVAILABILITY_RECEIPT_FRAME_BYTES
    + AVAILABILITY_PROPOSAL_BODY_FRAME_BYTES
    + AVAILABILITY_OUTCOME_HEADER_BYTES
    + 4
    + AVAILABILITY_PROPOSAL_TRAILER_BYTES
    + AVAILABILITY_VOTE_BODY_BYTES
    + 4
    + RECORD_LENGTH_PREFIX_BYTES
    + CUT_TRANSITION_PROOF_HEADER_BYTES
    + RECORD_LENGTH_PREFIX_BYTES
    + PARENT_PRECOMMIT_RECEIPT_MIN_BYTES;

/// Parsed storage bytes. Certificate signatures have not been verified here.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RawCertifiedCutRecord {
    candidate: CutCandidate,
    certificate: Certificate,
    availability_receipt: AvailabilityReceipt,
    transition_proof: CutTransitionProof,
    parent_precommit_receipt: ParentPrecommitReceipt,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum RawCertifiedCutRecordError {
    #[error("certified cut record is truncated")]
    Truncated,
    #[error("certified cut record exceeds the configured signer limit")]
    SignerLimit,
    #[error("configured signer limit cannot be represented on this platform")]
    LimitOverflow,
    #[error("stored cut commitment is malformed: {0}")]
    Commitment(#[from] CutCommitmentError),
    #[error("stored state commitment is malformed: {0}")]
    State(#[from] StateCommitmentError),
    #[error("stored cut candidate is inconsistent: {0}")]
    Candidate(#[from] CutValidationError),
    #[error("stored certificate is malformed: {0}")]
    Certificate(#[from] CertificateError),
    #[error("stored availability receipt is malformed: {0}")]
    AvailabilityReceipt(#[from] AvailabilityReceiptError),
    #[error("stored cut transition proof is malformed: {0}")]
    TransitionProof(#[from] CutTransitionProofError),
    #[error("stored parent precommit receipt is malformed: {0}")]
    ParentPrecommitReceipt(#[from] ParentPrecommitReceiptError),
    #[error("stored parent precommit receipt is not canonically encoded")]
    ParentPrecommitReceiptCanonical,
    #[error("stored cut transition proof exceeds the protocol bound")]
    TransitionProofLimit,
    #[error("stored certificate does not bind the cut candidate")]
    CertificateBinding,
    #[error("stored availability receipt does not bind the cut candidate")]
    AvailabilityReceiptBinding,
    #[error("stored parent precommit receipt does not bind the cut candidate")]
    ParentPrecommitReceiptBinding,
    #[error("stored cut does not match its database key")]
    CutIdMismatch,
    #[error("certified cut record has trailing bytes")]
    TrailingBytes,
}

impl RawCertifiedCutRecord {
    pub fn new(
        candidate: CutCandidate,
        certificate: Certificate,
        availability_receipt: AvailabilityReceipt,
        transition_proof: CutTransitionProof,
        parent_precommit_receipt: ParentPrecommitReceipt,
    ) -> Result<Self, RawCertifiedCutRecordError> {
        validate_certificate_binding(candidate, &certificate)?;
        let availability_receipt = AvailabilityReceipt::from_bytes(
            &availability_receipt.encode(),
            maximum_availability_limits()?,
            MAX_VALIDATOR_RECORDS,
        )?;
        validate_availability_receipt_binding(candidate, &availability_receipt)?;
        transition_proof.encode()?;
        let parent_precommit_receipt = ParentPrecommitReceipt::from_bytes(
            &parent_precommit_receipt.encode(),
            MAX_VALIDATOR_RECORDS,
        )?;
        validate_parent_precommit_receipt_binding(candidate, &parent_precommit_receipt)?;
        Ok(Self {
            candidate,
            certificate,
            availability_receipt,
            transition_proof,
            parent_precommit_receipt,
        })
    }

    pub fn decode(
        bytes: &[u8],
        max_signers: u32,
        expected_cut_id: Option<Hash384>,
    ) -> Result<Self, RawCertifiedCutRecordError> {
        Self::decode_with_limits(
            bytes,
            max_signers,
            maximum_availability_limits()?,
            expected_cut_id,
        )
    }

    pub fn decode_with_limits(
        bytes: &[u8],
        max_signers: u32,
        availability_limits: AvailabilityBatchLimits,
        expected_cut_id: Option<Hash384>,
    ) -> Result<Self, RawCertifiedCutRecordError> {
        if bytes.len() > max_encoded_bytes(max_signers, availability_limits)? {
            return Err(RawCertifiedCutRecordError::SignerLimit);
        }
        if bytes.len() < RAW_CERTIFIED_CUT_RECORD_MIN_BYTES {
            return Err(RawCertifiedCutRecordError::Truncated);
        }

        let commitment_end = CUT_COMMITMENT_BYTES;
        let state_end = commitment_end + STATE_COMMITMENT_BYTES;
        let commitment = CutCommitment::from_bytes(&bytes[..commitment_end])?;
        let state = StateCommitment::from_bytes(&bytes[commitment_end..state_end])?;
        let candidate = CutCandidate::new(commitment, state)?;
        let mut offset = state_end;

        let certificate_length = read_length(bytes, &mut offset)?;
        let maximum_certificate_bytes = max_certificate_bytes(max_signers)?;
        if certificate_length > maximum_certificate_bytes {
            return Err(RawCertifiedCutRecordError::SignerLimit);
        }
        let certificate = Certificate::from_bytes(
            take_segment(bytes, &mut offset, certificate_length)?,
            max_signers,
        )?;

        let availability_receipt_length = read_length(bytes, &mut offset)?;
        if availability_receipt_length
            > max_availability_receipt_bytes(availability_limits, max_signers)?
        {
            return Err(RawCertifiedCutRecordError::SignerLimit);
        }
        let availability_receipt = AvailabilityReceipt::from_bytes(
            take_segment(bytes, &mut offset, availability_receipt_length)?,
            availability_limits,
            max_signers,
        )?;

        let transition_proof_length = read_length(bytes, &mut offset)?;
        if transition_proof_length > MAX_CUT_TRANSITION_PROOF_BYTES {
            return Err(RawCertifiedCutRecordError::TransitionProofLimit);
        }
        let transition_proof = CutTransitionProof::from_bytes(take_segment(
            bytes,
            &mut offset,
            transition_proof_length,
        )?)?;

        let parent_precommit_receipt_length = read_length(bytes, &mut offset)?;
        if parent_precommit_receipt_length > max_parent_precommit_receipt_bytes(max_signers)? {
            return Err(RawCertifiedCutRecordError::SignerLimit);
        }
        let parent_precommit_receipt_bytes =
            take_segment(bytes, &mut offset, parent_precommit_receipt_length)?;
        let parent_precommit_receipt =
            ParentPrecommitReceipt::from_bytes(parent_precommit_receipt_bytes, max_signers)?;
        if parent_precommit_receipt.encode() != parent_precommit_receipt_bytes {
            return Err(RawCertifiedCutRecordError::ParentPrecommitReceiptCanonical);
        }
        if offset != bytes.len() {
            return Err(RawCertifiedCutRecordError::TrailingBytes);
        }

        validate_certificate_binding(candidate, &certificate)?;
        validate_availability_receipt_binding(candidate, &availability_receipt)?;
        transition_proof.encode()?;
        validate_parent_precommit_receipt_binding(candidate, &parent_precommit_receipt)?;
        let record = Self {
            candidate,
            certificate,
            availability_receipt,
            transition_proof,
            parent_precommit_receipt,
        };

        if expected_cut_id.is_some_and(|cut_id| cut_id != record.cut_id()) {
            return Err(RawCertifiedCutRecordError::CutIdMismatch);
        }
        Ok(record)
    }

    pub fn encode(&self) -> Vec<u8> {
        let certificate = self.certificate.encode();
        let availability_receipt = self.availability_receipt.encode();
        let transition_proof = self
            .transition_proof
            .encode()
            .expect("raw certified cut records contain bounded transition proofs");
        let parent_precommit_receipt = self.parent_precommit_receipt.encode();
        let mut bytes = Vec::with_capacity(
            RAW_CERTIFIED_CUT_RECORD_PREFIX_BYTES
                + RECORD_LENGTH_PREFIX_BYTES
                + certificate.len()
                + RECORD_LENGTH_PREFIX_BYTES
                + availability_receipt.len()
                + RECORD_LENGTH_PREFIX_BYTES
                + transition_proof.len()
                + RECORD_LENGTH_PREFIX_BYTES
                + parent_precommit_receipt.len(),
        );
        bytes.extend_from_slice(&self.candidate.commitment().encode());
        bytes.extend_from_slice(&self.candidate.state().encode());
        append_length(&mut bytes, certificate.len());
        bytes.extend_from_slice(&certificate);
        append_length(&mut bytes, availability_receipt.len());
        bytes.extend_from_slice(&availability_receipt);
        append_length(&mut bytes, transition_proof.len());
        bytes.extend_from_slice(&transition_proof);
        append_length(&mut bytes, parent_precommit_receipt.len());
        bytes.extend_from_slice(&parent_precommit_receipt);
        bytes
    }

    pub const fn candidate(&self) -> CutCandidate {
        self.candidate
    }

    pub fn certificate(&self) -> &Certificate {
        &self.certificate
    }

    pub fn availability_receipt(&self) -> &AvailabilityReceipt {
        &self.availability_receipt
    }

    pub fn transition_proof(&self) -> &CutTransitionProof {
        &self.transition_proof
    }

    pub fn parent_precommit_receipt(&self) -> &ParentPrecommitReceipt {
        &self.parent_precommit_receipt
    }

    pub fn cut_id(&self) -> Hash384 {
        self.candidate.id()
    }
}

fn append_length(bytes: &mut Vec<u8>, length: usize) {
    bytes.extend_from_slice(
        &u32::try_from(length)
            .expect("certified cut record fields fit the wire length prefix")
            .to_be_bytes(),
    );
}

fn read_length(bytes: &[u8], offset: &mut usize) -> Result<usize, RawCertifiedCutRecordError> {
    let end = offset
        .checked_add(RECORD_LENGTH_PREFIX_BYTES)
        .ok_or(RawCertifiedCutRecordError::Truncated)?;
    let length_bytes = bytes
        .get(*offset..end)
        .ok_or(RawCertifiedCutRecordError::Truncated)?;
    *offset = end;
    usize::try_from(u32::from_be_bytes(
        length_bytes
            .try_into()
            .expect("certified cut record length prefix has fixed width"),
    ))
    .map_err(|_| RawCertifiedCutRecordError::LimitOverflow)
}

fn take_segment<'a>(
    bytes: &'a [u8],
    offset: &mut usize,
    length: usize,
) -> Result<&'a [u8], RawCertifiedCutRecordError> {
    let end = offset
        .checked_add(length)
        .ok_or(RawCertifiedCutRecordError::Truncated)?;
    let segment = bytes
        .get(*offset..end)
        .ok_or(RawCertifiedCutRecordError::Truncated)?;
    *offset = end;
    Ok(segment)
}

fn max_certificate_bytes(max_signers: u32) -> Result<usize, RawCertifiedCutRecordError> {
    let signers =
        usize::try_from(max_signers).map_err(|_| RawCertifiedCutRecordError::LimitOverflow)?;
    VOTE_BODY_BYTES
        .checked_add(4)
        .and_then(|bytes| bytes.checked_add(signers.checked_mul(VOTE_BYTES - VOTE_BODY_BYTES)?))
        .ok_or(RawCertifiedCutRecordError::LimitOverflow)
}

fn max_encoded_bytes(
    max_signers: u32,
    availability_limits: AvailabilityBatchLimits,
) -> Result<usize, RawCertifiedCutRecordError> {
    let certificate = max_certificate_bytes(max_signers)?;
    let availability_receipt = max_availability_receipt_bytes(availability_limits, max_signers)?;
    let parent_precommit_receipt = max_parent_precommit_receipt_bytes(max_signers)?;
    RAW_CERTIFIED_CUT_RECORD_PREFIX_BYTES
        .checked_add(RECORD_LENGTH_PREFIX_BYTES)
        .and_then(|bytes| bytes.checked_add(certificate))
        .and_then(|bytes| bytes.checked_add(RECORD_LENGTH_PREFIX_BYTES))
        .and_then(|bytes| bytes.checked_add(availability_receipt))
        .and_then(|bytes| bytes.checked_add(RECORD_LENGTH_PREFIX_BYTES))
        .and_then(|bytes| bytes.checked_add(MAX_CUT_TRANSITION_PROOF_BYTES))
        .and_then(|bytes| bytes.checked_add(RECORD_LENGTH_PREFIX_BYTES))
        .and_then(|bytes| bytes.checked_add(parent_precommit_receipt))
        .ok_or(RawCertifiedCutRecordError::LimitOverflow)
}

fn max_parent_precommit_receipt_bytes(
    max_signers: u32,
) -> Result<usize, RawCertifiedCutRecordError> {
    ParentPrecommitReceipt::maximum_encoded_bytes(max_signers).map_err(Into::into)
}

fn max_availability_receipt_bytes(
    availability_limits: AvailabilityBatchLimits,
    max_signers: u32,
) -> Result<usize, RawCertifiedCutRecordError> {
    usize::try_from(AvailabilityReceipt::max_encoded_bytes(
        availability_limits,
        max_signers,
    )?)
    .map_err(|_| RawCertifiedCutRecordError::LimitOverflow)
}

fn maximum_availability_limits() -> Result<AvailabilityBatchLimits, RawCertifiedCutRecordError> {
    let entries = u64::from(MAX_REGISTRATION_BLOCK_CAP);
    let encoded_bytes = entries
        .checked_mul(
            u64::try_from(WORK_BODY_BYTES)
                .map_err(|_| RawCertifiedCutRecordError::LimitOverflow)?,
        )
        .ok_or(RawCertifiedCutRecordError::LimitOverflow)?;
    let logical_mass = entries
        .checked_mul(WORK_PAYLOAD_MASS)
        .ok_or(RawCertifiedCutRecordError::LimitOverflow)?;
    let authorizations = MAX_REGISTRATION_BLOCK_CAP
        .checked_mul(WORK_AUTHORIZATIONS)
        .ok_or(RawCertifiedCutRecordError::LimitOverflow)?;
    Ok(AvailabilityBatchLimits {
        max_entries: MAX_REGISTRATION_BLOCK_CAP,
        max_encoded_bytes: encoded_bytes,
        max_logical_mass: logical_mass,
        max_authorizations: authorizations,
    })
}

fn validate_certificate_binding(
    candidate: CutCandidate,
    certificate: &Certificate,
) -> Result<(), RawCertifiedCutRecordError> {
    let commitment = candidate.commitment();
    let vote = certificate.body();
    if vote.chain_id() != commitment.chain_id()
        || vote.protocol_version() != commitment.protocol_version()
        || vote.validator_set_id() != commitment.validator_set_id()
        || vote.height() != commitment.height()
        || vote.phase() != VotePhase::Precommit
        || vote.value_digest() != candidate.id()
    {
        return Err(RawCertifiedCutRecordError::CertificateBinding);
    }
    Ok(())
}

fn validate_availability_receipt_binding(
    candidate: CutCandidate,
    availability_receipt: &AvailabilityReceipt,
) -> Result<(), RawCertifiedCutRecordError> {
    let commitment = candidate.commitment();
    let context = availability_receipt.outcome().context();
    if commitment.availability_certificate_id() == Hash384::ZERO
        || commitment.availability_certificate_id() != availability_receipt.certificate_id()
        || commitment.availability_outcome_id() != availability_receipt.outcome().id()
        || commitment.chain_id() != context.chain_id()
        || commitment.protocol_version() != context.protocol_version()
        || commitment.params_hash() != context.params_hash()
        || commitment.validator_set_id() != context.validator_set_id()
        || commitment.height() != context.target_height()
        || commitment.previous_cut_id() != context.predecessor_cut_id()
    {
        return Err(RawCertifiedCutRecordError::AvailabilityReceiptBinding);
    }
    Ok(())
}

fn validate_parent_precommit_receipt_binding(
    candidate: CutCandidate,
    parent_precommit_receipt: &ParentPrecommitReceipt,
) -> Result<(), RawCertifiedCutRecordError> {
    if candidate.commitment().parent_precommit_receipt_id() != parent_precommit_receipt.id() {
        return Err(RawCertifiedCutRecordError::ParentPrecommitReceiptBinding);
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn test_availability_receipt(
    chain_id: Hash384,
    protocol_version: u16,
    params_hash: Hash384,
    predecessor_height: u64,
    predecessor_cut_id: Hash384,
    validator_set_id: Hash384,
    target_height: u64,
) -> AvailabilityReceipt {
    use tenrai_auth::{
        ML_DSA65_SIGNATURE_BYTES, ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed,
    };
    use tenrai_traidag::{
        AvailabilityCertificate, AvailabilityCertificateSignature, AvailabilityOutcome,
        AvailabilityOutcomeContext, AvailabilityProposal, AvailabilityVoteBody,
        AvailabilityVotePhase,
    };

    let limits = AvailabilityBatchLimits {
        max_entries: 0,
        max_encoded_bytes: 0,
        max_logical_mass: 0,
        max_authorizations: 0,
    };
    let context = AvailabilityOutcomeContext::new(
        chain_id,
        protocol_version,
        params_hash,
        predecessor_height,
        predecessor_cut_id,
        Hash384([1; 48]),
        Hash384([2; 48]),
        validator_set_id,
        target_height,
    );
    let outcome = AvailabilityOutcome::new(context, Vec::new(), limits).unwrap();
    let certificate = AvailabilityCertificate::new(
        AvailabilityVoteBody::new(
            context.chain_id(),
            context.protocol_version(),
            context.params_hash(),
            context.validator_set_id(),
            context.predecessor_height(),
            context.predecessor_cut_id(),
            context.predecessor_state_root(),
            context.target_height(),
            0,
            AvailabilityVotePhase::Precommit,
            outcome.id(),
        ),
        vec![AvailabilityCertificateSignature {
            signer_index: 0,
            signature: [3; ML_DSA65_SIGNATURE_BYTES],
        }],
    )
    .unwrap();
    let proposal = AvailabilityProposal::sign(
        outcome,
        0,
        0,
        &MlDsa65KeygenSeed::from_bytes([71; 32]),
        [72; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();
    AvailabilityReceipt::new(proposal, certificate, limits, 1).unwrap()
}

#[cfg(test)]
#[path = "tests/certified_record.rs"]
mod tests;
