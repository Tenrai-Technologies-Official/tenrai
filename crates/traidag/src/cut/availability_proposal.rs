use super::{
    AVAILABILITY_DESCRIPTOR_BYTES, AVAILABILITY_OUTCOME_HEADER_BYTES, ActiveCommittee,
    AvailabilityBatchLimits, AvailabilityOutcome, AvailabilityOutcomeError,
};
use crate::{Decoder, Encoder};
use tenrai_auth::{
    ML_DSA65_SIGNATURE_BYTES, ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed,
    MlDsa65PublicKey, MlDsa65Signature, SigningError,
};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use thiserror::Error;

pub const AVAILABILITY_PROPOSAL_DOMAIN: &[u8] = b"TRAI_AVAILABILITY_PROPOSAL_V1";
pub const AVAILABILITY_PROPOSAL_CONTEXT: &[u8] = b"TRAI/AVAILABILITY/PROPOSAL/1";
pub const AVAILABILITY_PROPOSAL_ID_DOMAIN: &[u8] = b"TRAI_AVAILABILITY_PROPOSAL_ID_V1";
pub const AVAILABILITY_PROPOSAL_BODY_FRAME_BYTES: usize = 12;
pub const AVAILABILITY_PROPOSAL_TRAILER_BYTES: usize = 4 + ML_DSA65_SIGNATURE_BYTES;
pub const AVAILABILITY_PROPOSAL_MIN_BYTES: usize =
    AVAILABILITY_PROPOSAL_BODY_FRAME_BYTES + AVAILABILITY_PROPOSAL_TRAILER_BYTES;

/// Signed availability set for one finality view.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AvailabilityProposalBody {
    outcome: AvailabilityOutcome,
    view: u64,
}

/// Availability proposal authenticated by an active committee member.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AvailabilityProposal {
    body: AvailabilityProposalBody,
    proposer_index: u32,
    signature: [u8; ML_DSA65_SIGNATURE_BYTES],
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum AvailabilityProposalError {
    #[error("availability proposal is not canonically encoded")]
    NonCanonicalEncoding,
    #[error("availability proposal exceeds its configured wire limit")]
    EncodingLimit,
    #[error("availability proposal validator set does not match the committee")]
    ValidatorSetMismatch,
    #[error("availability proposal signer is outside the active committee")]
    UnknownProposer,
    #[error("availability proposal ML-DSA verification failed")]
    Signature,
    #[error(transparent)]
    Outcome(#[from] AvailabilityOutcomeError),
    #[error("availability proposal signing failed: {0}")]
    Signing(#[from] SigningError),
}

impl AvailabilityProposalBody {
    pub fn new(outcome: AvailabilityOutcome, view: u64) -> Result<Self, AvailabilityProposalError> {
        if u32::try_from(outcome.encode().len()).is_err() {
            return Err(AvailabilityProposalError::EncodingLimit);
        }
        Ok(Self { outcome, view })
    }

    pub fn from_bytes(
        bytes: &[u8],
        limits: AvailabilityBatchLimits,
    ) -> Result<Self, AvailabilityProposalError> {
        if bytes.len() < AVAILABILITY_PROPOSAL_BODY_FRAME_BYTES {
            return Err(AvailabilityProposalError::NonCanonicalEncoding);
        }
        let outcome_len = u32::from_be_bytes(
            bytes[..4]
                .try_into()
                .expect("availability proposal outcome length is fixed"),
        );
        let outcome_len =
            usize::try_from(outcome_len).map_err(|_| AvailabilityProposalError::EncodingLimit)?;
        let outcome_end = 4_usize
            .checked_add(outcome_len)
            .ok_or(AvailabilityProposalError::NonCanonicalEncoding)?;
        let view_end = outcome_end
            .checked_add(8)
            .ok_or(AvailabilityProposalError::NonCanonicalEncoding)?;
        if view_end != bytes.len() {
            return Err(AvailabilityProposalError::NonCanonicalEncoding);
        }
        if u64::try_from(outcome_len).map_err(|_| AvailabilityProposalError::EncodingLimit)?
            > max_outcome_encoded_bytes(limits)?
        {
            return Err(AvailabilityProposalError::EncodingLimit);
        }

        let outcome = AvailabilityOutcome::from_bytes(&bytes[4..outcome_end], limits)?;
        let mut decoder = Decoder::new(&bytes[outcome_end..]);
        let view = decoder
            .u64()
            .map_err(|_| AvailabilityProposalError::NonCanonicalEncoding)?;
        decoder
            .ensure_finished()
            .map_err(|_| AvailabilityProposalError::NonCanonicalEncoding)?;
        Self::new(outcome, view)
    }

    pub fn encode(&self) -> Vec<u8> {
        let outcome = self.outcome.encode();
        let outcome_len = u32::try_from(outcome.len())
            .expect("availability proposal outcome length was checked at construction");
        let mut encoder = Encoder::default();
        encoder.u32(outcome_len);
        encoder.bytes(&outcome);
        encoder.u64(self.view);
        encoder.finish()
    }

    fn signable(&self, proposer_index: u32) -> Hash384 {
        let bytes = self.encode();
        let proposer_index = proposer_index.to_be_bytes();
        sha384_domain_hash(AVAILABILITY_PROPOSAL_DOMAIN, &[&bytes, &proposer_index])
    }

    pub fn outcome(&self) -> &AvailabilityOutcome {
        &self.outcome
    }

    pub const fn view(&self) -> u64 {
        self.view
    }
}

impl AvailabilityProposal {
    pub fn sign(
        outcome: AvailabilityOutcome,
        view: u64,
        proposer_index: u32,
        key: &MlDsa65KeygenSeed,
        signing_randomness: [u8; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    ) -> Result<Self, AvailabilityProposalError> {
        let body = AvailabilityProposalBody::new(outcome, view)?;
        Self::sign_body(body, proposer_index, key, signing_randomness)
    }

    /// Signs an already persisted proposal body.
    pub fn sign_body(
        body: AvailabilityProposalBody,
        proposer_index: u32,
        key: &MlDsa65KeygenSeed,
        signing_randomness: [u8; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    ) -> Result<Self, AvailabilityProposalError> {
        let signature = key.sign(
            body.signable(proposer_index).as_bytes(),
            AVAILABILITY_PROPOSAL_CONTEXT,
            signing_randomness,
        )?;
        Ok(Self {
            body,
            proposer_index,
            signature: signature.to_bytes(),
        })
    }

    pub fn from_bytes(
        bytes: &[u8],
        limits: AvailabilityBatchLimits,
    ) -> Result<Self, AvailabilityProposalError> {
        if bytes.len() < AVAILABILITY_PROPOSAL_MIN_BYTES {
            return Err(AvailabilityProposalError::NonCanonicalEncoding);
        }
        if u64::try_from(bytes.len()).map_err(|_| AvailabilityProposalError::EncodingLimit)?
            > Self::max_encoded_bytes(limits)?
        {
            return Err(AvailabilityProposalError::EncodingLimit);
        }
        let body_end = bytes
            .len()
            .checked_sub(AVAILABILITY_PROPOSAL_TRAILER_BYTES)
            .ok_or(AvailabilityProposalError::NonCanonicalEncoding)?;
        let body = AvailabilityProposalBody::from_bytes(&bytes[..body_end], limits)?;
        let proposer_index = u32::from_be_bytes(
            bytes[body_end..body_end + 4]
                .try_into()
                .expect("availability proposal index is fixed"),
        );
        let signature = bytes[body_end + 4..]
            .try_into()
            .expect("availability proposal signature is fixed");
        Ok(Self {
            body,
            proposer_index,
            signature,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let body = self.body.encode();
        let mut bytes = Vec::with_capacity(
            body.len()
                .checked_add(AVAILABILITY_PROPOSAL_TRAILER_BYTES)
                .expect("availability proposal encoded length was checked at construction"),
        );
        bytes.extend_from_slice(&body);
        bytes.extend_from_slice(&self.proposer_index.to_be_bytes());
        bytes.extend_from_slice(&self.signature);
        bytes
    }

    pub fn id(&self) -> Hash384 {
        let bytes = self.encode();
        sha384_domain_hash(AVAILABILITY_PROPOSAL_ID_DOMAIN, &[&bytes])
    }

    pub fn verify_member_signature(
        &self,
        committee: &ActiveCommittee,
    ) -> Result<(), AvailabilityProposalError> {
        if self.body.outcome().context().validator_set_id() != committee.validator_set_id() {
            return Err(AvailabilityProposalError::ValidatorSetMismatch);
        }
        let validator = committee
            .validator(self.proposer_index)
            .ok_or(AvailabilityProposalError::UnknownProposer)?;
        let key = MlDsa65PublicKey::from_bytes(validator.consensus_public_key);
        let signature = MlDsa65Signature::from_bytes(self.signature);
        key.verify(
            self.body.signable(self.proposer_index).as_bytes(),
            AVAILABILITY_PROPOSAL_CONTEXT,
            &signature,
        )
        .map_err(|_| AvailabilityProposalError::Signature)
    }

    pub fn body(&self) -> &AvailabilityProposalBody {
        &self.body
    }

    pub fn outcome(&self) -> &AvailabilityOutcome {
        self.body.outcome()
    }

    pub const fn view(&self) -> u64 {
        self.body.view()
    }

    pub const fn proposer_index(&self) -> u32 {
        self.proposer_index
    }

    pub fn signature(&self) -> &[u8; ML_DSA65_SIGNATURE_BYTES] {
        &self.signature
    }

    pub fn max_encoded_bytes(
        limits: AvailabilityBatchLimits,
    ) -> Result<u64, AvailabilityProposalError> {
        let trailer = u64::try_from(AVAILABILITY_PROPOSAL_TRAILER_BYTES)
            .map_err(|_| AvailabilityProposalError::EncodingLimit)?;
        u64::try_from(AVAILABILITY_PROPOSAL_BODY_FRAME_BYTES)
            .map_err(|_| AvailabilityProposalError::EncodingLimit)?
            .checked_add(max_outcome_encoded_bytes(limits)?)
            .and_then(|size| size.checked_add(trailer))
            .ok_or(AvailabilityProposalError::EncodingLimit)
    }
}

fn max_outcome_encoded_bytes(
    limits: AvailabilityBatchLimits,
) -> Result<u64, AvailabilityProposalError> {
    u64::try_from(AVAILABILITY_OUTCOME_HEADER_BYTES + 4)
        .map_err(|_| AvailabilityProposalError::EncodingLimit)?
        .checked_add(
            u64::from(limits.max_entries)
                .checked_mul(
                    u64::try_from(AVAILABILITY_DESCRIPTOR_BYTES)
                        .map_err(|_| AvailabilityProposalError::EncodingLimit)?,
                )
                .ok_or(AvailabilityProposalError::EncodingLimit)?,
        )
        .ok_or(AvailabilityProposalError::EncodingLimit)
}
