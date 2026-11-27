use super::{
    ActiveCommittee, AvailabilityBatchLimits, AvailabilityDescriptor,
    quorum_signature::{
        WeightedSignature, WeightedSignatureError, validate_weighted_signature_order,
        verify_mldsa_signature, verify_weighted_mldsa_signatures,
    },
};
use crate::{Decoder, Encoder};
use std::collections::BTreeSet;
use tenrai_auth::{
    ML_DSA65_SIGNATURE_BYTES, ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed, SigningError,
};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use thiserror::Error;

mod codec;
pub use codec::*;

pub const AVAILABILITY_OUTCOME_DOMAIN: &[u8] = b"TRAI_AVAILABILITY_OUTCOME_V1";
pub const AVAILABILITY_CERTIFICATE_DOMAIN: &[u8] = b"TRAI_AVAILABILITY_CERTIFICATE_V1";
pub const AVAILABILITY_VOTE_DOMAIN: &[u8] = b"TRAI_AVAILABILITY_VOTE_V1";
pub const AVAILABILITY_VOTE_CONTEXT: &[u8] = b"TRAI/AVAILABILITY/VOTE/1";
pub const AVAILABILITY_NIL_DOMAIN: &[u8] = b"TRAI_AVAILABILITY_NIL_V1";

pub const AVAILABILITY_OUTCOME_HEADER_BYTES: usize = 306;
pub const AVAILABILITY_VOTE_BODY_BYTES: usize = 315;
pub const AVAILABILITY_VOTE_BYTES: usize =
    AVAILABILITY_VOTE_BODY_BYTES + 4 + ML_DSA65_SIGNATURE_BYTES;

/// Finalized context from which one availability outcome is derived.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AvailabilityOutcomeContext {
    chain_id: Hash384,
    protocol_version: u16,
    params_hash: Hash384,
    predecessor_height: u64,
    predecessor_cut_id: Hash384,
    predecessor_state_root: Hash384,
    predecessor_availability_queue_root: Hash384,
    validator_set_id: Hash384,
    target_height: u64,
}

/// The bounded, canonical work set certified before one cut can register it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AvailabilityOutcome {
    context: AvailabilityOutcomeContext,
    descriptors: Vec<AvailabilityDescriptor>,
}

/// A distinct validator vote for an availability outcome.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct AvailabilityVoteBody {
    chain_id: Hash384,
    protocol_version: u16,
    params_hash: Hash384,
    validator_set_id: Hash384,
    predecessor_height: u64,
    predecessor_cut_id: Hash384,
    predecessor_state_root: Hash384,
    target_height: u64,
    view: u64,
    phase: AvailabilityVotePhase,
    outcome_id: Hash384,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum AvailabilityVotePhase {
    Prevote = 0,
    Precommit = 1,
}

/// One ML-DSA authenticated availability vote.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AvailabilityVote {
    body: AvailabilityVoteBody,
    signer_index: u32,
    signature: [u8; ML_DSA65_SIGNATURE_BYTES],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AvailabilityCertificateSignature {
    pub signer_index: u32,
    pub signature: [u8; ML_DSA65_SIGNATURE_BYTES],
}

/// A weighted precommit quorum for one availability outcome.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AvailabilityCertificate {
    body: AvailabilityVoteBody,
    signatures: Vec<AvailabilityCertificateSignature>,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum AvailabilityOutcomeError {
    #[error("availability outcome is not canonically encoded")]
    NonCanonicalEncoding,
    #[error("availability outcome chain ID must be nonzero")]
    ZeroChainId,
    #[error("availability outcome parameter hash must be nonzero")]
    ZeroParamsHash,
    #[error("availability outcome predecessor cut ID must be nonzero")]
    ZeroPredecessorCut,
    #[error("availability outcome predecessor state root must be nonzero")]
    ZeroPredecessorState,
    #[error("availability outcome predecessor queue root must be nonzero")]
    ZeroPredecessorQueue,
    #[error("availability outcome validator set ID must be nonzero")]
    ZeroValidatorSet,
    #[error("availability outcome target height does not follow its predecessor")]
    TargetHeight,
    #[error("availability outcome descriptor count exceeds its profile bound")]
    DescriptorLimit,
    #[error("availability outcome descriptors are not in canonical order")]
    DescriptorOrder,
    #[error("availability outcome repeats a work block")]
    DuplicateBlock,
    #[error("availability outcome resource accounting overflowed")]
    Accounting,
    #[error("availability outcome exceeds its profile resource bound")]
    BatchLimit,
    #[error("availability outcome contains an invalid descriptor: {0}")]
    Descriptor(#[from] super::AvailabilityDescriptorError),
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum AvailabilityVoteError {
    #[error("availability vote uses an unsupported phase")]
    UnsupportedPhase,
    #[error("availability vote is not canonically encoded")]
    NonCanonicalEncoding,
    #[error("availability vote validator set does not match the committee")]
    ValidatorSetMismatch,
    #[error("availability vote signer index is outside the active committee")]
    UnknownSigner,
    #[error("availability vote ML-DSA verification failed")]
    Signature,
    #[error("availability vote signing failed: {0}")]
    Signing(#[from] SigningError),
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum AvailabilityCertificateError {
    #[error("availability certificate has no signatures")]
    Empty,
    #[error("availability certificate does not contain precommits")]
    WrongPhase,
    #[error("availability certificate is not canonically encoded")]
    NonCanonicalEncoding,
    #[error("availability certificate signer indices are not strictly increasing")]
    SignerOrder,
    #[error("availability certificate has too many signers")]
    TooManySigners,
    #[error("availability certificate votes do not share one body")]
    VoteBodyMismatch,
    #[error("availability certificate does not match the expected vote body")]
    UnexpectedVoteBody,
    #[error("availability certificate validator set does not match the committee")]
    ValidatorSetMismatch,
    #[error("availability certificate references an unknown active signer")]
    UnknownSigner,
    #[error("availability certificate contains an invalid ML-DSA signature")]
    Signature,
    #[error("availability certificate signer weight arithmetic overflowed")]
    Arithmetic,
    #[error("availability certificate does not reach the committee quorum")]
    InsufficientWeight,
}

impl AvailabilityOutcomeContext {
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        chain_id: Hash384,
        protocol_version: u16,
        params_hash: Hash384,
        predecessor_height: u64,
        predecessor_cut_id: Hash384,
        predecessor_state_root: Hash384,
        predecessor_availability_queue_root: Hash384,
        validator_set_id: Hash384,
        target_height: u64,
    ) -> Self {
        Self {
            chain_id,
            protocol_version,
            params_hash,
            predecessor_height,
            predecessor_cut_id,
            predecessor_state_root,
            predecessor_availability_queue_root,
            validator_set_id,
            target_height,
        }
    }

    pub const fn chain_id(self) -> Hash384 {
        self.chain_id
    }
    pub const fn protocol_version(self) -> u16 {
        self.protocol_version
    }
    pub const fn params_hash(self) -> Hash384 {
        self.params_hash
    }
    pub const fn predecessor_height(self) -> u64 {
        self.predecessor_height
    }
    pub const fn predecessor_cut_id(self) -> Hash384 {
        self.predecessor_cut_id
    }
    pub const fn predecessor_state_root(self) -> Hash384 {
        self.predecessor_state_root
    }
    pub const fn predecessor_availability_queue_root(self) -> Hash384 {
        self.predecessor_availability_queue_root
    }
    pub const fn validator_set_id(self) -> Hash384 {
        self.validator_set_id
    }
    pub const fn target_height(self) -> u64 {
        self.target_height
    }
}

impl AvailabilityOutcome {
    pub fn new(
        context: AvailabilityOutcomeContext,
        mut descriptors: Vec<AvailabilityDescriptor>,
        limits: AvailabilityBatchLimits,
    ) -> Result<Self, AvailabilityOutcomeError> {
        validate_context(context)?;
        descriptors.sort_unstable_by_key(|descriptor| descriptor_key(*descriptor));
        Self::from_canonical(context, descriptors, limits)
    }

    pub fn from_bytes(
        bytes: &[u8],
        limits: AvailabilityBatchLimits,
    ) -> Result<Self, AvailabilityOutcomeError> {
        if bytes.len() < AVAILABILITY_OUTCOME_HEADER_BYTES + 4 {
            return Err(AvailabilityOutcomeError::NonCanonicalEncoding);
        }

        let mut header = Decoder::new(&bytes[..AVAILABILITY_OUTCOME_HEADER_BYTES]);
        let context = AvailabilityOutcomeContext::new(
            header
                .hash384()
                .map_err(|_| AvailabilityOutcomeError::NonCanonicalEncoding)?,
            header
                .u16()
                .map_err(|_| AvailabilityOutcomeError::NonCanonicalEncoding)?,
            header
                .hash384()
                .map_err(|_| AvailabilityOutcomeError::NonCanonicalEncoding)?,
            header
                .u64()
                .map_err(|_| AvailabilityOutcomeError::NonCanonicalEncoding)?,
            header
                .hash384()
                .map_err(|_| AvailabilityOutcomeError::NonCanonicalEncoding)?,
            header
                .hash384()
                .map_err(|_| AvailabilityOutcomeError::NonCanonicalEncoding)?,
            header
                .hash384()
                .map_err(|_| AvailabilityOutcomeError::NonCanonicalEncoding)?,
            header
                .hash384()
                .map_err(|_| AvailabilityOutcomeError::NonCanonicalEncoding)?,
            header
                .u64()
                .map_err(|_| AvailabilityOutcomeError::NonCanonicalEncoding)?,
        );
        header
            .ensure_finished()
            .map_err(|_| AvailabilityOutcomeError::NonCanonicalEncoding)?;

        let count = u32::from_be_bytes(
            bytes[AVAILABILITY_OUTCOME_HEADER_BYTES..AVAILABILITY_OUTCOME_HEADER_BYTES + 4]
                .try_into()
                .expect("fixed availability outcome count"),
        );
        if count > limits.max_entries {
            return Err(AvailabilityOutcomeError::DescriptorLimit);
        }
        let descriptor_bytes = usize::try_from(count)
            .ok()
            .and_then(|count| count.checked_mul(super::AVAILABILITY_DESCRIPTOR_BYTES))
            .ok_or(AvailabilityOutcomeError::NonCanonicalEncoding)?;
        let expected = AVAILABILITY_OUTCOME_HEADER_BYTES
            .checked_add(4)
            .and_then(|bytes| bytes.checked_add(descriptor_bytes))
            .ok_or(AvailabilityOutcomeError::NonCanonicalEncoding)?;
        if bytes.len() != expected {
            return Err(AvailabilityOutcomeError::NonCanonicalEncoding);
        }

        let mut descriptors = Vec::with_capacity(
            usize::try_from(count).map_err(|_| AvailabilityOutcomeError::DescriptorLimit)?,
        );
        let mut offset = AVAILABILITY_OUTCOME_HEADER_BYTES + 4;
        for _ in 0..count {
            let end = offset
                .checked_add(super::AVAILABILITY_DESCRIPTOR_BYTES)
                .ok_or(AvailabilityOutcomeError::NonCanonicalEncoding)?;
            descriptors.push(AvailabilityDescriptor::from_bytes(&bytes[offset..end])?);
            offset = end;
        }
        Self::from_canonical(context, descriptors, limits)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut encoder = Encoder::default();
        encode_context(&mut encoder, self.context);
        encoder.u32(
            u32::try_from(self.descriptors.len()).expect("validated availability descriptor count"),
        );
        for descriptor in &self.descriptors {
            encoder.bytes(&descriptor.encode());
        }
        encoder.finish()
    }

    pub fn id(&self) -> Hash384 {
        sha384_domain_hash(AVAILABILITY_OUTCOME_DOMAIN, &[&self.encode()])
    }

    pub const fn context(&self) -> AvailabilityOutcomeContext {
        self.context
    }

    pub fn descriptors(&self) -> &[AvailabilityDescriptor] {
        &self.descriptors
    }

    fn from_canonical(
        context: AvailabilityOutcomeContext,
        descriptors: Vec<AvailabilityDescriptor>,
        limits: AvailabilityBatchLimits,
    ) -> Result<Self, AvailabilityOutcomeError> {
        validate_context(context)?;
        if u32::try_from(descriptors.len())
            .map_err(|_| AvailabilityOutcomeError::DescriptorLimit)?
            > limits.max_entries
        {
            return Err(AvailabilityOutcomeError::DescriptorLimit);
        }

        let mut block_ids = BTreeSet::new();
        let mut encoded_bytes = 0_u64;
        let mut logical_mass = 0_u64;
        let mut authorizations = 0_u32;
        for descriptor in &descriptors {
            if !block_ids.insert(descriptor.block_id()) {
                return Err(AvailabilityOutcomeError::DuplicateBlock);
            }
            encoded_bytes = encoded_bytes
                .checked_add(descriptor.encoded_bytes())
                .ok_or(AvailabilityOutcomeError::Accounting)?;
            logical_mass = logical_mass
                .checked_add(descriptor.logical_mass())
                .ok_or(AvailabilityOutcomeError::Accounting)?;
            authorizations = authorizations
                .checked_add(descriptor.authorizations())
                .ok_or(AvailabilityOutcomeError::Accounting)?;
        }
        if encoded_bytes > limits.max_encoded_bytes
            || logical_mass > limits.max_logical_mass
            || authorizations > limits.max_authorizations
        {
            return Err(AvailabilityOutcomeError::BatchLimit);
        }
        if descriptors
            .windows(2)
            .any(|pair| descriptor_key(pair[0]) >= descriptor_key(pair[1]))
        {
            return Err(AvailabilityOutcomeError::DescriptorOrder);
        }

        Ok(Self {
            context,
            descriptors,
        })
    }
}

impl AvailabilityVotePhase {
    fn from_byte(value: u8) -> Result<Self, AvailabilityVoteError> {
        match value {
            0 => Ok(Self::Prevote),
            1 => Ok(Self::Precommit),
            _ => Err(AvailabilityVoteError::UnsupportedPhase),
        }
    }
}

impl AvailabilityVoteBody {
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        chain_id: Hash384,
        protocol_version: u16,
        params_hash: Hash384,
        validator_set_id: Hash384,
        predecessor_height: u64,
        predecessor_cut_id: Hash384,
        predecessor_state_root: Hash384,
        target_height: u64,
        view: u64,
        phase: AvailabilityVotePhase,
        outcome_id: Hash384,
    ) -> Self {
        Self {
            chain_id,
            protocol_version,
            params_hash,
            validator_set_id,
            predecessor_height,
            predecessor_cut_id,
            predecessor_state_root,
            target_height,
            view,
            phase,
            outcome_id,
        }
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, AvailabilityVoteError> {
        let bytes: &[u8; AVAILABILITY_VOTE_BODY_BYTES] = bytes
            .try_into()
            .map_err(|_| AvailabilityVoteError::NonCanonicalEncoding)?;
        let mut decoder = Decoder::new(bytes);
        let body = Self::new(
            decoder
                .hash384()
                .map_err(|_| AvailabilityVoteError::NonCanonicalEncoding)?,
            decoder
                .u16()
                .map_err(|_| AvailabilityVoteError::NonCanonicalEncoding)?,
            decoder
                .hash384()
                .map_err(|_| AvailabilityVoteError::NonCanonicalEncoding)?,
            decoder
                .hash384()
                .map_err(|_| AvailabilityVoteError::NonCanonicalEncoding)?,
            decoder
                .u64()
                .map_err(|_| AvailabilityVoteError::NonCanonicalEncoding)?,
            decoder
                .hash384()
                .map_err(|_| AvailabilityVoteError::NonCanonicalEncoding)?,
            decoder
                .hash384()
                .map_err(|_| AvailabilityVoteError::NonCanonicalEncoding)?,
            decoder
                .u64()
                .map_err(|_| AvailabilityVoteError::NonCanonicalEncoding)?,
            decoder
                .u64()
                .map_err(|_| AvailabilityVoteError::NonCanonicalEncoding)?,
            AvailabilityVotePhase::from_byte(
                decoder
                    .u8()
                    .map_err(|_| AvailabilityVoteError::NonCanonicalEncoding)?,
            )?,
            decoder
                .hash384()
                .map_err(|_| AvailabilityVoteError::NonCanonicalEncoding)?,
        );
        decoder
            .ensure_finished()
            .map_err(|_| AvailabilityVoteError::NonCanonicalEncoding)?;
        Ok(body)
    }

    pub fn encode(&self) -> [u8; AVAILABILITY_VOTE_BODY_BYTES] {
        let mut encoder = Encoder::default();
        encoder.hash384(self.chain_id);
        encoder.u16(self.protocol_version);
        encoder.hash384(self.params_hash);
        encoder.hash384(self.validator_set_id);
        encoder.u64(self.predecessor_height);
        encoder.hash384(self.predecessor_cut_id);
        encoder.hash384(self.predecessor_state_root);
        encoder.u64(self.target_height);
        encoder.u64(self.view);
        encoder.u8(self.phase as u8);
        encoder.hash384(self.outcome_id);
        encoder
            .finish()
            .try_into()
            .expect("availability vote body has a fixed canonical length")
    }

    pub fn signable(&self) -> Hash384 {
        sha384_domain_hash(AVAILABILITY_VOTE_DOMAIN, &[&self.encode()])
    }

    pub const fn chain_id(&self) -> Hash384 {
        self.chain_id
    }
    pub const fn protocol_version(&self) -> u16 {
        self.protocol_version
    }
    pub const fn params_hash(&self) -> Hash384 {
        self.params_hash
    }
    pub const fn validator_set_id(&self) -> Hash384 {
        self.validator_set_id
    }
    pub const fn predecessor_height(&self) -> u64 {
        self.predecessor_height
    }
    pub const fn predecessor_cut_id(&self) -> Hash384 {
        self.predecessor_cut_id
    }
    pub const fn predecessor_state_root(&self) -> Hash384 {
        self.predecessor_state_root
    }
    pub const fn target_height(&self) -> u64 {
        self.target_height
    }
    pub const fn view(&self) -> u64 {
        self.view
    }
    pub const fn phase(&self) -> AvailabilityVotePhase {
        self.phase
    }
    pub const fn outcome_id(&self) -> Hash384 {
        self.outcome_id
    }
}
