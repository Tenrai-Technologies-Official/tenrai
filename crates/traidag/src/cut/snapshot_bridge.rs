//! Committee-certified links between scheduled snapshot anchors.
//! Each link binds both heads and authenticates the target committee against
//! the source epoch-state root.

use super::{
    ActiveCommittee, Certificate, CertificateError, CutCandidate, CutCommitment,
    CutCommitmentError, CutValidationError, FinalizedHead, FinalizedHeadRecordError,
    ResolvedFinalizedState, ResolvedFinalizedStateError, StateCommitment, StateCommitmentError,
    VoteBody, VotePhase, no_transition_id,
    quorum_signature::{
        WeightedSignature, WeightedSignatureError, validate_weighted_signature_order,
        verify_member_mldsa_signatures, verify_weighted_mldsa_signatures,
    },
};
use crate::{
    Decoder, EpochSnapshot, EpochSnapshotError, EpochSnapshotProof, EpochState, EpochStateError,
    GenesisDescriptor, RuleSchedule, TrustedFinalizedCheckpoint,
};
use tenrai_auth::{
    ML_DSA65_SIGNATURE_BYTES, ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed, SigningError,
};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use tenrai_wire::MAX_VALIDATOR_OVERLAY_ENDPOINT_BYTES;
use thiserror::Error;

mod links;
pub use links::*;
mod codec;
mod prefix;
pub use codec::*;

pub const CERTIFIED_SNAPSHOT_BRIDGE_VERSION: u16 = 1;
pub const MAX_CERTIFIED_SNAPSHOT_BRIDGE_LINKS: u32 = 64;
pub const MAX_CERTIFIED_SNAPSHOT_BRIDGE_ENCODED_BYTES: usize = 64 * 1024 * 1024;

pub const SNAPSHOT_BRIDGE_BODY_VERSION: u16 = 1;
pub const SNAPSHOT_BRIDGE_BODY_DOMAIN: &[u8] = b"TRAI_SNAPSHOT_BRIDGE_BODY_V1";
pub const SNAPSHOT_BRIDGE_CONTEXT: &[u8] = b"TRAI/SNAPSHOT/BRIDGE/1";
pub const SNAPSHOT_BRIDGE_BODY_BYTES: usize = 2 + 258 + 258 + 8 + 48;
pub const SNAPSHOT_BRIDGE_CERTIFICATE_SIGNATURE_BYTES: usize = 4 + ML_DSA65_SIGNATURE_BYTES;

const BRIDGE_HEADER_BYTES: usize = 2 + super::STATE_COMMITMENT_BYTES + 4;
const LINK_FIXED_BYTES: usize = super::CUT_COMMITMENT_BYTES + super::STATE_COMMITMENT_BYTES + 8;

/// Local resource limits for one independently verifiable bridge segment.
///
/// A client must persist the returned [`VerifiedSnapshotAnchor`] before asking for another segment.
/// This prevents a peer from sending a proof whose work grows with arbitrary chain age.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CertifiedSnapshotBridgeLimits {
    maximum_links: u32,
    maximum_encoded_bytes: usize,
}

pub const DEFAULT_CERTIFIED_SNAPSHOT_BRIDGE_LIMITS: CertifiedSnapshotBridgeLimits =
    CertifiedSnapshotBridgeLimits {
        maximum_links: MAX_CERTIFIED_SNAPSHOT_BRIDGE_LINKS,
        maximum_encoded_bytes: MAX_CERTIFIED_SNAPSHOT_BRIDGE_ENCODED_BYTES,
    };

#[derive(Debug, Error, Eq, PartialEq)]
pub enum CertifiedSnapshotBridgeLimitsError {
    #[error("a certified snapshot bridge must permit at least one link")]
    ZeroLinks,
    #[error("the certified snapshot bridge link limit exceeds the protocol maximum")]
    LinkLimit,
    #[error("a certified snapshot bridge must permit a nonzero encoded size")]
    ZeroEncodedBytes,
    #[error("the certified snapshot bridge encoded-size limit exceeds the protocol maximum")]
    EncodedBytesLimit,
}

impl CertifiedSnapshotBridgeLimits {
    pub const fn standard() -> Self {
        DEFAULT_CERTIFIED_SNAPSHOT_BRIDGE_LIMITS
    }

    pub fn new(
        maximum_links: u32,
        maximum_encoded_bytes: usize,
    ) -> Result<Self, CertifiedSnapshotBridgeLimitsError> {
        if maximum_links == 0 {
            return Err(CertifiedSnapshotBridgeLimitsError::ZeroLinks);
        }
        if maximum_links > MAX_CERTIFIED_SNAPSHOT_BRIDGE_LINKS {
            return Err(CertifiedSnapshotBridgeLimitsError::LinkLimit);
        }
        if maximum_encoded_bytes == 0 {
            return Err(CertifiedSnapshotBridgeLimitsError::ZeroEncodedBytes);
        }
        if maximum_encoded_bytes > MAX_CERTIFIED_SNAPSHOT_BRIDGE_ENCODED_BYTES {
            return Err(CertifiedSnapshotBridgeLimitsError::EncodedBytesLimit);
        }
        Ok(Self {
            maximum_links,
            maximum_encoded_bytes,
        })
    }

    pub const fn maximum_links(self) -> u32 {
        self.maximum_links
    }

    pub const fn maximum_encoded_bytes(self) -> usize {
        self.maximum_encoded_bytes
    }
}

impl Default for CertifiedSnapshotBridgeLimits {
    fn default() -> Self {
        Self::standard()
    }
}

/// The exact source and target heads authorized by one range-link quorum.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SnapshotBridgeBody {
    source_head: FinalizedHead,
    target_head: FinalizedHead,
    target_epoch: u64,
    attesting_validator_set_id: Hash384,
}

/// One signer of a [`SnapshotBridgeBody`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SnapshotBridgeSignature {
    signer_index: u32,
    signature: [u8; ML_DSA65_SIGNATURE_BYTES],
}

/// A weighted quorum attestation for a scheduled source-to-target range.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SnapshotBridgeCertificate {
    body: SnapshotBridgeBody,
    signatures: Vec<SnapshotBridgeSignature>,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum SnapshotBridgeCertificateError {
    #[error("snapshot bridge body has the wrong length")]
    BodyLength,
    #[error("snapshot bridge body has an unsupported version {0}")]
    BodyVersion(u16),
    #[error("snapshot bridge certificate has no signatures")]
    Empty,
    #[error("snapshot bridge certificate is not canonically encoded")]
    NonCanonicalEncoding,
    #[error("snapshot bridge certificate signer indices are not strictly increasing")]
    SignerOrder,
    #[error("snapshot bridge certificate has too many signers")]
    TooManySigners,
    #[error("snapshot bridge certificate body does not match the expected range")]
    UnexpectedBody,
    #[error("snapshot bridge certificate validator set does not match the committee")]
    ValidatorSetMismatch,
    #[error("snapshot bridge certificate references an unknown active signer")]
    UnknownSigner,
    #[error("snapshot bridge certificate contains an invalid ML-DSA signature")]
    Signature,
    #[error("snapshot bridge certificate signer weight arithmetic overflowed")]
    Arithmetic,
    #[error("snapshot bridge certificate does not reach the eligible-weight quorum")]
    InsufficientWeight,
    #[error("ML-DSA snapshot bridge signing failed: {0}")]
    Signing(#[from] SigningError),
}

impl SnapshotBridgeBody {
    pub const fn new(
        source_head: FinalizedHead,
        target_head: FinalizedHead,
        target_epoch: u64,
        attesting_validator_set_id: Hash384,
    ) -> Self {
        Self {
            source_head,
            target_head,
            target_epoch,
            attesting_validator_set_id,
        }
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, SnapshotBridgeCertificateError> {
        let bytes: &[u8; SNAPSHOT_BRIDGE_BODY_BYTES] = bytes
            .try_into()
            .map_err(|_| SnapshotBridgeCertificateError::BodyLength)?;
        let version = u16::from_be_bytes(bytes[..2].try_into().expect("fixed bridge version"));
        if version != SNAPSHOT_BRIDGE_BODY_VERSION {
            return Err(SnapshotBridgeCertificateError::BodyVersion(version));
        }
        let source_head = FinalizedHead::decode_record(&bytes[2..260])
            .map_err(|_| SnapshotBridgeCertificateError::NonCanonicalEncoding)?
            .into_head();
        let target_head = FinalizedHead::decode_record(&bytes[260..518])
            .map_err(|_| SnapshotBridgeCertificateError::NonCanonicalEncoding)?
            .into_head();
        let target_epoch = u64::from_be_bytes(
            bytes[518..526]
                .try_into()
                .expect("fixed bridge target epoch"),
        );
        let attesting_validator_set_id = Hash384(
            bytes[526..574]
                .try_into()
                .expect("fixed bridge committee ID"),
        );
        Ok(Self::new(
            source_head,
            target_head,
            target_epoch,
            attesting_validator_set_id,
        ))
    }

    pub fn encode(self) -> [u8; SNAPSHOT_BRIDGE_BODY_BYTES] {
        let mut bytes = [0; SNAPSHOT_BRIDGE_BODY_BYTES];
        bytes[..2].copy_from_slice(&SNAPSHOT_BRIDGE_BODY_VERSION.to_be_bytes());
        bytes[2..260].copy_from_slice(&self.source_head.encode());
        bytes[260..518].copy_from_slice(&self.target_head.encode());
        bytes[518..526].copy_from_slice(&self.target_epoch.to_be_bytes());
        bytes[526..574].copy_from_slice(self.attesting_validator_set_id.as_bytes());
        bytes
    }

    pub fn commitment(self) -> Hash384 {
        let bytes = self.encode();
        sha384_domain_hash(SNAPSHOT_BRIDGE_BODY_DOMAIN, &[&bytes])
    }

    pub const fn source_head(self) -> FinalizedHead {
        self.source_head
    }

    pub const fn target_head(self) -> FinalizedHead {
        self.target_head
    }

    pub const fn target_epoch(self) -> u64 {
        self.target_epoch
    }

    pub const fn attesting_validator_set_id(self) -> Hash384 {
        self.attesting_validator_set_id
    }
}

impl SnapshotBridgeSignature {
    pub fn sign(
        body: SnapshotBridgeBody,
        signer_index: u32,
        key: &MlDsa65KeygenSeed,
        signing_randomness: [u8; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    ) -> Result<Self, SnapshotBridgeCertificateError> {
        let signature = key.sign(
            body.commitment().as_bytes(),
            SNAPSHOT_BRIDGE_CONTEXT,
            signing_randomness,
        )?;
        Ok(Self {
            signer_index,
            signature: signature.to_bytes(),
        })
    }

    pub const fn signer_index(&self) -> u32 {
        self.signer_index
    }

    pub const fn signature(&self) -> &[u8; ML_DSA65_SIGNATURE_BYTES] {
        &self.signature
    }

    /// Checks this one signature of `body` against `committee`, which must be the validator set
    /// the body names, and returns the signer's weight towards the quorum.
    pub fn verify(
        &self,
        body: SnapshotBridgeBody,
        committee: &ActiveCommittee,
    ) -> Result<u128, SnapshotBridgeCertificateError> {
        verify_member_mldsa_signatures(
            committee,
            body.attesting_validator_set_id,
            body.commitment(),
            SNAPSHOT_BRIDGE_CONTEXT,
            std::slice::from_ref(self),
        )
        .map_err(map_weighted_error)
    }
}

impl WeightedSignature for SnapshotBridgeSignature {
    fn signer_index(&self) -> u32 {
        self.signer_index
    }

    fn signature(&self) -> &[u8; ML_DSA65_SIGNATURE_BYTES] {
        &self.signature
    }
}

impl SnapshotBridgeCertificate {
    pub fn new(
        body: SnapshotBridgeBody,
        signatures: Vec<SnapshotBridgeSignature>,
    ) -> Result<Self, SnapshotBridgeCertificateError> {
        if signatures.is_empty() {
            return Err(SnapshotBridgeCertificateError::Empty);
        }
        if u32::try_from(signatures.len()).is_err() {
            return Err(SnapshotBridgeCertificateError::TooManySigners);
        }
        validate_weighted_signature_order(&signatures).map_err(map_weighted_error)?;
        Ok(Self { body, signatures })
    }

    pub fn decode(bytes: &[u8], max_signers: u32) -> Result<Self, SnapshotBridgeCertificateError> {
        if bytes.len() < SNAPSHOT_BRIDGE_BODY_BYTES + 4 {
            return Err(SnapshotBridgeCertificateError::NonCanonicalEncoding);
        }
        let body = SnapshotBridgeBody::decode(&bytes[..SNAPSHOT_BRIDGE_BODY_BYTES])?;
        let mut decoder = Decoder::new(&bytes[SNAPSHOT_BRIDGE_BODY_BYTES..]);
        let signer_count = decoder
            .u32()
            .map_err(|_| SnapshotBridgeCertificateError::NonCanonicalEncoding)?;
        if signer_count > max_signers {
            return Err(SnapshotBridgeCertificateError::TooManySigners);
        }
        let expected = usize::try_from(signer_count)
            .ok()
            .and_then(|count| count.checked_mul(SNAPSHOT_BRIDGE_CERTIFICATE_SIGNATURE_BYTES))
            .and_then(|size| size.checked_add(4))
            .ok_or(SnapshotBridgeCertificateError::NonCanonicalEncoding)?;
        if expected != bytes.len() - SNAPSHOT_BRIDGE_BODY_BYTES {
            return Err(SnapshotBridgeCertificateError::NonCanonicalEncoding);
        }
        let mut signatures = Vec::with_capacity(
            usize::try_from(signer_count)
                .map_err(|_| SnapshotBridgeCertificateError::TooManySigners)?,
        );
        for _ in 0..signer_count {
            signatures.push(SnapshotBridgeSignature {
                signer_index: decoder
                    .u32()
                    .map_err(|_| SnapshotBridgeCertificateError::NonCanonicalEncoding)?,
                signature: decoder
                    .fixed()
                    .map_err(|_| SnapshotBridgeCertificateError::NonCanonicalEncoding)?,
            });
        }
        decoder
            .ensure_finished()
            .map_err(|_| SnapshotBridgeCertificateError::NonCanonicalEncoding)?;
        Self::new(body, signatures)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(
            SNAPSHOT_BRIDGE_BODY_BYTES
                + 4
                + self.signatures.len() * SNAPSHOT_BRIDGE_CERTIFICATE_SIGNATURE_BYTES,
        );
        bytes.extend_from_slice(&self.body.encode());
        bytes.extend_from_slice(
            &u32::try_from(self.signatures.len())
                .expect("validated snapshot bridge signer count")
                .to_be_bytes(),
        );
        for signature in &self.signatures {
            bytes.extend_from_slice(&signature.signer_index.to_be_bytes());
            bytes.extend_from_slice(&signature.signature);
        }
        bytes
    }

    pub fn verify(
        &self,
        committee: &ActiveCommittee,
    ) -> Result<(), SnapshotBridgeCertificateError> {
        verify_weighted_mldsa_signatures(
            committee,
            self.body.attesting_validator_set_id,
            self.body.commitment(),
            SNAPSHOT_BRIDGE_CONTEXT,
            &self.signatures,
        )
        .map_err(map_weighted_error)
    }

    pub fn verify_expected(
        &self,
        committee: &ActiveCommittee,
        expected: SnapshotBridgeBody,
    ) -> Result<(), SnapshotBridgeCertificateError> {
        if self.body != expected {
            return Err(SnapshotBridgeCertificateError::UnexpectedBody);
        }
        self.verify(committee)
    }

    pub const fn body(&self) -> SnapshotBridgeBody {
        self.body
    }

    pub fn signatures(&self) -> &[SnapshotBridgeSignature] {
        &self.signatures
    }
}

fn map_weighted_error(error: WeightedSignatureError) -> SnapshotBridgeCertificateError {
    match error {
        WeightedSignatureError::ValidatorSetMismatch => {
            SnapshotBridgeCertificateError::ValidatorSetMismatch
        }
        WeightedSignatureError::SignerOrder => SnapshotBridgeCertificateError::SignerOrder,
        WeightedSignatureError::TooManySigners => SnapshotBridgeCertificateError::TooManySigners,
        WeightedSignatureError::UnknownSigner => SnapshotBridgeCertificateError::UnknownSigner,
        WeightedSignatureError::Signature => SnapshotBridgeCertificateError::Signature,
        WeightedSignatureError::Arithmetic => SnapshotBridgeCertificateError::Arithmetic,
        WeightedSignatureError::InsufficientWeight => {
            SnapshotBridgeCertificateError::InsufficientWeight
        }
    }
}

/// The committee material authenticated by one source epoch-state membership proof.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SnapshotBridgeCommitteeWitness {
    snapshot_epoch: u64,
    snapshot_record: Vec<u8>,
    membership_proof: Vec<u8>,
    members: Vec<u8>,
}

impl SnapshotBridgeCommitteeWitness {
    pub fn new(
        snapshot: &EpochSnapshot,
        membership_proof: &EpochSnapshotProof,
        members: &super::CommitteeMembers,
    ) -> Self {
        Self {
            snapshot_epoch: snapshot.epoch(),
            snapshot_record: snapshot.encode_record(),
            membership_proof: EpochState::encode_membership_proof(membership_proof),
            members: members.encode(),
        }
    }

    pub const fn snapshot_epoch(&self) -> u64 {
        self.snapshot_epoch
    }

    pub fn snapshot_record(&self) -> &[u8] {
        &self.snapshot_record
    }

    pub fn membership_proof(&self) -> &[u8] {
        &self.membership_proof
    }

    pub fn members(&self) -> &[u8] {
        &self.members
    }

    pub(super) fn from_wire(
        snapshot_epoch: u64,
        snapshot_record: Vec<u8>,
        membership_proof: Vec<u8>,
        members: Vec<u8>,
    ) -> Self {
        Self {
            snapshot_epoch,
            snapshot_record,
            membership_proof,
            members,
        }
    }
}

#[cfg(test)]
#[path = "tests/snapshot_bridge.rs"]
mod tests;
