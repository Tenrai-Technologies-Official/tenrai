use crate::{ActiveCommittee, Certificate, CertificateError, VOTE_BODY_BYTES, VoteBody, VotePhase};
use tenrai_auth::ML_DSA65_SIGNATURE_BYTES;
use tenrai_primitives::{Hash384, params::staking::MAX_VALIDATOR_RECORDS, sha384_domain_hash};
use thiserror::Error;

pub const HANDOFF_DOMAIN: &[u8] = b"TRAI_HANDOFF_V1";
pub const TRANSITION_DOMAIN: &[u8] = b"TRAI_TRANSITION_V1";
pub const HANDOFF_DESCRIPTOR_VERSION: u16 = 1;
pub const HANDOFF_DESCRIPTOR_BYTES: usize = 364;
pub const MAX_HANDOFF_CERTIFICATE_SIGNERS: u32 = MAX_VALIDATOR_RECORDS;
pub const MAX_HANDOFF_CERTIFICATE_BYTES: usize =
    VOTE_BODY_BYTES + 4 + MAX_VALIDATOR_RECORDS as usize * (4 + ML_DSA65_SIGNATURE_BYTES);
pub const INCOMING_HANDOFF_PROOF_PREFIX_BYTES: usize = HANDOFF_DESCRIPTOR_BYTES + 4;
pub const MAX_INCOMING_HANDOFF_PROOF_BYTES: usize =
    INCOMING_HANDOFF_PROOF_PREFIX_BYTES + MAX_HANDOFF_CERTIFICATE_BYTES;

/// The final old-epoch facts that an incoming committee must acknowledge.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HandoffDescriptor {
    chain_id: Hash384,
    protocol_version: u16,
    outgoing_epoch: u64,
    incoming_epoch: u64,
    last_old_height: u64,
    last_old_cut_id: Hash384,
    queue_root: Hash384,
    availability_queue_root: Hash384,
    outgoing_validator_set_id: Hash384,
    incoming_validator_set_id: Hash384,
    incoming_params_hash: Hash384,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum HandoffDescriptorError {
    #[error("handoff descriptor has the wrong length")]
    WrongLength,
    #[error("handoff descriptor has an unsupported version")]
    UnsupportedVersion,
    #[error("handoff descriptor chain ID must not be zero")]
    ZeroChainId,
    #[error("handoff descriptor protocol version must not be zero")]
    ZeroProtocolVersion,
    #[error("handoff descriptor epoch transition overflowed")]
    EpochOverflow,
    #[error("handoff descriptor incoming epoch does not follow the outgoing epoch")]
    EpochOrder,
    #[error("handoff descriptor first incoming height overflowed")]
    HeightOverflow,
    #[error("handoff descriptor last old cut ID must not be zero")]
    ZeroLastOldCutId,
    #[error("handoff descriptor queue root must not be zero")]
    ZeroQueueRoot,
    #[error("handoff descriptor availability queue root must not be zero")]
    ZeroAvailabilityQueueRoot,
    #[error("handoff descriptor outgoing validator-set ID must not be zero")]
    ZeroOutgoingValidatorSet,
    #[error("handoff descriptor incoming validator-set ID must not be zero")]
    ZeroIncomingValidatorSet,
    #[error("handoff descriptor incoming parameter hash must not be zero")]
    ZeroIncomingParameters,
}

/// A certificate from the incoming committee over a canonical handoff descriptor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IncomingHandoffProof {
    descriptor: HandoffDescriptor,
    certificate: Certificate,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum IncomingHandoffError {
    #[error(transparent)]
    Descriptor(#[from] HandoffDescriptorError),
    #[error("the supplied outgoing committee does not match the handoff descriptor")]
    OutgoingCommittee,
    #[error("the supplied incoming committee does not match the handoff descriptor")]
    IncomingCommittee,
    #[error("incoming handoff certificate validation failed: {0}")]
    Certificate(#[from] CertificateError),
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum IncomingHandoffProofCodecError {
    #[error("incoming handoff proof is not canonically encoded")]
    NonCanonicalEncoding,
    #[error("incoming handoff certificate exceeds the protocol bound")]
    CertificateTooLarge,
    #[error(transparent)]
    Descriptor(#[from] HandoffDescriptorError),
    #[error("incoming handoff certificate is invalid: {0}")]
    Certificate(#[from] CertificateError),
}

impl HandoffDescriptor {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        chain_id: Hash384,
        protocol_version: u16,
        outgoing_epoch: u64,
        incoming_epoch: u64,
        last_old_height: u64,
        last_old_cut_id: Hash384,
        queue_root: Hash384,
        availability_queue_root: Hash384,
        outgoing_validator_set_id: Hash384,
        incoming_validator_set_id: Hash384,
        incoming_params_hash: Hash384,
    ) -> Result<Self, HandoffDescriptorError> {
        let descriptor = Self {
            chain_id,
            protocol_version,
            outgoing_epoch,
            incoming_epoch,
            last_old_height,
            last_old_cut_id,
            queue_root,
            availability_queue_root,
            outgoing_validator_set_id,
            incoming_validator_set_id,
            incoming_params_hash,
        };
        descriptor.validate()?;
        Ok(descriptor)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, HandoffDescriptorError> {
        let bytes: &[u8; HANDOFF_DESCRIPTOR_BYTES] = bytes
            .try_into()
            .map_err(|_| HandoffDescriptorError::WrongLength)?;
        if u16::from_be_bytes(bytes[..2].try_into().expect("fixed handoff version"))
            != HANDOFF_DESCRIPTOR_VERSION
        {
            return Err(HandoffDescriptorError::UnsupportedVersion);
        }
        let descriptor = Self {
            chain_id: Hash384(read(bytes, 2)),
            protocol_version: u16::from_be_bytes(read(bytes, 50)),
            outgoing_epoch: u64::from_be_bytes(read(bytes, 52)),
            incoming_epoch: u64::from_be_bytes(read(bytes, 60)),
            last_old_height: u64::from_be_bytes(read(bytes, 68)),
            last_old_cut_id: Hash384(read(bytes, 76)),
            queue_root: Hash384(read(bytes, 124)),
            availability_queue_root: Hash384(read(bytes, 172)),
            outgoing_validator_set_id: Hash384(read(bytes, 220)),
            incoming_validator_set_id: Hash384(read(bytes, 268)),
            incoming_params_hash: Hash384(read(bytes, 316)),
        };
        descriptor.validate()?;
        Ok(descriptor)
    }

    pub fn encode(self) -> [u8; HANDOFF_DESCRIPTOR_BYTES] {
        let mut bytes = [0; HANDOFF_DESCRIPTOR_BYTES];
        bytes[..2].copy_from_slice(&HANDOFF_DESCRIPTOR_VERSION.to_be_bytes());
        write(&mut bytes, 2, self.chain_id.as_bytes());
        write(&mut bytes, 50, &self.protocol_version.to_be_bytes());
        write(&mut bytes, 52, &self.outgoing_epoch.to_be_bytes());
        write(&mut bytes, 60, &self.incoming_epoch.to_be_bytes());
        write(&mut bytes, 68, &self.last_old_height.to_be_bytes());
        write(&mut bytes, 76, self.last_old_cut_id.as_bytes());
        write(&mut bytes, 124, self.queue_root.as_bytes());
        write(&mut bytes, 172, self.availability_queue_root.as_bytes());
        write(&mut bytes, 220, self.outgoing_validator_set_id.as_bytes());
        write(&mut bytes, 268, self.incoming_validator_set_id.as_bytes());
        write(&mut bytes, 316, self.incoming_params_hash.as_bytes());
        bytes
    }

    pub fn digest(self) -> Hash384 {
        sha384_domain_hash(
            HANDOFF_DOMAIN,
            &[
                self.chain_id.as_bytes(),
                &self.protocol_version.to_be_bytes(),
                &self.outgoing_epoch.to_be_bytes(),
                &self.incoming_epoch.to_be_bytes(),
                &self.last_old_height.to_be_bytes(),
                self.last_old_cut_id.as_bytes(),
                self.queue_root.as_bytes(),
                self.availability_queue_root.as_bytes(),
                self.outgoing_validator_set_id.as_bytes(),
                self.incoming_validator_set_id.as_bytes(),
                self.incoming_params_hash.as_bytes(),
            ],
        )
    }

    /// Binds a verified handoff to the descriptor activated by the first incoming cut.
    pub fn transition_id(self) -> Hash384 {
        let digest = self.digest();
        sha384_domain_hash(
            TRANSITION_DOMAIN,
            &[
                digest.as_bytes(),
                self.chain_id.as_bytes(),
                &self.protocol_version.to_be_bytes(),
                &self.incoming_epoch.to_be_bytes(),
                self.incoming_validator_set_id.as_bytes(),
                self.incoming_params_hash.as_bytes(),
            ],
        )
    }

    pub fn first_incoming_height(self) -> Result<u64, HandoffDescriptorError> {
        self.last_old_height
            .checked_add(1)
            .ok_or(HandoffDescriptorError::HeightOverflow)
    }

    pub const fn chain_id(self) -> Hash384 {
        self.chain_id
    }

    pub const fn protocol_version(self) -> u16 {
        self.protocol_version
    }

    pub const fn outgoing_epoch(self) -> u64 {
        self.outgoing_epoch
    }

    pub const fn incoming_epoch(self) -> u64 {
        self.incoming_epoch
    }

    pub const fn last_old_height(self) -> u64 {
        self.last_old_height
    }

    pub const fn last_old_cut_id(self) -> Hash384 {
        self.last_old_cut_id
    }

    pub const fn queue_root(self) -> Hash384 {
        self.queue_root
    }

    pub const fn availability_queue_root(self) -> Hash384 {
        self.availability_queue_root
    }

    pub const fn outgoing_validator_set_id(self) -> Hash384 {
        self.outgoing_validator_set_id
    }

    pub const fn incoming_validator_set_id(self) -> Hash384 {
        self.incoming_validator_set_id
    }

    pub const fn incoming_params_hash(self) -> Hash384 {
        self.incoming_params_hash
    }

    fn validate(self) -> Result<(), HandoffDescriptorError> {
        if self.chain_id == Hash384::ZERO {
            return Err(HandoffDescriptorError::ZeroChainId);
        }
        if self.protocol_version == 0 {
            return Err(HandoffDescriptorError::ZeroProtocolVersion);
        }
        let expected_incoming_epoch = self
            .outgoing_epoch
            .checked_add(1)
            .ok_or(HandoffDescriptorError::EpochOverflow)?;
        if self.incoming_epoch != expected_incoming_epoch {
            return Err(HandoffDescriptorError::EpochOrder);
        }
        self.first_incoming_height()?;
        if self.last_old_cut_id == Hash384::ZERO {
            return Err(HandoffDescriptorError::ZeroLastOldCutId);
        }
        if self.queue_root == Hash384::ZERO {
            return Err(HandoffDescriptorError::ZeroQueueRoot);
        }
        if self.availability_queue_root == Hash384::ZERO {
            return Err(HandoffDescriptorError::ZeroAvailabilityQueueRoot);
        }
        if self.outgoing_validator_set_id == Hash384::ZERO {
            return Err(HandoffDescriptorError::ZeroOutgoingValidatorSet);
        }
        if self.incoming_validator_set_id == Hash384::ZERO {
            return Err(HandoffDescriptorError::ZeroIncomingValidatorSet);
        }
        if self.incoming_params_hash == Hash384::ZERO {
            return Err(HandoffDescriptorError::ZeroIncomingParameters);
        }
        Ok(())
    }
}

impl IncomingHandoffProof {
    pub fn new(descriptor: HandoffDescriptor, certificate: Certificate) -> Self {
        Self {
            descriptor,
            certificate,
        }
    }

    pub const fn descriptor(&self) -> HandoffDescriptor {
        self.descriptor
    }

    pub fn certificate(&self) -> &Certificate {
        &self.certificate
    }

    /// Encodes the descriptor and its bounded incoming certificate.
    pub fn encode(&self) -> Result<Vec<u8>, IncomingHandoffProofCodecError> {
        let certificate_length = self.certificate_encoded_length()?;
        let certificate = self.certificate.encode();
        debug_assert_eq!(certificate.len(), certificate_length);

        let mut bytes =
            Vec::with_capacity(INCOMING_HANDOFF_PROOF_PREFIX_BYTES + certificate_length);
        bytes.extend_from_slice(&self.descriptor.encode());
        bytes.extend_from_slice(
            &u32::try_from(certificate_length)
                .expect("bounded handoff certificate length fits u32")
                .to_be_bytes(),
        );
        bytes.extend_from_slice(&certificate);
        Ok(bytes)
    }

    /// Parses one exact descriptor-plus-certificate proof without committee validation.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, IncomingHandoffProofCodecError> {
        if bytes.len() < INCOMING_HANDOFF_PROOF_PREFIX_BYTES {
            return Err(IncomingHandoffProofCodecError::NonCanonicalEncoding);
        }
        if bytes.len() > MAX_INCOMING_HANDOFF_PROOF_BYTES {
            return Err(IncomingHandoffProofCodecError::CertificateTooLarge);
        }

        let certificate_length = usize::try_from(u32::from_be_bytes(
            bytes[HANDOFF_DESCRIPTOR_BYTES..INCOMING_HANDOFF_PROOF_PREFIX_BYTES]
                .try_into()
                .expect("fixed handoff proof certificate length"),
        ))
        .map_err(|_| IncomingHandoffProofCodecError::CertificateTooLarge)?;
        if certificate_length > MAX_HANDOFF_CERTIFICATE_BYTES {
            return Err(IncomingHandoffProofCodecError::CertificateTooLarge);
        }
        let expected_length = INCOMING_HANDOFF_PROOF_PREFIX_BYTES
            .checked_add(certificate_length)
            .ok_or(IncomingHandoffProofCodecError::CertificateTooLarge)?;
        if expected_length != bytes.len() {
            return Err(IncomingHandoffProofCodecError::NonCanonicalEncoding);
        }

        let descriptor = HandoffDescriptor::from_bytes(&bytes[..HANDOFF_DESCRIPTOR_BYTES])?;
        let certificate = Certificate::from_bytes(
            &bytes[INCOMING_HANDOFF_PROOF_PREFIX_BYTES..],
            MAX_HANDOFF_CERTIFICATE_SIGNERS,
        )?;
        Ok(Self::new(descriptor, certificate))
    }

    /// Verifies only the incoming signature proof and its exact vote context.
    pub fn verify(&self, incoming: &ActiveCommittee) -> Result<(), IncomingHandoffError> {
        if incoming.validator_set_id() != self.descriptor.incoming_validator_set_id() {
            return Err(IncomingHandoffError::IncomingCommittee);
        }
        let expected = VoteBody::new(
            self.descriptor.chain_id(),
            self.descriptor.protocol_version(),
            self.descriptor.incoming_validator_set_id(),
            self.descriptor.first_incoming_height()?,
            0,
            VotePhase::Handoff,
            self.descriptor.digest(),
        );
        self.certificate.verify_expected(incoming, expected)?;
        Ok(())
    }

    #[cfg(test)]
    /// Checks the descriptor's committee IDs and the incoming certificate.
    pub(crate) fn verify_committee_ids(
        &self,
        outgoing: &ActiveCommittee,
        incoming: &ActiveCommittee,
    ) -> Result<(), IncomingHandoffError> {
        if outgoing.validator_set_id() != self.descriptor.outgoing_validator_set_id() {
            return Err(IncomingHandoffError::OutgoingCommittee);
        }
        self.verify(incoming)
    }

    fn certificate_encoded_length(&self) -> Result<usize, IncomingHandoffProofCodecError> {
        let signer_count = self.certificate.signatures().len();
        if signer_count > MAX_VALIDATOR_RECORDS as usize {
            return Err(IncomingHandoffProofCodecError::CertificateTooLarge);
        }
        VOTE_BODY_BYTES
            .checked_add(4)
            .and_then(|length| {
                length.checked_add(signer_count.checked_mul(4 + ML_DSA65_SIGNATURE_BYTES)?)
            })
            .ok_or(IncomingHandoffProofCodecError::CertificateTooLarge)
    }
}

fn read<const N: usize>(bytes: &[u8; HANDOFF_DESCRIPTOR_BYTES], offset: usize) -> [u8; N] {
    bytes[offset..offset + N]
        .try_into()
        .expect("fixed handoff descriptor field")
}

fn write(bytes: &mut [u8; HANDOFF_DESCRIPTOR_BYTES], offset: usize, value: &[u8]) {
    bytes[offset..offset + value.len()].copy_from_slice(value);
}

#[cfg(test)]
#[path = "tests/handoff.rs"]
mod tests;
