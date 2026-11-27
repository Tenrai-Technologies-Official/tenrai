//! The fixed metadata commitment of a TSP-2 suite.

use tenrai_primitives::{Hash384, sha384_domain_hash};
use thiserror::Error;

/// Initial descriptor-format version used by suite definitions.
pub const TSP2_SUITE_DESCRIPTOR_VERSION: u16 = 1;
/// Width of one canonical suite descriptor.
pub const TSP2_SUITE_DESCRIPTOR_BYTES: usize = 2 + (4 * 2) + (6 * 48);
/// Domain for the canonical suite-descriptor digest.
pub const TSP2_SUITE_DESCRIPTOR_DOMAIN: &[u8] = b"TRAI_TSP2_SUITE_DESCRIPTOR_V1";

/// Immutable commitments for every private encoding a TSP-2 profile uses.
///
/// The four wire-profile fields have the same meaning and order as the corresponding `Tsp2Profile`
/// fields.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Tsp2SuiteDescriptor {
    version: u16,
    state_schema_version: u16,
    note_suite_id: u16,
    capsule_suite_id: u16,
    proof_profile_id: u16,
    note_opening_digest: Hash384,
    owner_authorization_digest: Hash384,
    recipient_registry_digest: Hash384,
    capsule_digest: Hash384,
    circuit_public_instance_digest: Hash384,
    cross_language_vector_manifest_digest: Hash384,
}

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum Tsp2SuiteDescriptorError {
    #[error("TSP-2 suite descriptor has the wrong length")]
    WrongLength,
    #[error("unsupported TSP-2 suite descriptor version {0}")]
    UnsupportedVersion(u16),
    #[error("TSP-2 suite descriptor state-schema version must not be zero")]
    ZeroStateSchemaVersion,
    #[error("TSP-2 suite descriptor note-suite identifier must not be zero")]
    ZeroNoteSuiteId,
    #[error("TSP-2 suite descriptor capsule-suite identifier must not be zero")]
    ZeroCapsuleSuiteId,
    #[error("TSP-2 suite descriptor proof-profile identifier must not be zero")]
    ZeroProofProfileId,
    #[error("TSP-2 suite descriptor note-opening digest must not be zero")]
    ZeroNoteOpeningDigest,
    #[error("TSP-2 suite descriptor owner-authorization digest must not be zero")]
    ZeroOwnerAuthorizationDigest,
    #[error("TSP-2 suite descriptor recipient-registry digest must not be zero")]
    ZeroRecipientRegistryDigest,
    #[error("TSP-2 suite descriptor capsule digest must not be zero")]
    ZeroCapsuleDigest,
    #[error("TSP-2 suite descriptor circuit-public-instance digest must not be zero")]
    ZeroCircuitPublicInstanceDigest,
    #[error("TSP-2 suite descriptor cross-language vector-manifest digest must not be zero")]
    ZeroCrossLanguageVectorManifestDigest,
}

impl Tsp2SuiteDescriptor {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        version: u16,
        state_schema_version: u16,
        note_suite_id: u16,
        capsule_suite_id: u16,
        proof_profile_id: u16,
        note_opening_digest: Hash384,
        owner_authorization_digest: Hash384,
        recipient_registry_digest: Hash384,
        capsule_digest: Hash384,
        circuit_public_instance_digest: Hash384,
        cross_language_vector_manifest_digest: Hash384,
    ) -> Result<Self, Tsp2SuiteDescriptorError> {
        if version != TSP2_SUITE_DESCRIPTOR_VERSION {
            return Err(Tsp2SuiteDescriptorError::UnsupportedVersion(version));
        }
        if state_schema_version == 0 {
            return Err(Tsp2SuiteDescriptorError::ZeroStateSchemaVersion);
        }
        if note_suite_id == 0 {
            return Err(Tsp2SuiteDescriptorError::ZeroNoteSuiteId);
        }
        if capsule_suite_id == 0 {
            return Err(Tsp2SuiteDescriptorError::ZeroCapsuleSuiteId);
        }
        if proof_profile_id == 0 {
            return Err(Tsp2SuiteDescriptorError::ZeroProofProfileId);
        }
        if note_opening_digest == Hash384::ZERO {
            return Err(Tsp2SuiteDescriptorError::ZeroNoteOpeningDigest);
        }
        if owner_authorization_digest == Hash384::ZERO {
            return Err(Tsp2SuiteDescriptorError::ZeroOwnerAuthorizationDigest);
        }
        if recipient_registry_digest == Hash384::ZERO {
            return Err(Tsp2SuiteDescriptorError::ZeroRecipientRegistryDigest);
        }
        if capsule_digest == Hash384::ZERO {
            return Err(Tsp2SuiteDescriptorError::ZeroCapsuleDigest);
        }
        if circuit_public_instance_digest == Hash384::ZERO {
            return Err(Tsp2SuiteDescriptorError::ZeroCircuitPublicInstanceDigest);
        }
        if cross_language_vector_manifest_digest == Hash384::ZERO {
            return Err(Tsp2SuiteDescriptorError::ZeroCrossLanguageVectorManifestDigest);
        }

        Ok(Self {
            version,
            state_schema_version,
            note_suite_id,
            capsule_suite_id,
            proof_profile_id,
            note_opening_digest,
            owner_authorization_digest,
            recipient_registry_digest,
            capsule_digest,
            circuit_public_instance_digest,
            cross_language_vector_manifest_digest,
        })
    }

    /// Decodes exactly one canonical fixed-width descriptor.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Tsp2SuiteDescriptorError> {
        let bytes: &[u8; TSP2_SUITE_DESCRIPTOR_BYTES] = bytes
            .try_into()
            .map_err(|_| Tsp2SuiteDescriptorError::WrongLength)?;
        Self::new(
            u16::from_be_bytes(bytes[0..2].try_into().expect("fixed descriptor field")),
            u16::from_be_bytes(bytes[2..4].try_into().expect("fixed descriptor field")),
            u16::from_be_bytes(bytes[4..6].try_into().expect("fixed descriptor field")),
            u16::from_be_bytes(bytes[6..8].try_into().expect("fixed descriptor field")),
            u16::from_be_bytes(bytes[8..10].try_into().expect("fixed descriptor field")),
            Hash384(bytes[10..58].try_into().expect("fixed descriptor field")),
            Hash384(bytes[58..106].try_into().expect("fixed descriptor field")),
            Hash384(bytes[106..154].try_into().expect("fixed descriptor field")),
            Hash384(bytes[154..202].try_into().expect("fixed descriptor field")),
            Hash384(bytes[202..250].try_into().expect("fixed descriptor field")),
            Hash384(bytes[250..298].try_into().expect("fixed descriptor field")),
        )
    }

    pub const fn version(self) -> u16 {
        self.version
    }

    pub const fn state_schema_version(self) -> u16 {
        self.state_schema_version
    }

    pub const fn note_suite_id(self) -> u16 {
        self.note_suite_id
    }

    pub const fn capsule_suite_id(self) -> u16 {
        self.capsule_suite_id
    }

    pub const fn proof_profile_id(self) -> u16 {
        self.proof_profile_id
    }

    pub const fn note_opening_digest(self) -> Hash384 {
        self.note_opening_digest
    }

    pub const fn owner_authorization_digest(self) -> Hash384 {
        self.owner_authorization_digest
    }

    pub const fn recipient_registry_digest(self) -> Hash384 {
        self.recipient_registry_digest
    }

    pub const fn capsule_digest(self) -> Hash384 {
        self.capsule_digest
    }

    pub const fn circuit_public_instance_digest(self) -> Hash384 {
        self.circuit_public_instance_digest
    }

    pub const fn cross_language_vector_manifest_digest(self) -> Hash384 {
        self.cross_language_vector_manifest_digest
    }

    /// Serializes the fixed descriptor in its consensus-order field layout.
    pub fn canonical_bytes(self) -> [u8; TSP2_SUITE_DESCRIPTOR_BYTES] {
        let mut bytes = [0; TSP2_SUITE_DESCRIPTOR_BYTES];
        bytes[0..2].copy_from_slice(&self.version.to_be_bytes());
        bytes[2..4].copy_from_slice(&self.state_schema_version.to_be_bytes());
        bytes[4..6].copy_from_slice(&self.note_suite_id.to_be_bytes());
        bytes[6..8].copy_from_slice(&self.capsule_suite_id.to_be_bytes());
        bytes[8..10].copy_from_slice(&self.proof_profile_id.to_be_bytes());
        bytes[10..58].copy_from_slice(self.note_opening_digest.as_bytes());
        bytes[58..106].copy_from_slice(self.owner_authorization_digest.as_bytes());
        bytes[106..154].copy_from_slice(self.recipient_registry_digest.as_bytes());
        bytes[154..202].copy_from_slice(self.capsule_digest.as_bytes());
        bytes[202..250].copy_from_slice(self.circuit_public_instance_digest.as_bytes());
        bytes[250..298].copy_from_slice(self.cross_language_vector_manifest_digest.as_bytes());
        bytes
    }

    /// Commits every suite component under one fixed, domain-separated digest.
    pub fn digest(self) -> Hash384 {
        let bytes = self.canonical_bytes();
        sha384_domain_hash(TSP2_SUITE_DESCRIPTOR_DOMAIN, &[&bytes])
    }
}

#[cfg(test)]
mod tests;
