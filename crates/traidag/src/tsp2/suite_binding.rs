//! Binds one suite to the TSP-2 state layouts: extension, note log, nullifier set, transfer
//! statement and the one-proof relation contract.

use super::relation::tsp2_transfer_relation_descriptor_digest;
use super::{
    Tsp2SuiteDescriptor, tsp2_nullifier_set_descriptor_digest,
    tsp2_private_note_log_descriptor_digest, tsp2_public_transfer_statement_descriptor_digest,
    tsp2_state_extension_descriptor_digest,
};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use thiserror::Error;

/// Fixed format version for one TSP-2 suite-to-layout binding.
///
/// Version six binds the historic-admission-anchor/current-execution- predecessor split.
pub const TSP2_SUITE_BINDING_VERSION: u16 = 6;
/// Domain for the canonical TSP-2 suite-binding digest.
pub const TSP2_SUITE_BINDING_DOMAIN: &[u8] = b"TRAI_TSP2_V4_SUITE_BINDING_V6";
/// Byte width: version and six ordered 384-bit digests.
pub const TSP2_SUITE_BINDING_BYTES: usize = 2 + (6 * 48);

/// Immutable grammar for the TSP-2 suite-binding bytes.
#[cfg(test)]
pub const TSP2_SUITE_BINDING_DESCRIPTOR: &[u8] = b"TSP2-V4-SUITE-BINDING-DESCRIPTOR\x00\
binding_version:u16be=6\x00\
binding_domain:TRAI_TSP2_V4_SUITE_BINDING_V6\x00\
fields:suite_descriptor_digest:hash384,state_extension_v4_descriptor_digest:hash384,private_note_log_v4_descriptor_digest:hash384,nullifier_set_v4_descriptor_digest:hash384,public_transfer_statement_descriptor_digest:hash384,transfer_relation_descriptor_digest:hash384\x00\
canonical_bytes:u16be+6*hash384=290\x00\
activation:rules_with_private_transfers\x00";
/// Domain for the immutable TSP-2 suite-binding grammar descriptor.
#[cfg(test)]
pub const TSP2_SUITE_BINDING_DESCRIPTOR_DOMAIN: &[u8] = b"TRAI_TSP2_V4_SUITE_BINDING_DESCRIPTOR_V6";

/// Returns the stable fingerprint of the TSP-2 suite-binding grammar.
#[cfg(test)]
pub fn tsp2_suite_binding_descriptor_digest() -> Hash384 {
    sha384_domain_hash(
        TSP2_SUITE_BINDING_DESCRIPTOR_DOMAIN,
        &[TSP2_SUITE_BINDING_DESCRIPTOR],
    )
}

/// Canonical binding of a reviewed generic suite to TSP-2 state layouts.
///
/// Decoding verifies every TSP-2 layout and relation descriptor. Callers that decode this binding
/// must also call [`Self::verify_suite_descriptor`] with the descriptor selected by a scheduled
/// profile; a digest alone cannot establish that the descriptor was locally validated.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Tsp2SuiteBinding {
    version: u16,
    suite_descriptor_digest: Hash384,
    state_extension_descriptor_digest: Hash384,
    private_note_log_descriptor_digest: Hash384,
    nullifier_set_descriptor_digest: Hash384,
    public_transfer_statement_descriptor_digest: Hash384,
    transfer_relation_descriptor_digest: Hash384,
}

/// One TSP-2 binding that was checked against the generic descriptor at relation-construction time.
///
/// This is an internal capability rather than a second wire value. It prevents a decoded TSP-2
/// binding from being combined with an unrelated generic descriptor later in the relation path.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) struct Tsp2BoundSuiteContext {
    binding: Tsp2SuiteBinding,
}

impl Tsp2BoundSuiteContext {
    /// Pairs one canonical TSP-2 binding with its generic descriptor.
    pub(crate) fn new(
        binding: Tsp2SuiteBinding,
        suite_descriptor: Tsp2SuiteDescriptor,
    ) -> Result<Self, Tsp2SuiteBindingError> {
        binding.verify_suite_descriptor(suite_descriptor)?;
        Ok(Self { binding })
    }

    /// Returns the TSP-2 binding whose generic descriptor was checked when this
    /// non-serializable relation context was assembled.
    pub(crate) const fn binding(self) -> Tsp2SuiteBinding {
        self.binding
    }
}

impl Tsp2SuiteBinding {
    /// Creates the only canonical binding for one already-valid suite descriptor.
    pub fn new(suite_descriptor: Tsp2SuiteDescriptor) -> Result<Self, Tsp2SuiteBindingError> {
        Self::from_parts(
            TSP2_SUITE_BINDING_VERSION,
            suite_descriptor.digest(),
            tsp2_state_extension_descriptor_digest(),
            tsp2_private_note_log_descriptor_digest(),
            tsp2_nullifier_set_descriptor_digest(),
            tsp2_public_transfer_statement_descriptor_digest(),
            tsp2_transfer_relation_descriptor_digest(),
        )
    }

    /// Decodes one fixed-width binding and rejects a substituted TSP-2 layout.
    #[cfg(test)]
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, Tsp2SuiteBindingError> {
        let bytes: &[u8; TSP2_SUITE_BINDING_BYTES] = bytes
            .try_into()
            .map_err(|_| Tsp2SuiteBindingError::WrongLength)?;
        Self::from_parts(
            u16::from_be_bytes([bytes[0], bytes[1]]),
            Hash384(copy_hash(&bytes[2..50])),
            Hash384(copy_hash(&bytes[50..98])),
            Hash384(copy_hash(&bytes[98..146])),
            Hash384(copy_hash(&bytes[146..194])),
            Hash384(copy_hash(&bytes[194..242])),
            Hash384(copy_hash(&bytes[242..290])),
        )
    }

    /// Rechecks this decoded binding against the reviewed suite descriptor.
    pub fn verify_suite_descriptor(
        self,
        suite_descriptor: Tsp2SuiteDescriptor,
    ) -> Result<(), Tsp2SuiteBindingError> {
        if self.suite_descriptor_digest != suite_descriptor.digest() {
            return Err(Tsp2SuiteBindingError::SuiteDescriptorDigestMismatch);
        }
        Ok(())
    }

    /// Checks and packages this binding with the generic descriptor before it can enter a TSP-2
    /// relation context.
    pub(crate) fn bind_descriptor(
        self,
        suite_descriptor: Tsp2SuiteDescriptor,
    ) -> Result<Tsp2BoundSuiteContext, Tsp2SuiteBindingError> {
        Tsp2BoundSuiteContext::new(self, suite_descriptor)
    }

    #[cfg(test)]
    pub const fn version(self) -> u16 {
        self.version
    }

    #[cfg(test)]
    pub const fn suite_descriptor_digest(self) -> Hash384 {
        self.suite_descriptor_digest
    }

    #[cfg(test)]
    pub const fn state_extension_descriptor_digest(self) -> Hash384 {
        self.state_extension_descriptor_digest
    }

    #[cfg(test)]
    pub const fn private_note_log_descriptor_digest(self) -> Hash384 {
        self.private_note_log_descriptor_digest
    }

    #[cfg(test)]
    pub const fn nullifier_set_descriptor_digest(self) -> Hash384 {
        self.nullifier_set_descriptor_digest
    }

    /// Returns the descriptor of the fixed-shape TSP-2 public statement.
    #[cfg(test)]
    pub const fn public_transfer_statement_descriptor_digest(self) -> Hash384 {
        self.public_transfer_statement_descriptor_digest
    }

    /// Returns the descriptor of the single-proof TSP-2 transfer relation.
    #[cfg(test)]
    pub const fn transfer_relation_descriptor_digest(self) -> Hash384 {
        self.transfer_relation_descriptor_digest
    }

    /// Serializes the binding in its fixed, consensus-order field layout.
    pub fn canonical_bytes(self) -> [u8; TSP2_SUITE_BINDING_BYTES] {
        let mut bytes = [0; TSP2_SUITE_BINDING_BYTES];
        bytes[..2].copy_from_slice(&self.version.to_be_bytes());
        bytes[2..50].copy_from_slice(self.suite_descriptor_digest.as_bytes());
        bytes[50..98].copy_from_slice(self.state_extension_descriptor_digest.as_bytes());
        bytes[98..146].copy_from_slice(self.private_note_log_descriptor_digest.as_bytes());
        bytes[146..194].copy_from_slice(self.nullifier_set_descriptor_digest.as_bytes());
        bytes[194..242]
            .copy_from_slice(self.public_transfer_statement_descriptor_digest.as_bytes());
        bytes[242..290].copy_from_slice(self.transfer_relation_descriptor_digest.as_bytes());
        bytes
    }

    /// Commits every TSP-2 binding field under one fixed domain.
    pub fn digest(self) -> Hash384 {
        let bytes = self.canonical_bytes();
        sha384_domain_hash(TSP2_SUITE_BINDING_DOMAIN, &[&bytes])
    }

    fn from_parts(
        version: u16,
        suite_descriptor_digest: Hash384,
        state_extension_descriptor_digest: Hash384,
        private_note_log_descriptor_digest: Hash384,
        nullifier_set_descriptor_digest: Hash384,
        public_transfer_statement_descriptor_digest: Hash384,
        transfer_relation_descriptor_digest: Hash384,
    ) -> Result<Self, Tsp2SuiteBindingError> {
        if version != TSP2_SUITE_BINDING_VERSION {
            return Err(Tsp2SuiteBindingError::UnsupportedVersion(version));
        }
        if suite_descriptor_digest == Hash384::ZERO {
            return Err(Tsp2SuiteBindingError::ZeroSuiteDescriptorDigest);
        }
        if state_extension_descriptor_digest != tsp2_state_extension_descriptor_digest() {
            return Err(Tsp2SuiteBindingError::StateExtensionDescriptorMismatch);
        }
        if private_note_log_descriptor_digest != tsp2_private_note_log_descriptor_digest() {
            return Err(Tsp2SuiteBindingError::PrivateNoteLogDescriptorMismatch);
        }
        if nullifier_set_descriptor_digest != tsp2_nullifier_set_descriptor_digest() {
            return Err(Tsp2SuiteBindingError::NullifierSetDescriptorMismatch);
        }
        if public_transfer_statement_descriptor_digest
            != tsp2_public_transfer_statement_descriptor_digest()
        {
            return Err(Tsp2SuiteBindingError::PublicTransferStatementDescriptorMismatch);
        }
        if transfer_relation_descriptor_digest != tsp2_transfer_relation_descriptor_digest() {
            return Err(Tsp2SuiteBindingError::TransferRelationDescriptorMismatch);
        }
        Ok(Self {
            version,
            suite_descriptor_digest,
            state_extension_descriptor_digest,
            private_note_log_descriptor_digest,
            nullifier_set_descriptor_digest,
            public_transfer_statement_descriptor_digest,
            transfer_relation_descriptor_digest,
        })
    }
}

#[cfg(test)]
fn copy_hash(bytes: &[u8]) -> [u8; 48] {
    let mut hash = [0; 48];
    hash.copy_from_slice(bytes);
    hash
}

/// Failure while parsing or matching one TSP-2 suite binding.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum Tsp2SuiteBindingError {
    #[error("TSP-2 suite binding has the wrong length")]
    #[cfg(test)]
    WrongLength,
    #[error("unsupported TSP-2 suite binding version {0}")]
    UnsupportedVersion(u16),
    #[error("TSP-2 suite binding requires a nonzero generic suite descriptor digest")]
    ZeroSuiteDescriptorDigest,
    #[error("TSP-2 suite binding uses another state-extension descriptor")]
    StateExtensionDescriptorMismatch,
    #[error("TSP-2 suite binding uses another private-note-log descriptor")]
    PrivateNoteLogDescriptorMismatch,
    #[error("TSP-2 suite binding uses another nullifier-set descriptor")]
    NullifierSetDescriptorMismatch,
    #[error("TSP-2 suite binding uses another public-transfer statement descriptor")]
    PublicTransferStatementDescriptorMismatch,
    #[error("TSP-2 suite binding uses another single-proof transfer-relation descriptor")]
    TransferRelationDescriptorMismatch,
    #[error("TSP-2 suite binding does not match the supplied suite descriptor")]
    SuiteDescriptorDigestMismatch,
}

#[cfg(test)]
mod tests;
