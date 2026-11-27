//! Derives the nullifier of a private note. The value holds no public arena slot or generation: a
//! spend proves anonymous membership of the note and publishes only this value.

use super::{Tsp2OwnerAuthorizationCommitment, Tsp2OwnerAuthorizationSecret, Tsp2SuiteDescriptor};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use thiserror::Error;

/// Domain for the canonical TSP-2 confidential-note nullifier.
pub const TSP2_NOTE_NULLIFIER_DOMAIN: &[u8] = b"TRAI_TSP2_NOTE_NULLIFIER_V1";
/// Derivation version of a TSP-2 note nullifier.
pub const TSP2_NOTE_NULLIFIER_VERSION: u16 = 1;

/// A public, recipient-secret-derived identifier for one confidential note.
///
/// An active ZK relation must prove this value from the recipient-only secret, the note opening,
/// and the authenticated recipient record. Computing it does not authorize a spend.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[repr(transparent)]
pub struct Tsp2NoteNullifier(Hash384);

impl Tsp2NoteNullifier {
    /// Rejects the reserved all-zero public nullifier.
    pub fn from_hash384(value: Hash384) -> Result<Self, Tsp2NoteNullifierError> {
        if value == Hash384::ZERO {
            return Err(Tsp2NoteNullifierError::ZeroNullifier);
        }
        Ok(Self(value))
    }

    /// Returns the canonical fixed-width public representation.
    pub const fn as_hash384(self) -> Hash384 {
        self.0
    }
}

/// Bind the nullifier namespace to the chain and the note's immutable creation
/// suite. TSP-2 uses the complete binding captured in the source opening.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Tsp2NoteNullifierContext {
    chain_id: Hash384,
    suite_namespace_digest: Hash384,
}

impl Tsp2NoteNullifierContext {
    /// Creates a nonzero, fixed-width creation-suite namespace.
    pub fn from_suite_namespace_digest(
        chain_id: Hash384,
        suite_namespace_digest: Hash384,
    ) -> Result<Self, Tsp2NoteNullifierError> {
        if chain_id == Hash384::ZERO {
            return Err(Tsp2NoteNullifierError::ZeroChainId);
        }
        if suite_namespace_digest == Hash384::ZERO {
            return Err(Tsp2NoteNullifierError::ZeroSuiteNamespaceDigest);
        }
        Ok(Self {
            chain_id,
            suite_namespace_digest,
        })
    }

    /// Uses the canonical digest of one validated suite descriptor.
    pub fn from_suite_descriptor(
        chain_id: Hash384,
        suite_descriptor: Tsp2SuiteDescriptor,
    ) -> Result<Self, Tsp2NoteNullifierError> {
        Self::from_suite_namespace_digest(chain_id, suite_descriptor.digest())
    }

    /// Uses the immutable TSP-2 creation binding captured in a private note.
    ///
    /// This is separate from the generic descriptor helper: the TSP-2 binding digest additionally
    /// commits the TSP-2 state and relation contracts that created the note.
    pub(crate) fn from_creation_binding_digest(
        chain_id: Hash384,
        creation_suite_binding_digest: Hash384,
    ) -> Result<Self, Tsp2NoteNullifierError> {
        Self::from_suite_namespace_digest(chain_id, creation_suite_binding_digest)
    }

    pub const fn chain_id(self) -> Hash384 {
        self.chain_id
    }

    pub const fn suite_namespace_digest(self) -> Hash384 {
        self.suite_namespace_digest
    }

    /// Derives the canonical public nullifier for one fully bound note.
    pub(crate) fn derive(
        self,
        owner_authorization_secret: &Tsp2OwnerAuthorizationSecret,
        binding: Tsp2NoteNullifierBinding,
    ) -> Result<Tsp2NoteNullifier, Tsp2NoteNullifierError> {
        tsp2_note_nullifier(self, owner_authorization_secret, binding)
    }
}

/// Private nullifier inputs. Bind the owner secret to the immutable recipient
/// record and keep the source position out of public records.
#[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(crate) struct Tsp2NoteNullifierBinding {
    note_leaf_index: u64,
    note_id: Hash384,
    note_commitment: Hash384,
    recipient_record_digest: Hash384,
    owner_authorization_commitment: Tsp2OwnerAuthorizationCommitment,
}

impl Tsp2NoteNullifierBinding {
    /// Creates one fixed-width private note binding with nonzero hashes.
    pub(crate) fn new(
        note_leaf_index: u64,
        note_id: Hash384,
        note_commitment: Hash384,
        recipient_record_digest: Hash384,
        owner_authorization_commitment: Tsp2OwnerAuthorizationCommitment,
    ) -> Result<Self, Tsp2NoteNullifierError> {
        if note_id == Hash384::ZERO {
            return Err(Tsp2NoteNullifierError::ZeroNoteId);
        }
        if note_commitment == Hash384::ZERO {
            return Err(Tsp2NoteNullifierError::ZeroNoteCommitment);
        }
        if recipient_record_digest == Hash384::ZERO {
            return Err(Tsp2NoteNullifierError::ZeroRecipientRecordDigest);
        }
        Ok(Self {
            note_leaf_index,
            note_id,
            note_commitment,
            recipient_record_digest,
            owner_authorization_commitment,
        })
    }
}

/// Computes the public nullifier for one confidential note.
///
/// The owner-authorization secret remains a private prover witness. The active relation must
/// additionally prove that it opens `owner_authorization_commitment`, that this commitment belongs
/// to the authenticated recipient record, and that the note opening produces the supplied note
/// identity and commitment.
pub(crate) fn tsp2_note_nullifier(
    context: Tsp2NoteNullifierContext,
    owner_authorization_secret: &Tsp2OwnerAuthorizationSecret,
    binding: Tsp2NoteNullifierBinding,
) -> Result<Tsp2NoteNullifier, Tsp2NoteNullifierError> {
    Tsp2NoteNullifier::from_hash384(sha384_domain_hash(
        TSP2_NOTE_NULLIFIER_DOMAIN,
        &[
            &TSP2_NOTE_NULLIFIER_VERSION.to_be_bytes(),
            context.chain_id.as_bytes(),
            context.suite_namespace_digest.as_bytes(),
            &binding.note_leaf_index.to_be_bytes(),
            binding.note_id.as_bytes(),
            binding.note_commitment.as_bytes(),
            binding.recipient_record_digest.as_bytes(),
            binding
                .owner_authorization_commitment
                .as_hash384()
                .as_bytes(),
            owner_authorization_secret.as_bytes(),
        ],
    ))
}

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum Tsp2NoteNullifierError {
    #[error("TSP-2 note nullifier requires a nonzero chain ID")]
    ZeroChainId,
    #[error("TSP-2 note nullifier requires a nonzero creation-suite namespace digest")]
    ZeroSuiteNamespaceDigest,
    #[error("TSP-2 note nullifier requires a nonzero note ID")]
    ZeroNoteId,
    #[error("TSP-2 note nullifier requires a nonzero note commitment")]
    ZeroNoteCommitment,
    #[error("TSP-2 note nullifier requires a nonzero recipient record digest")]
    ZeroRecipientRecordDigest,
    #[error("the all-zero TSP-2 note nullifier is reserved")]
    ZeroNullifier,
}

#[cfg(test)]
mod tests;
