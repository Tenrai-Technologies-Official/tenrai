//! The note-opening commitment of private transfers: the sole preimage used to commit a private
//! note. A proof shows this preimage relation without disclosing any of its fields.

#[cfg(test)]
use rand_core::OsRng;
use rand_core::{CryptoRng, RngCore};
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::nullifier::Tsp2NoteNullifierBinding;
use super::{
    Tsp2AdmissionAnchorContext, Tsp2NoteNullifierContext, Tsp2NoteNullifierError,
    Tsp2OwnerAuthorizationCommitment, Tsp2SuiteBinding,
};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use thiserror::Error;

/// Version of the TSP-2 note-opening preimage.
///
/// Version two makes the note's creation namespace immutable witness material.
/// A later suite must never rewrite the namespace used to nullify this note.
pub(crate) const TSP2_NOTE_OPENING_VERSION: u16 = 2;
/// Domain for a TSP-2 private-note commitment.
pub(crate) const TSP2_NOTE_COMMITMENT_DOMAIN: &[u8] = b"TRAI_TSP2_V4_NOTE_COMMITMENT_V2";
/// Domain for the immutable TSP-2 note-opening grammar descriptor.
pub(crate) const TSP2_NOTE_OPENING_DESCRIPTOR_DOMAIN: &[u8] =
    b"TRAI_TSP2_V4_NOTE_OPENING_DESCRIPTOR_V2";
/// Plaintext width encrypted by the TSP-2 recipient capsule.
///
/// This is private wallet/prover material. It is fixed-width so a malformed remote capsule cannot
/// choose an allocation or field layout.
pub(crate) const TSP2_NOTE_CAPSULE_PLAINTEXT_BYTES: usize = 240;

/// The circuit commits the opening first, then binds the capsule to that commitment
/// and the recipient record. Hashing a capsule into its own note would be circular.
pub(crate) const TSP2_NOTE_OPENING_DESCRIPTOR: &[u8] = b"TSP2-V4-NOTE-OPENING-DESCRIPTOR\x00\
opening_version:u16be=2\x00\
commitment:sha384(TRAI_TSP2_V4_NOTE_COMMITMENT_V2,opening_version:u16be,chain_id:hash384,creation_v4_suite_binding_digest:hash384,note_id:hash384,value_atoms:u128be,recipient_record_digest:hash384,owner_authorization_commitment:hash384,blinding:bytes32)\x00\
creation_namespace:chain_id_and_exact_v4_suite_binding_digest_are_captured_once_when_the_note_is_created\x00\
nullifier:spends_derive_the_nullifier_namespace_from_the_note_creation_namespace_not_the_current_suite\x00\
ownership:recipient_record_digest_and_owner_authorization_commitment_must_match_the_authenticated_recipient_record\x00\
capsule:the_relation_binds_exact_capsule_bytes_to_this_commitment_and_the_recipient_record;not_part_of_commitment_to_avoid_circularity\x00\
privacy:all_opening_fields_are_private_proof_witnesses\x00\
activation:rules_with_private_transfers\x00";

/// Returns the stable fingerprint of the TSP-2 note-opening grammar.
pub(crate) fn tsp2_note_opening_descriptor_digest() -> Hash384 {
    sha384_domain_hash(
        TSP2_NOTE_OPENING_DESCRIPTOR_DOMAIN,
        &[TSP2_NOTE_OPENING_DESCRIPTOR],
    )
}

/// Derive the immutable creation namespace from authenticated relation context.
/// Spending retains this namespace across upgrades.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct Tsp2NoteCommitmentContext {
    chain_id: Hash384,
    suite_binding_digest: Hash384,
}

impl Tsp2NoteCommitmentContext {
    /// Reconstructs the sole commitment namespace from finalized state and the reviewed TSP-2 suite
    /// binding.
    pub(crate) fn from_admission_context(
        admission_context: Tsp2AdmissionAnchorContext,
        suite_binding: Tsp2SuiteBinding,
    ) -> Result<Self, Tsp2NoteOpeningError> {
        Self::new(admission_context.chain_id(), suite_binding.digest())
    }

    /// Reconstructs a retained source note's immutable creation namespace.
    ///
    /// A source witness obtains the suite digest only from the capsule it is about to authenticate.
    /// It must never replace this value with the suite selected for a later spending relation.
    pub(crate) fn from_captured_namespace(
        chain_id: Hash384,
        suite_binding_digest: Hash384,
    ) -> Result<Self, Tsp2NoteOpeningError> {
        Self::new(chain_id, suite_binding_digest)
    }

    fn new(chain_id: Hash384, suite_binding_digest: Hash384) -> Result<Self, Tsp2NoteOpeningError> {
        if chain_id == Hash384::ZERO {
            return Err(Tsp2NoteOpeningError::ZeroChainId);
        }
        if suite_binding_digest == Hash384::ZERO {
            return Err(Tsp2NoteOpeningError::ZeroSuiteBindingDigest);
        }
        Ok(Self {
            chain_id,
            suite_binding_digest,
        })
    }

    #[cfg(test)]
    pub(crate) fn for_test(
        chain_id: Hash384,
        suite_binding_digest: Hash384,
    ) -> Result<Self, Tsp2NoteOpeningError> {
        Self::new(chain_id, suite_binding_digest)
    }

    pub(crate) const fn chain_id(self) -> Hash384 {
        self.chain_id
    }

    pub(crate) const fn suite_binding_digest(self) -> Hash384 {
        self.suite_binding_digest
    }

    fn require_valid(self) -> Result<(), Tsp2NoteOpeningError> {
        if self.chain_id == Hash384::ZERO {
            return Err(Tsp2NoteOpeningError::ZeroChainId);
        }
        if self.suite_binding_digest == Hash384::ZERO {
            return Err(Tsp2NoteOpeningError::ZeroSuiteBindingDigest);
        }
        Ok(())
    }
}

/// A fresh, secret 256-bit blind from a cryptographic RNG.
/// Keep it in the local witness so the commitment stays hiding.
#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct Tsp2NoteBlinding([u8; 32]);

impl Tsp2NoteBlinding {
    /// Draws one fresh blind from the operating system CSPRNG.
    #[cfg(test)]
    pub(crate) fn random() -> Self {
        let mut rng = OsRng;
        Self::from_rng(&mut rng)
    }

    /// Draws one fresh blind from a caller-provided CSPRNG.
    pub(crate) fn from_rng(rng: &mut (impl CryptoRng + RngCore)) -> Self {
        let mut bytes = [0; 32];
        loop {
            rng.fill_bytes(&mut bytes);
            if bytes != [0; 32] {
                return Self(bytes);
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn for_test(bytes: [u8; 32]) -> Result<Self, Tsp2NoteOpeningError> {
        if bytes == [0; 32] {
            return Err(Tsp2NoteOpeningError::ZeroBlinding);
        }
        Ok(Self(bytes))
    }

    fn from_recovery_capsule(bytes: [u8; 32]) -> Result<Self, Tsp2NoteOpeningError> {
        if bytes == [0; 32] {
            return Err(Tsp2NoteOpeningError::ZeroBlinding);
        }
        Ok(Self(bytes))
    }

    fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// A nonzero typed commitment to one private TSP-2 note opening.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[repr(transparent)]
pub(crate) struct Tsp2NoteCommitment(Hash384);

impl Tsp2NoteCommitment {
    fn from_hash384(value: Hash384) -> Result<Self, Tsp2NoteOpeningError> {
        if value == Hash384::ZERO {
            return Err(Tsp2NoteOpeningError::ZeroCommitment);
        }
        Ok(Self(value))
    }

    pub(crate) const fn as_hash384(self) -> Hash384 {
        self.0
    }
}

/// Private opening of one TSP-2 note commitment.
///
/// No `Clone`, `Debug`, serialization, or public field accessor is provided: callers must keep this
/// material in their local wallet/prover boundary.
pub(crate) struct Tsp2NoteOpening {
    creation_context: Tsp2NoteCommitmentContext,
    note_id: Hash384,
    value_atoms: u128,
    recipient_record_digest: Hash384,
    owner_authorization_commitment: Tsp2OwnerAuthorizationCommitment,
    blinding: Tsp2NoteBlinding,
}

impl Tsp2NoteOpening {
    /// Capture the creation suite so upgrades preserve the note's nullifier namespace.
    pub(crate) fn new(
        creation_context: Tsp2NoteCommitmentContext,
        note_id: Hash384,
        value_atoms: u128,
        recipient_record_digest: Hash384,
        owner_authorization_commitment: Tsp2OwnerAuthorizationCommitment,
        blinding: Tsp2NoteBlinding,
    ) -> Result<Self, Tsp2NoteOpeningError> {
        creation_context.require_valid()?;
        if note_id == Hash384::ZERO {
            return Err(Tsp2NoteOpeningError::ZeroNoteId);
        }
        if value_atoms == 0 {
            return Err(Tsp2NoteOpeningError::ZeroValue);
        }
        if recipient_record_digest == Hash384::ZERO {
            return Err(Tsp2NoteOpeningError::ZeroRecipientRecordDigest);
        }
        Ok(Self {
            creation_context,
            note_id,
            value_atoms,
            recipient_record_digest,
            owner_authorization_commitment,
            blinding,
        })
    }

    /// Recomputes the nonzero commitment for this opening.
    pub(crate) fn commitment(&self) -> Result<Tsp2NoteCommitment, Tsp2NoteOpeningError> {
        Tsp2NoteCommitment::from_hash384(sha384_domain_hash(
            TSP2_NOTE_COMMITMENT_DOMAIN,
            &[
                &TSP2_NOTE_OPENING_VERSION.to_be_bytes(),
                self.creation_context.chain_id().as_bytes(),
                self.creation_context.suite_binding_digest().as_bytes(),
                self.note_id.as_bytes(),
                &self.value_atoms.to_be_bytes(),
                self.recipient_record_digest.as_bytes(),
                self.owner_authorization_commitment.as_hash384().as_bytes(),
                self.blinding.as_bytes(),
            ],
        ))
    }

    /// Requires this private opening to produce the public commitment.
    pub(crate) fn require_commitment(&self, expected: Hash384) -> Result<(), Tsp2NoteOpeningError> {
        if self.commitment()?.as_hash384() != expected {
            return Err(Tsp2NoteOpeningError::CommitmentMismatch);
        }
        Ok(())
    }

    /// Reconstructs the nullifier namespace from this note's own creation witness.
    pub(crate) fn nullifier_context(
        &self,
    ) -> Result<Tsp2NoteNullifierContext, Tsp2NoteOpeningError> {
        Tsp2NoteNullifierContext::from_creation_binding_digest(
            self.creation_context.chain_id(),
            self.creation_context.suite_binding_digest(),
        )
        .map_err(Tsp2NoteOpeningError::NullifierContext)
    }

    /// Produces the private binding needed for this note's nullifier.
    ///
    /// The commitment is checked before any binding is returned, so a note opening cannot be paired
    /// with another public leaf.
    pub(crate) fn nullifier_binding(
        &self,
        note_leaf_index: u64,
        expected_note_commitment: Hash384,
    ) -> Result<Tsp2NoteNullifierBinding, Tsp2NoteOpeningError> {
        self.require_commitment(expected_note_commitment)?;
        Tsp2NoteNullifierBinding::new(
            note_leaf_index,
            self.note_id,
            expected_note_commitment,
            self.recipient_record_digest,
            self.owner_authorization_commitment,
        )
        .map_err(Tsp2NoteOpeningError::NullifierBinding)
    }

    /// Writes the private payload authenticated by a TSP-2 recipient capsule. The caller must
    /// immediately seal the buffer and must not log, persist, or expose it outside the recipient
    /// boundary.
    pub(crate) fn write_capsule_plaintext(
        &self,
        output: &mut [u8; TSP2_NOTE_CAPSULE_PLAINTEXT_BYTES],
    ) {
        output[..48].copy_from_slice(self.creation_context.chain_id().as_bytes());
        output[48..96].copy_from_slice(self.note_id.as_bytes());
        output[96..112].copy_from_slice(&self.value_atoms.to_be_bytes());
        output[112..160].copy_from_slice(self.recipient_record_digest.as_bytes());
        output[160..208]
            .copy_from_slice(self.owner_authorization_commitment.as_hash384().as_bytes());
        output[208..240].copy_from_slice(self.blinding.as_bytes());
    }

    /// Restore an opening from authenticated capsule plaintext.
    /// Check its redundant bindings against the selected output and recipient record.
    pub(crate) fn from_recovery_capsule_plaintext(
        creation_context: Tsp2NoteCommitmentContext,
        expected_recipient_record_digest: Hash384,
        expected_owner_authorization_commitment: Tsp2OwnerAuthorizationCommitment,
        plaintext: &[u8; TSP2_NOTE_CAPSULE_PLAINTEXT_BYTES],
    ) -> Result<Self, Tsp2NoteOpeningError> {
        creation_context.require_valid()?;
        let chain_id = Hash384(copy_hash(&plaintext[..48]));
        if chain_id != creation_context.chain_id() {
            return Err(Tsp2NoteOpeningError::CapsuleChainIdMismatch);
        }
        let note_id = Hash384(copy_hash(&plaintext[48..96]));
        let value_atoms = u128::from_be_bytes(
            plaintext[96..112]
                .try_into()
                .expect("fixed TSP-2 capsule value width"),
        );
        let recipient_record_digest = Hash384(copy_hash(&plaintext[112..160]));
        if recipient_record_digest != expected_recipient_record_digest {
            return Err(Tsp2NoteOpeningError::CapsuleRecipientRecordMismatch);
        }
        let owner_authorization_commitment = Tsp2OwnerAuthorizationCommitment::from_hash384(
            Hash384(copy_hash(&plaintext[160..208])),
        )
        .map_err(|_| Tsp2NoteOpeningError::CapsuleOwnerAuthorizationMismatch)?;
        if owner_authorization_commitment != expected_owner_authorization_commitment {
            return Err(Tsp2NoteOpeningError::CapsuleOwnerAuthorizationMismatch);
        }
        let blinding = Tsp2NoteBlinding::from_recovery_capsule(
            plaintext[208..240]
                .try_into()
                .expect("fixed TSP-2 capsule blinding width"),
        )?;
        Self::new(
            creation_context,
            note_id,
            value_atoms,
            recipient_record_digest,
            owner_authorization_commitment,
            blinding,
        )
    }

    /// Requires the opening's recipient fields to match one authenticated
    /// immutable registry record before its private capsule is constructed.
    pub(crate) fn require_recipient_binding(
        &self,
        expected_recipient_record_digest: Hash384,
        expected_owner_authorization_commitment: Tsp2OwnerAuthorizationCommitment,
    ) -> Result<(), Tsp2NoteOpeningError> {
        if self.recipient_record_digest != expected_recipient_record_digest {
            return Err(Tsp2NoteOpeningError::CapsuleRecipientRecordMismatch);
        }
        if self.owner_authorization_commitment != expected_owner_authorization_commitment {
            return Err(Tsp2NoteOpeningError::CapsuleOwnerAuthorizationMismatch);
        }
        Ok(())
    }

    /// Returns the immutable creation namespace captured in this opening.
    pub(crate) const fn creation_context(&self) -> Tsp2NoteCommitmentContext {
        self.creation_context
    }

    /// Returns the hidden amount to the wallet of the note's owner, which shows it to its user and
    /// spends the note. Nothing else reads it.
    pub(crate) const fn value_atoms_for_owner(&self) -> u128 {
        self.value_atoms
    }
}

fn copy_hash(bytes: &[u8]) -> [u8; 48] {
    let mut hash = [0; 48];
    hash.copy_from_slice(bytes);
    hash
}

impl Drop for Tsp2NoteOpening {
    fn drop(&mut self) {
        self.note_id.0.zeroize();
        self.value_atoms.zeroize();
        self.recipient_record_digest.0.zeroize();
        self.creation_context.chain_id.0.zeroize();
        self.creation_context.suite_binding_digest.0.zeroize();
        self.blinding.zeroize();
    }
}

/// Failures while handling one private TSP-2 note opening.
#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub(crate) enum Tsp2NoteOpeningError {
    #[error("a TSP-2 note opening requires a nonzero chain ID")]
    ZeroChainId,
    #[error("a TSP-2 note opening requires a nonzero suite-binding digest")]
    ZeroSuiteBindingDigest,
    #[error("a TSP-2 note opening requires a nonzero note ID")]
    ZeroNoteId,
    #[error("a TSP-2 note opening requires a nonzero value")]
    ZeroValue,
    #[error("a TSP-2 note opening requires a nonzero recipient-record digest")]
    ZeroRecipientRecordDigest,
    #[error("a TSP-2 note opening requires a nonzero blind")]
    ZeroBlinding,
    #[error("a TSP-2 note opening produced the reserved zero commitment")]
    ZeroCommitment,
    #[error("a TSP-2 note opening does not match its public commitment")]
    CommitmentMismatch,
    #[error("a recovered TSP-2 capsule belongs to another chain")]
    CapsuleChainIdMismatch,
    #[error("a recovered TSP-2 capsule belongs to another recipient record")]
    CapsuleRecipientRecordMismatch,
    #[error("a recovered TSP-2 capsule has another owner authorization commitment")]
    CapsuleOwnerAuthorizationMismatch,
    #[error("a TSP-2 note opening cannot reconstruct its nullifier context: {0}")]
    NullifierContext(Tsp2NoteNullifierError),
    #[error("a TSP-2 note opening cannot bind its nullifier: {0}")]
    NullifierBinding(Tsp2NoteNullifierError),
}

#[cfg(test)]
mod tests;
