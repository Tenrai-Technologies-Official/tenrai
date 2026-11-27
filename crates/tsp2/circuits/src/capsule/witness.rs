//! Sender-side inputs for the capsule relation. Preflight checks how the inputs are bound.
//! The relation derives the ML-KEM shared secret and AEAD key from the sender's
//! encapsulation seed and private recipient record.

use core::fmt;

use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use zeroize::Zeroize;

#[cfg(test)]
use crate::relation::anchor::{ML_KEM768_PUBLIC_KEY_BYTES, OWNER_SPEND_LOCK_BYTES};
use crate::{
    hash::sha384::{SHA384_DIGEST_BYTES, domain_hash_reference},
    relation::anchor::{RecipientMembershipWitness, recipient_record_digest_reference},
};

pub(crate) const TSP2_CAPSULE_VERSION: u16 = 1;
pub(crate) const TSP2_CAPSULE_SUITE_ID: u16 = 1;
pub(crate) const TSP2_NOTE_OPENING_VERSION: u16 = 2;

/// `SHAKE256-384` domain for the public KEM/nonce transcript.
pub(crate) const TSP2_CAPSULE_CONTEXT_DOMAIN: &[u8] = b"TRAI_TSP2_V4_CAPSULE_CONTEXT_V1";
/// `SHAKE256-256` domain for the ML-KEM shared-secret KDF.
pub(crate) const TSP2_CAPSULE_KEY_DOMAIN: &[u8] = b"TRAI_TSP2_V4_CAPSULE_KEY_V1";
/// `SHAKE256-384` domain for XChaCha20-Poly1305 associated data.
pub(crate) const TSP2_CAPSULE_AAD_DOMAIN: &[u8] = b"TRAI_TSP2_V4_CAPSULE_AAD_V1";
/// Canonical SHA-384 domain that binds every raw capsule byte to the output.
pub(crate) const TSP2_CAPSULE_DIGEST_DOMAIN: &[u8] = b"TRAI_TSP2_V4_CAPSULE_DIGEST_V1";
/// Canonical SHA-384 domain for the private note opening.
pub(crate) const TSP2_NOTE_COMMITMENT_DOMAIN: &[u8] = b"TRAI_TSP2_V4_NOTE_COMMITMENT_V2";

pub(crate) const TSP2_CAPSULE_VERSION_OFFSET: usize = 0;
pub(crate) const TSP2_CAPSULE_VERSION_BYTES: usize = 2;
pub(crate) const TSP2_CAPSULE_SUITE_OFFSET: usize =
    TSP2_CAPSULE_VERSION_OFFSET + TSP2_CAPSULE_VERSION_BYTES;
pub(crate) const TSP2_CAPSULE_SUITE_BYTES: usize = 2;
pub(crate) const TSP2_CAPSULE_CREATION_SUITE_OFFSET: usize =
    TSP2_CAPSULE_SUITE_OFFSET + TSP2_CAPSULE_SUITE_BYTES;
pub(crate) const TSP2_CAPSULE_CREATION_SUITE_BYTES: usize = SHA384_DIGEST_BYTES;
pub(crate) const TSP2_CAPSULE_KEM_CIPHERTEXT_OFFSET: usize =
    TSP2_CAPSULE_CREATION_SUITE_OFFSET + TSP2_CAPSULE_CREATION_SUITE_BYTES;
pub(crate) const TSP2_CAPSULE_KEM_CIPHERTEXT_BYTES: usize = 1_088;
pub(crate) const TSP2_CAPSULE_NONCE_OFFSET: usize =
    TSP2_CAPSULE_KEM_CIPHERTEXT_OFFSET + TSP2_CAPSULE_KEM_CIPHERTEXT_BYTES;
pub(crate) const TSP2_CAPSULE_NONCE_BYTES: usize = 24;
pub(crate) const TSP2_CAPSULE_SEALED_OPENING_OFFSET: usize =
    TSP2_CAPSULE_NONCE_OFFSET + TSP2_CAPSULE_NONCE_BYTES;
pub(crate) const TSP2_CAPSULE_SEALED_OPENING_BYTES: usize = 256;
pub(crate) const TSP2_CAPSULE_AEAD_CIPHERTEXT_BYTES: usize = 240;
pub(crate) const TSP2_CAPSULE_AEAD_TAG_OFFSET: usize =
    TSP2_CAPSULE_SEALED_OPENING_OFFSET + TSP2_CAPSULE_AEAD_CIPHERTEXT_BYTES;
pub(crate) const TSP2_CAPSULE_AEAD_TAG_BYTES: usize = 16;
pub(crate) const TSP2_CAPSULE_BYTES: usize =
    TSP2_CAPSULE_SEALED_OPENING_OFFSET + TSP2_CAPSULE_SEALED_OPENING_BYTES;

pub(crate) const TSP2_NOTE_OPENING_BYTES: usize = 240;
pub(crate) const TSP2_NOTE_OPENING_CHAIN_ID_OFFSET: usize = 0;
pub(crate) const TSP2_NOTE_OPENING_CHAIN_ID_BYTES: usize = SHA384_DIGEST_BYTES;
pub(crate) const TSP2_NOTE_OPENING_NOTE_ID_OFFSET: usize =
    TSP2_NOTE_OPENING_CHAIN_ID_OFFSET + TSP2_NOTE_OPENING_CHAIN_ID_BYTES;
pub(crate) const TSP2_NOTE_OPENING_NOTE_ID_BYTES: usize = SHA384_DIGEST_BYTES;
pub(crate) const TSP2_NOTE_OPENING_VALUE_OFFSET: usize =
    TSP2_NOTE_OPENING_NOTE_ID_OFFSET + TSP2_NOTE_OPENING_NOTE_ID_BYTES;
pub(crate) const TSP2_NOTE_OPENING_VALUE_BYTES: usize = 16;
pub(crate) const TSP2_NOTE_OPENING_RECIPIENT_RECORD_DIGEST_OFFSET: usize =
    TSP2_NOTE_OPENING_VALUE_OFFSET + TSP2_NOTE_OPENING_VALUE_BYTES;
pub(crate) const TSP2_NOTE_OPENING_RECIPIENT_RECORD_DIGEST_BYTES: usize = SHA384_DIGEST_BYTES;
pub(crate) const TSP2_NOTE_OPENING_OWNER_AUTHORIZATION_OFFSET: usize =
    TSP2_NOTE_OPENING_RECIPIENT_RECORD_DIGEST_OFFSET
        + TSP2_NOTE_OPENING_RECIPIENT_RECORD_DIGEST_BYTES;
pub(crate) const TSP2_NOTE_OPENING_OWNER_AUTHORIZATION_BYTES: usize = SHA384_DIGEST_BYTES;
pub(crate) const TSP2_NOTE_OPENING_BLINDING_OFFSET: usize =
    TSP2_NOTE_OPENING_OWNER_AUTHORIZATION_OFFSET + TSP2_NOTE_OPENING_OWNER_AUTHORIZATION_BYTES;
pub(crate) const TSP2_NOTE_OPENING_BLINDING_BYTES: usize = 32;

/// Width of the sender's FIPS 203 encapsulation seed.
pub(crate) const TSP2_ML_KEM768_ENCAPSULATION_SEED_BYTES: usize = 32;
/// FIPS 203 ML-KEM-768 shared-secret width.
pub(crate) const TSP2_ML_KEM768_SHARED_SECRET_BYTES: usize = 32;

/// A named fixed-width field in a witness grammar.  These descriptions are
/// documentation data for the eventual AIR layout, never a network codec.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Tsp2FixedField {
    pub(crate) name: &'static str,
    pub(crate) offset: usize,
    pub(crate) bytes: usize,
}

/// Raw capsule byte layout. All fields are public recovery data.
pub(crate) const TSP2_CAPSULE_LAYOUT: [Tsp2FixedField; 6] = [
    Tsp2FixedField {
        name: "format_version_u16be",
        offset: TSP2_CAPSULE_VERSION_OFFSET,
        bytes: TSP2_CAPSULE_VERSION_BYTES,
    },
    Tsp2FixedField {
        name: "capsule_suite_id_u16be",
        offset: TSP2_CAPSULE_SUITE_OFFSET,
        bytes: TSP2_CAPSULE_SUITE_BYTES,
    },
    Tsp2FixedField {
        name: "creation_suite_binding_digest",
        offset: TSP2_CAPSULE_CREATION_SUITE_OFFSET,
        bytes: TSP2_CAPSULE_CREATION_SUITE_BYTES,
    },
    Tsp2FixedField {
        name: "ml_kem_768_ciphertext",
        offset: TSP2_CAPSULE_KEM_CIPHERTEXT_OFFSET,
        bytes: TSP2_CAPSULE_KEM_CIPHERTEXT_BYTES,
    },
    Tsp2FixedField {
        name: "xchacha20_poly1305_nonce",
        offset: TSP2_CAPSULE_NONCE_OFFSET,
        bytes: TSP2_CAPSULE_NONCE_BYTES,
    },
    Tsp2FixedField {
        name: "xchacha20_poly1305_ciphertext_and_tag",
        offset: TSP2_CAPSULE_SEALED_OPENING_OFFSET,
        bytes: TSP2_CAPSULE_SEALED_OPENING_BYTES,
    },
];

/// Private note-opening plaintext layout. It becomes public only to its intended recipient after
/// successful authenticated decryption.
pub(crate) const TSP2_NOTE_OPENING_LAYOUT: [Tsp2FixedField; 6] = [
    Tsp2FixedField {
        name: "chain_id",
        offset: TSP2_NOTE_OPENING_CHAIN_ID_OFFSET,
        bytes: TSP2_NOTE_OPENING_CHAIN_ID_BYTES,
    },
    Tsp2FixedField {
        name: "note_id",
        offset: TSP2_NOTE_OPENING_NOTE_ID_OFFSET,
        bytes: TSP2_NOTE_OPENING_NOTE_ID_BYTES,
    },
    Tsp2FixedField {
        name: "value_atoms_u128be",
        offset: TSP2_NOTE_OPENING_VALUE_OFFSET,
        bytes: TSP2_NOTE_OPENING_VALUE_BYTES,
    },
    Tsp2FixedField {
        name: "recipient_record_digest",
        offset: TSP2_NOTE_OPENING_RECIPIENT_RECORD_DIGEST_OFFSET,
        bytes: TSP2_NOTE_OPENING_RECIPIENT_RECORD_DIGEST_BYTES,
    },
    Tsp2FixedField {
        name: "owner_authorization_commitment",
        offset: TSP2_NOTE_OPENING_OWNER_AUTHORIZATION_OFFSET,
        bytes: TSP2_NOTE_OPENING_OWNER_AUTHORIZATION_BYTES,
    },
    Tsp2FixedField {
        name: "note_blinding",
        offset: TSP2_NOTE_OPENING_BLINDING_OFFSET,
        bytes: TSP2_NOTE_OPENING_BLINDING_BYTES,
    },
];

/// Public values that the complete relation must bind to its one canonical transfer statement and
/// retained capsule bytes.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct Tsp2CapsuleCryptoPublicInputs {
    chain_id: [u8; SHA384_DIGEST_BYTES],
    note_commitment: [u8; SHA384_DIGEST_BYTES],
    capsule_digest: [u8; SHA384_DIGEST_BYTES],
    capsule: [u8; TSP2_CAPSULE_BYTES],
}

impl Tsp2CapsuleCryptoPublicInputs {
    pub(crate) const fn new(
        chain_id: [u8; SHA384_DIGEST_BYTES],
        note_commitment: [u8; SHA384_DIGEST_BYTES],
        capsule_digest: [u8; SHA384_DIGEST_BYTES],
        capsule: [u8; TSP2_CAPSULE_BYTES],
    ) -> Self {
        Self {
            chain_id,
            note_commitment,
            capsule_digest,
            capsule,
        }
    }
}

impl fmt::Debug for Tsp2CapsuleCryptoPublicInputs {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Tsp2CapsuleCryptoPublicInputs")
            .field("chain_id", &"[PUBLIC]")
            .field("note_commitment", &"[PUBLIC]")
            .field("capsule_digest", &"[PUBLIC]")
            .field("capsule_bytes", &TSP2_CAPSULE_BYTES)
            .finish()
    }
}

/// Private capsule inputs. The enclosing relation proves recipient-record membership
/// against the finalized root. The encapsulation seed stays with the sender.
pub(crate) struct Tsp2CapsuleCryptoPrivateWitness {
    recipient_membership: RecipientMembershipWitness,
    note_opening: [u8; TSP2_NOTE_OPENING_BYTES],
    encapsulation_seed: [u8; TSP2_ML_KEM768_ENCAPSULATION_SEED_BYTES],
}

impl Tsp2CapsuleCryptoPrivateWitness {
    pub(crate) const fn new(
        recipient_membership: RecipientMembershipWitness,
        note_opening: [u8; TSP2_NOTE_OPENING_BYTES],
        encapsulation_seed: [u8; TSP2_ML_KEM768_ENCAPSULATION_SEED_BYTES],
    ) -> Self {
        Self {
            recipient_membership,
            note_opening,
            encapsulation_seed,
        }
    }

    pub(crate) const fn encapsulation_seed_for_air_input(
        &self,
    ) -> &[u8; TSP2_ML_KEM768_ENCAPSULATION_SEED_BYTES] {
        &self.encapsulation_seed
    }
}

impl Drop for Tsp2CapsuleCryptoPrivateWitness {
    fn drop(&mut self) {
        // Clear the private opening and sender seed when dropping the witness.
        // Those are private AIR inputs.
        // The recipient membership contains public record data.
        self.note_opening.zeroize();
        self.encapsulation_seed.zeroize();
    }
}

impl fmt::Debug for Tsp2CapsuleCryptoPrivateWitness {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Tsp2CapsuleCryptoPrivateWitness([SECRET])")
    }
}

/// Complete input shape for one TSP-2 capsule-cryptography relation.
///
/// Constructing or preflighting this value never produces a proof.
pub(crate) struct Tsp2CapsuleCryptoWitness {
    public: Tsp2CapsuleCryptoPublicInputs,
    private: Tsp2CapsuleCryptoPrivateWitness,
}

impl Tsp2CapsuleCryptoWitness {
    pub(crate) const fn new(
        public: Tsp2CapsuleCryptoPublicInputs,
        private: Tsp2CapsuleCryptoPrivateWitness,
    ) -> Self {
        Self { public, private }
    }

    /// Reconstructs only the fixed public transcript and validates the non-cryptographic joins.
    /// This is a host reference for AIR input construction, not a KEM/AEAD verifier.
    pub(crate) fn preflight(&self) -> Result<Tsp2CapsuleCryptoTranscript, Tsp2CapsuleCryptoError> {
        if all_zero(&self.public.chain_id) {
            return Err(Tsp2CapsuleCryptoError::ZeroChainId);
        }
        if all_zero(&self.public.note_commitment) {
            return Err(Tsp2CapsuleCryptoError::ZeroNoteCommitment);
        }

        let capsule = CapsuleParts::parse(&self.public.capsule)?;
        let opening = NoteOpeningParts::parse(&self.private.note_opening)?;
        if opening.chain_id != self.public.chain_id {
            return Err(Tsp2CapsuleCryptoError::OpeningChainIdMismatch);
        }

        let recipient_record_digest =
            recipient_record_digest_reference(&self.private.recipient_membership);
        if opening.recipient_record_digest != recipient_record_digest {
            return Err(Tsp2CapsuleCryptoError::RecipientRecordDigestMismatch);
        }
        if opening.owner_authorization_commitment
            != self
                .private
                .recipient_membership
                .owner_authorization_commitment
        {
            return Err(Tsp2CapsuleCryptoError::OwnerAuthorizationCommitmentMismatch);
        }

        let expected_note_commitment = note_commitment_reference(
            &self.public.chain_id,
            &capsule.creation_suite_binding_digest,
            &opening,
        );
        if expected_note_commitment != self.public.note_commitment {
            return Err(Tsp2CapsuleCryptoError::NoteCommitmentMismatch);
        }

        let expected_capsule_digest = capsule_digest_reference(
            &self.public.chain_id,
            &self.public.note_commitment,
            &self.public.capsule,
        );
        if expected_capsule_digest != self.public.capsule_digest {
            return Err(Tsp2CapsuleCryptoError::CapsuleDigestMismatch);
        }

        let context = capsule_context_reference(
            &self.public.chain_id,
            &capsule.creation_suite_binding_digest,
            &self.public.note_commitment,
            &capsule.kem_ciphertext,
            &capsule.nonce,
        );
        let aad = capsule_aad_reference(&context);
        Ok(Tsp2CapsuleCryptoTranscript {
            creation_suite_binding_digest: capsule.creation_suite_binding_digest,
            kem_ciphertext: capsule.kem_ciphertext,
            nonce: capsule.nonce,
            sealed_opening: capsule.sealed_opening,
            context,
            aad,
        })
    }
}

impl fmt::Debug for Tsp2CapsuleCryptoWitness {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Tsp2CapsuleCryptoWitness")
            .field("public", &self.public)
            .field("private", &"[SECRET]")
            .finish()
    }
}

/// The capsule's ciphertext-and-tag bytes are included; they must be constrained by
/// XChaCha20-Poly1305, not carried through this host structure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Tsp2CapsuleCryptoTranscript {
    pub(crate) creation_suite_binding_digest: [u8; SHA384_DIGEST_BYTES],
    pub(crate) kem_ciphertext: [u8; TSP2_CAPSULE_KEM_CIPHERTEXT_BYTES],
    pub(crate) nonce: [u8; TSP2_CAPSULE_NONCE_BYTES],
    pub(crate) sealed_opening: [u8; TSP2_CAPSULE_SEALED_OPENING_BYTES],
    pub(crate) context: [u8; SHA384_DIGEST_BYTES],
    pub(crate) aad: [u8; SHA384_DIGEST_BYTES],
}

/// Errors from the host-side grammar/preflight reference.  None of these
/// variants represents an ML-KEM or AEAD verification result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Tsp2CapsuleCryptoError {
    UnsupportedCapsuleVersion(u16),
    UnsupportedCapsuleSuite(u16),
    ZeroChainId,
    ZeroCreationSuiteBinding,
    ZeroNoteCommitment,
    ZeroNoteId,
    ZeroNoteValue,
    ZeroRecipientRecordDigest,
    ZeroOwnerAuthorizationCommitment,
    ZeroNoteBlinding,
    OpeningChainIdMismatch,
    RecipientRecordDigestMismatch,
    OwnerAuthorizationCommitmentMismatch,
    NoteCommitmentMismatch,
    CapsuleDigestMismatch,
}

#[derive(Clone, Copy)]
struct CapsuleParts {
    creation_suite_binding_digest: [u8; SHA384_DIGEST_BYTES],
    kem_ciphertext: [u8; TSP2_CAPSULE_KEM_CIPHERTEXT_BYTES],
    nonce: [u8; TSP2_CAPSULE_NONCE_BYTES],
    sealed_opening: [u8; TSP2_CAPSULE_SEALED_OPENING_BYTES],
}

impl CapsuleParts {
    fn parse(bytes: &[u8; TSP2_CAPSULE_BYTES]) -> Result<Self, Tsp2CapsuleCryptoError> {
        let version = u16::from_be_bytes(
            bytes[TSP2_CAPSULE_VERSION_OFFSET
                ..TSP2_CAPSULE_VERSION_OFFSET + TSP2_CAPSULE_VERSION_BYTES]
                .try_into()
                .expect("fixed TSP-2 capsule version width"),
        );
        if version != TSP2_CAPSULE_VERSION {
            return Err(Tsp2CapsuleCryptoError::UnsupportedCapsuleVersion(version));
        }
        let suite = u16::from_be_bytes(
            bytes[TSP2_CAPSULE_SUITE_OFFSET..TSP2_CAPSULE_SUITE_OFFSET + TSP2_CAPSULE_SUITE_BYTES]
                .try_into()
                .expect("fixed TSP-2 capsule suite width"),
        );
        if suite != TSP2_CAPSULE_SUITE_ID {
            return Err(Tsp2CapsuleCryptoError::UnsupportedCapsuleSuite(suite));
        }
        let creation_suite_binding_digest = array_copy(
            &bytes[TSP2_CAPSULE_CREATION_SUITE_OFFSET
                ..TSP2_CAPSULE_CREATION_SUITE_OFFSET + TSP2_CAPSULE_CREATION_SUITE_BYTES],
        );
        if all_zero(&creation_suite_binding_digest) {
            return Err(Tsp2CapsuleCryptoError::ZeroCreationSuiteBinding);
        }
        Ok(Self {
            creation_suite_binding_digest,
            kem_ciphertext: array_copy(
                &bytes[TSP2_CAPSULE_KEM_CIPHERTEXT_OFFSET
                    ..TSP2_CAPSULE_KEM_CIPHERTEXT_OFFSET + TSP2_CAPSULE_KEM_CIPHERTEXT_BYTES],
            ),
            nonce: array_copy(
                &bytes[TSP2_CAPSULE_NONCE_OFFSET
                    ..TSP2_CAPSULE_NONCE_OFFSET + TSP2_CAPSULE_NONCE_BYTES],
            ),
            sealed_opening: array_copy(
                &bytes[TSP2_CAPSULE_SEALED_OPENING_OFFSET
                    ..TSP2_CAPSULE_SEALED_OPENING_OFFSET + TSP2_CAPSULE_SEALED_OPENING_BYTES],
            ),
        })
    }
}

#[derive(Clone, Copy)]
struct NoteOpeningParts {
    chain_id: [u8; SHA384_DIGEST_BYTES],
    note_id: [u8; SHA384_DIGEST_BYTES],
    value_atoms: [u8; TSP2_NOTE_OPENING_VALUE_BYTES],
    recipient_record_digest: [u8; SHA384_DIGEST_BYTES],
    owner_authorization_commitment: [u8; SHA384_DIGEST_BYTES],
    blinding: [u8; TSP2_NOTE_OPENING_BLINDING_BYTES],
}

impl NoteOpeningParts {
    fn parse(bytes: &[u8; TSP2_NOTE_OPENING_BYTES]) -> Result<Self, Tsp2CapsuleCryptoError> {
        let chain_id = array_copy(
            &bytes[TSP2_NOTE_OPENING_CHAIN_ID_OFFSET
                ..TSP2_NOTE_OPENING_CHAIN_ID_OFFSET + TSP2_NOTE_OPENING_CHAIN_ID_BYTES],
        );
        let note_id = array_copy(
            &bytes[TSP2_NOTE_OPENING_NOTE_ID_OFFSET
                ..TSP2_NOTE_OPENING_NOTE_ID_OFFSET + TSP2_NOTE_OPENING_NOTE_ID_BYTES],
        );
        let value_atoms = array_copy(
            &bytes[TSP2_NOTE_OPENING_VALUE_OFFSET
                ..TSP2_NOTE_OPENING_VALUE_OFFSET + TSP2_NOTE_OPENING_VALUE_BYTES],
        );
        let recipient_record_digest = array_copy(
            &bytes[TSP2_NOTE_OPENING_RECIPIENT_RECORD_DIGEST_OFFSET
                ..TSP2_NOTE_OPENING_RECIPIENT_RECORD_DIGEST_OFFSET
                    + TSP2_NOTE_OPENING_RECIPIENT_RECORD_DIGEST_BYTES],
        );
        let owner_authorization_commitment = array_copy(
            &bytes[TSP2_NOTE_OPENING_OWNER_AUTHORIZATION_OFFSET
                ..TSP2_NOTE_OPENING_OWNER_AUTHORIZATION_OFFSET
                    + TSP2_NOTE_OPENING_OWNER_AUTHORIZATION_BYTES],
        );
        let blinding = array_copy(
            &bytes[TSP2_NOTE_OPENING_BLINDING_OFFSET
                ..TSP2_NOTE_OPENING_BLINDING_OFFSET + TSP2_NOTE_OPENING_BLINDING_BYTES],
        );
        if all_zero(&note_id) {
            return Err(Tsp2CapsuleCryptoError::ZeroNoteId);
        }
        if all_zero(&value_atoms) {
            return Err(Tsp2CapsuleCryptoError::ZeroNoteValue);
        }
        if all_zero(&recipient_record_digest) {
            return Err(Tsp2CapsuleCryptoError::ZeroRecipientRecordDigest);
        }
        if all_zero(&owner_authorization_commitment) {
            return Err(Tsp2CapsuleCryptoError::ZeroOwnerAuthorizationCommitment);
        }
        if all_zero(&blinding) {
            return Err(Tsp2CapsuleCryptoError::ZeroNoteBlinding);
        }
        Ok(Self {
            chain_id,
            note_id,
            value_atoms,
            recipient_record_digest,
            owner_authorization_commitment,
            blinding,
        })
    }
}

/// Public transcript used by the relation's KEM/nonce binding. A relation must derive
/// this inside the trace.
pub(crate) fn capsule_context_reference(
    chain_id: &[u8; SHA384_DIGEST_BYTES],
    creation_suite_binding_digest: &[u8; SHA384_DIGEST_BYTES],
    note_commitment: &[u8; SHA384_DIGEST_BYTES],
    kem_ciphertext: &[u8; TSP2_CAPSULE_KEM_CIPHERTEXT_BYTES],
    nonce: &[u8; TSP2_CAPSULE_NONCE_BYTES],
) -> [u8; SHA384_DIGEST_BYTES] {
    let version = TSP2_CAPSULE_VERSION.to_be_bytes();
    let suite = TSP2_CAPSULE_SUITE_ID.to_be_bytes();
    shake256_output(
        TSP2_CAPSULE_CONTEXT_DOMAIN,
        &[
            &version,
            &suite,
            chain_id,
            creation_suite_binding_digest,
            note_commitment,
            kem_ciphertext,
            nonce,
        ],
    )
}

/// Associated-data derivation. It is public, but must still be recomputed by the relation rather
/// than accepted as a caller input.
pub(crate) fn capsule_aad_reference(
    context: &[u8; SHA384_DIGEST_BYTES],
) -> [u8; SHA384_DIGEST_BYTES] {
    shake256_output(TSP2_CAPSULE_AAD_DOMAIN, &[context])
}

/// Shared-secret KDF grammar.
pub(crate) fn capsule_aead_key_reference(
    shared_secret: &[u8; TSP2_ML_KEM768_SHARED_SECRET_BYTES],
    context: &[u8; SHA384_DIGEST_BYTES],
) -> [u8; TSP2_ML_KEM768_SHARED_SECRET_BYTES] {
    shake256_output(TSP2_CAPSULE_KEY_DOMAIN, &[shared_secret, context])
}

fn capsule_digest_reference(
    chain_id: &[u8; SHA384_DIGEST_BYTES],
    note_commitment: &[u8; SHA384_DIGEST_BYTES],
    capsule: &[u8; TSP2_CAPSULE_BYTES],
) -> [u8; SHA384_DIGEST_BYTES] {
    let version = TSP2_CAPSULE_VERSION.to_be_bytes();
    let suite = TSP2_CAPSULE_SUITE_ID.to_be_bytes();
    let creation_suite_binding_digest = &capsule[TSP2_CAPSULE_CREATION_SUITE_OFFSET
        ..TSP2_CAPSULE_CREATION_SUITE_OFFSET + TSP2_CAPSULE_CREATION_SUITE_BYTES];
    domain_hash_reference(
        TSP2_CAPSULE_DIGEST_DOMAIN,
        &[
            &version,
            &suite,
            chain_id,
            creation_suite_binding_digest,
            note_commitment,
            capsule,
        ],
    )
}

fn note_commitment_reference(
    chain_id: &[u8; SHA384_DIGEST_BYTES],
    creation_suite_binding_digest: &[u8; SHA384_DIGEST_BYTES],
    opening: &NoteOpeningParts,
) -> [u8; SHA384_DIGEST_BYTES] {
    let version = TSP2_NOTE_OPENING_VERSION.to_be_bytes();
    domain_hash_reference(
        TSP2_NOTE_COMMITMENT_DOMAIN,
        &[
            &version,
            chain_id,
            creation_suite_binding_digest,
            &opening.note_id,
            &opening.value_atoms,
            &opening.recipient_record_digest,
            &opening.owner_authorization_commitment,
            &opening.blinding,
        ],
    )
}

fn shake256_output<const N: usize>(domain: &[u8], parts: &[&[u8]]) -> [u8; N] {
    let mut hasher = Shake256::default();
    hasher.update(domain);
    for part in parts {
        hasher.update(part);
    }
    let mut output = [0; N];
    hasher.finalize_xof().read(&mut output);
    output
}

fn array_copy<const N: usize>(bytes: &[u8]) -> [u8; N] {
    bytes
        .try_into()
        .expect("the fixed TSP-2 layout slice has its declared width")
}

fn all_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|byte| *byte == 0)
}

#[cfg(test)]
mod tests;
