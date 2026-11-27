//! The fixed recipient capsule carries only the note-opening fields needed for recovery.

use rand_core::{CryptoRng, RngCore};
use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use tenrai_auth::{
    ML_KEM768_AEAD_BINDING_BYTES, ML_KEM768_AEAD_NONCE_BYTES, ML_KEM768_AEAD_TAG_BYTES,
    ML_KEM768_CIPHERTEXT_BYTES, MlKem768Ciphertext, MlKem768EncapsulationWitness, MlKem768KeyPair,
    MlKem768PublicKey, MlKem768SealedPayload,
};
use tenrai_primitives::{Hash384, SpendLock, sha384_domain_hash};
use thiserror::Error;
use zeroize::Zeroizing;

use super::note_opening::{
    TSP2_NOTE_CAPSULE_PLAINTEXT_BYTES, Tsp2NoteCommitmentContext, Tsp2NoteOpening,
    Tsp2NoteOpeningError,
};
use super::{Tsp2OwnerAuthorizationSecret, Tsp2RecipientRecord, Tsp2RecipientRegistryError};

/// Fixed capsule-format version for TSP-2.
pub(crate) const TSP2_CAPSULE_VERSION: u16 = 1;
/// Only capsule suite accepted by this TSP-2 grammar.
pub(crate) const TSP2_CAPSULE_SUITE_ID: u16 = 1;
/// Domain for the public transcript that binds ML-KEM and the nonce.
pub(crate) const TSP2_CAPSULE_CONTEXT_DOMAIN: &[u8] = b"TRAI_TSP2_V4_CAPSULE_CONTEXT_V1";
/// Domain supplied to the auth-side ML-KEM shared-secret KDF.
pub(crate) const TSP2_CAPSULE_KEY_DOMAIN: &[u8] = b"TRAI_TSP2_V4_CAPSULE_KEY_V1";
/// Domain for XChaCha20-Poly1305 associated data.
pub(crate) const TSP2_CAPSULE_AAD_DOMAIN: &[u8] = b"TRAI_TSP2_V4_CAPSULE_AAD_V1";
/// Domain for the public exact-byte capsule digest committed by a TSP-2 output.
pub(crate) const TSP2_CAPSULE_DIGEST_DOMAIN: &[u8] = b"TRAI_TSP2_V4_CAPSULE_DIGEST_V1";
/// Domain for the immutable capsule grammar descriptor.
pub(crate) const TSP2_CAPSULE_DESCRIPTOR_DOMAIN: &[u8] = b"TRAI_TSP2_V4_CAPSULE_DESCRIPTOR_V1";

const TSP2_CAPSULE_HEADER_BYTES: usize = 2 + 2 + 48;
const TSP2_CAPSULE_SEALED_BYTES: usize =
    TSP2_NOTE_CAPSULE_PLAINTEXT_BYTES + ML_KEM768_AEAD_TAG_BYTES;
/// Raw width of one TSP-2 capsule.
pub(crate) const TSP2_CAPSULE_BYTES: usize = TSP2_CAPSULE_HEADER_BYTES
    + ML_KEM768_CIPHERTEXT_BYTES
    + ML_KEM768_AEAD_NONCE_BYTES
    + TSP2_CAPSULE_SEALED_BYTES;

/// Immutable grammar for one TSP-2 recipient capsule.
pub(crate) const TSP2_CAPSULE_DESCRIPTOR: &[u8] = b"TSP2-V4-CAPSULE-DESCRIPTOR\x00\
format_version:u16be=1\x00\
capsule_suite_id:u16be=1\x00\
raw:format_version:u16be+capsule_suite_id:u16be+creation_v4_suite_binding_digest:hash384+ml_kem_768_ciphertext:1088+nonce:24+xchacha_sealed_note_opening:256=1420\x00\
plaintext:chain_id:hash384+note_id:hash384+value_atoms:u128be+recipient_record_digest:hash384+owner_authorization_commitment:hash384+note_blinding:bytes32=240\x00\
excludes:owner_authorization_secret+ml_kem_private_material+transparent_source_coordinate+anchor+statement_id\x00\
context:shake256_384(TRAI_TSP2_V4_CAPSULE_CONTEXT_V1,format_version,capsule_suite_id,chain_id,creation_v4_suite_binding_digest,note_commitment,ml_kem_ciphertext,nonce)\x00\
key:shake256_256(TRAI_TSP2_V4_CAPSULE_KEY_V1,ml_kem_shared_secret,context)\x00\
aad:shake256_384(TRAI_TSP2_V4_CAPSULE_AAD_V1,context)\x00\
digest:sha384(TRAI_TSP2_V4_CAPSULE_DIGEST_V1,format_version,capsule_suite_id,chain_id,creation_v4_suite_binding_digest,note_commitment,raw_1420_bytes)\x00\
relation:the_proof_verifies_exact_kem_encapsulation+context+key_derivation+aead+plaintext_commitment_and_registry_bindings\x00\
construction_witness:sender_local_unexported_encapsulation_seed_bound_to_exact_raw_capsule+exact_owner_bound_recipient_record_digest_from_record_log+requires_consuming_prover_boundary+never_serialized_or_persisted\x00\
activation:rules_with_private_transfers\x00";

/// Returns the stable fingerprint of the TSP-2 capsule grammar.
pub(crate) fn tsp2_capsule_descriptor_digest() -> Hash384 {
    sha384_domain_hash(TSP2_CAPSULE_DESCRIPTOR_DOMAIN, &[TSP2_CAPSULE_DESCRIPTOR])
}

/// Locally authenticated public context used to construct or open one capsule.
///
/// Its creation namespace must originate in finality plus the TSP-2 suite; `note_commitment` is the
/// public commitment held in the output/log entry.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct Tsp2CapsuleContext {
    creation_context: Tsp2NoteCommitmentContext,
    note_commitment: Hash384,
}

impl Tsp2CapsuleContext {
    pub(crate) fn new(
        creation_context: Tsp2NoteCommitmentContext,
        note_commitment: Hash384,
    ) -> Result<Self, Tsp2CapsuleError> {
        if creation_context.chain_id() == Hash384::ZERO {
            return Err(Tsp2CapsuleError::ZeroChainId);
        }
        if creation_context.suite_binding_digest() == Hash384::ZERO {
            return Err(Tsp2CapsuleError::ZeroCreationSuiteBinding);
        }
        if note_commitment == Hash384::ZERO {
            return Err(Tsp2CapsuleError::ZeroNoteCommitment);
        }
        Ok(Self {
            creation_context,
            note_commitment,
        })
    }

    pub(crate) const fn creation_context(self) -> Tsp2NoteCommitmentContext {
        self.creation_context
    }

    pub(crate) const fn note_commitment(self) -> Hash384 {
        self.note_commitment
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Tsp2CapsuleHeader {
    creation_suite_binding_digest: Hash384,
}

impl Tsp2CapsuleHeader {
    fn from_context(context: Tsp2CapsuleContext) -> Self {
        Self {
            creation_suite_binding_digest: context.creation_context().suite_binding_digest(),
        }
    }

    fn from_bytes(bytes: &[u8; TSP2_CAPSULE_BYTES]) -> Result<Self, Tsp2CapsuleError> {
        let version = u16::from_be_bytes([bytes[0], bytes[1]]);
        if version != TSP2_CAPSULE_VERSION {
            return Err(Tsp2CapsuleError::UnsupportedVersion(version));
        }
        let suite_id = u16::from_be_bytes([bytes[2], bytes[3]]);
        if suite_id != TSP2_CAPSULE_SUITE_ID {
            return Err(Tsp2CapsuleError::UnsupportedSuiteId(suite_id));
        }
        let creation_suite_binding_digest = Hash384(copy_hash(&bytes[4..52]));
        if creation_suite_binding_digest == Hash384::ZERO {
            return Err(Tsp2CapsuleError::ZeroCreationSuiteBinding);
        }
        Ok(Self {
            creation_suite_binding_digest,
        })
    }

    fn write(self, bytes: &mut [u8; TSP2_CAPSULE_BYTES]) {
        bytes[..2].copy_from_slice(&TSP2_CAPSULE_VERSION.to_be_bytes());
        bytes[2..4].copy_from_slice(&TSP2_CAPSULE_SUITE_ID.to_be_bytes());
        bytes[4..52].copy_from_slice(self.creation_suite_binding_digest.as_bytes());
    }

    fn require_context(self, context: Tsp2CapsuleContext) -> Result<(), Tsp2CapsuleError> {
        if self.creation_suite_binding_digest != context.creation_context().suite_binding_digest() {
            return Err(Tsp2CapsuleError::CreationSuiteBindingMismatch);
        }
        Ok(())
    }
}

/// Public bytes of one TSP-2 recipient capsule.
///
/// The raw bytes are public and must be retained by archive/recovery history, but they are accepted
/// only after `digest` has been checked against the finalized private-note log entry.
#[derive(Clone, Eq, PartialEq)]
pub(crate) struct Tsp2Capsule {
    bytes: [u8; TSP2_CAPSULE_BYTES],
}

/// What a capsule is sealed from: the recipient's ML-KEM key, the header, the
/// note plaintext and the recipient record digest.
type SealMaterial = (
    MlKem768PublicKey,
    Tsp2CapsuleHeader,
    Zeroizing<[u8; TSP2_NOTE_CAPSULE_PLAINTEXT_BYTES]>,
    Hash384,
);

impl Tsp2Capsule {
    /// Seal a note opening to an authenticated recipient record.
    /// The proof separately verifies the encryption relation.
    #[cfg(test)]
    pub(crate) fn seal(
        context: Tsp2CapsuleContext,
        opening: &Tsp2NoteOpening,
        recipient_owner: SpendLock,
        recipient_record: &Tsp2RecipientRecord,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<Self, Tsp2CapsuleError> {
        let (public_key, header, plaintext, _) =
            Self::seal_material(context, opening, recipient_owner, recipient_record)?;
        let sealed = public_key
            .seal_bound_payload_with_transcript(
                rng,
                TSP2_CAPSULE_KEY_DOMAIN,
                &plaintext[..],
                |kem_ciphertext, nonce| {
                    let transcript_context =
                        capsule_context(header, context, kem_ciphertext.as_bytes(), nonce);
                    let aad = capsule_aad(&transcript_context);
                    (transcript_context, aad)
                },
            )
            .map_err(|_| Tsp2CapsuleError::Seal)?;
        Self::from_header_and_sealed(header, sealed)
    }

    /// Retain the sender-local ML-KEM witness for proving.
    /// The witness stays outside the capsule and all persisted or transmitted records.
    pub(crate) fn seal_for_proving(
        context: Tsp2CapsuleContext,
        opening: &Tsp2NoteOpening,
        recipient_owner: SpendLock,
        recipient_record: &Tsp2RecipientRecord,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<(Self, Tsp2CapsuleConstructionWitness), Tsp2CapsuleError> {
        let (public_key, header, plaintext, recipient_record_digest) =
            Self::seal_material(context, opening, recipient_owner, recipient_record)?;
        let (sealed, kem_witness) = public_key
            .seal_bound_payload_with_transcript_and_witness(
                rng,
                TSP2_CAPSULE_KEY_DOMAIN,
                &plaintext[..],
                |kem_ciphertext, nonce| {
                    let transcript_context =
                        capsule_context(header, context, kem_ciphertext.as_bytes(), nonce);
                    let aad = capsule_aad(&transcript_context);
                    (transcript_context, aad)
                },
            )
            .map_err(|_| Tsp2CapsuleError::Seal)?;
        let capsule = Self::from_header_and_sealed(header, sealed)?;
        let witness = Tsp2CapsuleConstructionWitness::new(
            context,
            &capsule,
            recipient_record_digest,
            kem_witness,
        )?;
        Ok((capsule, witness))
    }

    fn seal_material(
        context: Tsp2CapsuleContext,
        opening: &Tsp2NoteOpening,
        recipient_owner: SpendLock,
        recipient_record: &Tsp2RecipientRecord,
    ) -> Result<SealMaterial, Tsp2CapsuleError> {
        opening.require_commitment(context.note_commitment())?;
        if opening.creation_context() != context.creation_context() {
            return Err(Tsp2CapsuleError::CreationContextMismatch);
        }
        let record_digest = recipient_record.digest_for_owner(recipient_owner)?;
        opening
            .require_recipient_binding(record_digest, recipient_record.owner_auth_commitment())?;
        let public_key = MlKem768PublicKey::try_from_bytes(*recipient_record.ml_kem_public_key())
            .map_err(|_| Tsp2CapsuleError::RecipientKey)?;
        let header = Tsp2CapsuleHeader::from_context(context);
        let mut plaintext = Zeroizing::new([0; TSP2_NOTE_CAPSULE_PLAINTEXT_BYTES]);
        opening.write_capsule_plaintext(&mut plaintext);
        Ok((public_key, header, plaintext, record_digest))
    }

    /// Reconstructs one TSP-2 capsule from retained public bytes.
    pub(crate) fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, Tsp2CapsuleError> {
        let bytes: &[u8; TSP2_CAPSULE_BYTES] = bytes
            .try_into()
            .map_err(|_| Tsp2CapsuleError::WrongLength)?;
        Tsp2CapsuleHeader::from_bytes(bytes)?;
        Ok(Self { bytes: *bytes })
    }

    /// Returns the public bytes, without allocating or reencoding them.
    pub(crate) const fn canonical_bytes(&self) -> &[u8; TSP2_CAPSULE_BYTES] {
        &self.bytes
    }

    /// Returns the immutable TSP-2 suite-binding digest captured by this capsule. A local source
    /// witness uses it to reconstruct the note's creation namespace; it must never substitute the
    /// current spend suite.
    pub(crate) fn creation_suite_binding_digest(&self) -> Result<Hash384, Tsp2CapsuleError> {
        Ok(self.header()?.creation_suite_binding_digest)
    }

    /// Computes the digest an output and recovery-log entry must commit.
    pub(crate) fn digest(&self, context: Tsp2CapsuleContext) -> Result<Hash384, Tsp2CapsuleError> {
        self.header()?.require_context(context)?;
        Ok(sha384_domain_hash(
            TSP2_CAPSULE_DIGEST_DOMAIN,
            &[
                &TSP2_CAPSULE_VERSION.to_be_bytes(),
                &TSP2_CAPSULE_SUITE_ID.to_be_bytes(),
                context.creation_context().chain_id().as_bytes(),
                context.creation_context().suite_binding_digest().as_bytes(),
                context.note_commitment().as_bytes(),
                &self.bytes,
            ],
        ))
    }

    /// Open for the account with both the ML-KEM key and owner authorization secret.
    /// Return one opaque error for all open failures.
    pub(crate) fn open(
        &self,
        context: Tsp2CapsuleContext,
        recipient_owner: SpendLock,
        recipient_record: &Tsp2RecipientRecord,
        recipient_key_pair: &MlKem768KeyPair,
        owner_authorization_secret: &Tsp2OwnerAuthorizationSecret,
    ) -> Result<Tsp2NoteOpening, Tsp2CapsuleError> {
        let header = self.header().map_err(|_| Tsp2CapsuleError::Open)?;
        header
            .require_context(context)
            .map_err(|_| Tsp2CapsuleError::Open)?;
        let record_digest = recipient_record
            .digest_for_owner(recipient_owner)
            .map_err(|_| Tsp2CapsuleError::Open)?;
        let expected_owner_commitment = recipient_record.owner_auth_commitment();
        if recipient_key_pair.public_key().as_bytes() != recipient_record.ml_kem_public_key() {
            return Err(Tsp2CapsuleError::Open);
        }
        let derived_owner_commitment = owner_authorization_secret
            .commitment(recipient_owner, recipient_record.ml_kem_public_key())
            .map_err(|_| Tsp2CapsuleError::Open)?;
        if derived_owner_commitment != expected_owner_commitment {
            return Err(Tsp2CapsuleError::Open);
        }
        let sealed = self.sealed_payload().map_err(|_| Tsp2CapsuleError::Open)?;
        let transcript_context = capsule_context(
            header,
            context,
            sealed.kem_ciphertext().as_bytes(),
            sealed.nonce(),
        );
        let aad = capsule_aad(&transcript_context);
        let plaintext = recipient_key_pair
            .open_bound_payload(TSP2_CAPSULE_KEY_DOMAIN, &transcript_context, &aad, &sealed)
            .map_err(|_| Tsp2CapsuleError::Open)?;
        let plaintext: &[u8; TSP2_NOTE_CAPSULE_PLAINTEXT_BYTES] =
            plaintext
                .as_slice()
                .try_into()
                .map_err(|_| Tsp2CapsuleError::Open)?;
        let opening = Tsp2NoteOpening::from_recovery_capsule_plaintext(
            context.creation_context(),
            record_digest,
            expected_owner_commitment,
            plaintext,
        )
        .map_err(|_| Tsp2CapsuleError::Open)?;
        opening
            .require_commitment(context.note_commitment())
            .map_err(|_| Tsp2CapsuleError::Open)?;
        Ok(opening)
    }

    fn from_header_and_sealed(
        header: Tsp2CapsuleHeader,
        sealed: MlKem768SealedPayload,
    ) -> Result<Self, Tsp2CapsuleError> {
        if sealed.ciphertext().len() != TSP2_CAPSULE_SEALED_BYTES {
            return Err(Tsp2CapsuleError::SealedPayloadLength);
        }
        let mut bytes = [0; TSP2_CAPSULE_BYTES];
        header.write(&mut bytes);
        let kem_start = TSP2_CAPSULE_HEADER_BYTES;
        let nonce_start = kem_start + ML_KEM768_CIPHERTEXT_BYTES;
        let sealed_start = nonce_start + ML_KEM768_AEAD_NONCE_BYTES;
        bytes[kem_start..nonce_start].copy_from_slice(sealed.kem_ciphertext().as_bytes());
        bytes[nonce_start..sealed_start].copy_from_slice(sealed.nonce());
        bytes[sealed_start..].copy_from_slice(sealed.ciphertext());
        Self::from_canonical_bytes(&bytes)
    }

    fn header(&self) -> Result<Tsp2CapsuleHeader, Tsp2CapsuleError> {
        Tsp2CapsuleHeader::from_bytes(&self.bytes)
    }

    fn sealed_payload(&self) -> Result<MlKem768SealedPayload, Tsp2CapsuleError> {
        let kem_start = TSP2_CAPSULE_HEADER_BYTES;
        let nonce_start = kem_start + ML_KEM768_CIPHERTEXT_BYTES;
        let sealed_start = nonce_start + ML_KEM768_AEAD_NONCE_BYTES;
        let kem_ciphertext =
            MlKem768Ciphertext::try_from_slice(&self.bytes[kem_start..nonce_start])
                .map_err(|_| Tsp2CapsuleError::MalformedCiphertext)?;
        let nonce = self.bytes[nonce_start..sealed_start]
            .try_into()
            .expect("fixed TSP-2 capsule nonce width");
        MlKem768SealedPayload::from_parts(
            kem_ciphertext,
            nonce,
            self.bytes[sealed_start..].to_vec(),
        )
        .map_err(|_| Tsp2CapsuleError::MalformedCiphertext)
    }
}

/// Sender-local witness for encapsulation. Bind it to the capsule digest and the
/// owner-bound registry record before handing it to the prover.
pub(crate) struct Tsp2CapsuleConstructionWitness {
    capsule_digest: Hash384,
    recipient_record_digest: Hash384,
    kem_witness: MlKem768EncapsulationWitness,
}

impl Tsp2CapsuleConstructionWitness {
    /// The encapsulation seed the sender's local prover proves the capsule from.
    pub(crate) fn encapsulation_seed(&self) -> &[u8; 32] {
        self.kem_witness.encapsulation_seed()
    }

    fn new(
        context: Tsp2CapsuleContext,
        capsule: &Tsp2Capsule,
        recipient_record_digest: Hash384,
        kem_witness: MlKem768EncapsulationWitness,
    ) -> Result<Self, Tsp2CapsuleError> {
        let sealed = capsule.sealed_payload()?;
        if !kem_witness.matches_sealed_payload(&sealed) {
            return Err(Tsp2CapsuleError::ConstructionWitnessMismatch);
        }
        Ok(Self {
            capsule_digest: capsule.digest(context)?,
            recipient_record_digest,
            kem_witness,
        })
    }

    /// Requires the public capsule, recipient-registry record digest, and TSP-2 context that
    /// created this local witness. This performs no proof verification and reveals no KEM seed.
    pub(crate) fn require_capsule(
        &self,
        context: Tsp2CapsuleContext,
        capsule: &Tsp2Capsule,
        recipient_record_digest: Hash384,
    ) -> Result<(), Tsp2CapsuleError> {
        if self.capsule_digest != capsule.digest(context)? {
            return Err(Tsp2CapsuleError::ConstructionWitnessMismatch);
        }
        if self.recipient_record_digest != recipient_record_digest {
            return Err(Tsp2CapsuleError::ConstructionWitnessRecipientMismatch);
        }
        let sealed = capsule.sealed_payload()?;
        if !self.kem_witness.matches_sealed_payload(&sealed) {
            return Err(Tsp2CapsuleError::ConstructionWitnessMismatch);
        }
        Ok(())
    }
}

fn capsule_context(
    header: Tsp2CapsuleHeader,
    context: Tsp2CapsuleContext,
    kem_ciphertext: &[u8],
    nonce: &[u8; ML_KEM768_AEAD_NONCE_BYTES],
) -> [u8; ML_KEM768_AEAD_BINDING_BYTES] {
    let mut hasher = Shake256::default();
    hasher.update(TSP2_CAPSULE_CONTEXT_DOMAIN);
    hasher.update(&TSP2_CAPSULE_VERSION.to_be_bytes());
    hasher.update(&TSP2_CAPSULE_SUITE_ID.to_be_bytes());
    hasher.update(context.creation_context().chain_id().as_bytes());
    hasher.update(header.creation_suite_binding_digest.as_bytes());
    hasher.update(context.note_commitment().as_bytes());
    hasher.update(kem_ciphertext);
    hasher.update(nonce);
    let mut output = [0; ML_KEM768_AEAD_BINDING_BYTES];
    hasher.finalize_xof().read(&mut output);
    output
}

fn capsule_aad(
    transcript_context: &[u8; ML_KEM768_AEAD_BINDING_BYTES],
) -> [u8; ML_KEM768_AEAD_BINDING_BYTES] {
    let mut hasher = Shake256::default();
    hasher.update(TSP2_CAPSULE_AAD_DOMAIN);
    hasher.update(transcript_context);
    let mut output = [0; ML_KEM768_AEAD_BINDING_BYTES];
    hasher.finalize_xof().read(&mut output);
    output
}

fn copy_hash(bytes: &[u8]) -> [u8; 48] {
    let mut hash = [0; 48];
    hash.copy_from_slice(bytes);
    hash
}

/// TSP-2 capsule construction or recovery failure.
#[derive(Debug, Error, Eq, PartialEq)]
pub(crate) enum Tsp2CapsuleError {
    #[error("TSP-2 capsule has the wrong fixed length")]
    WrongLength,
    #[error("unsupported TSP-2 capsule version {0}")]
    UnsupportedVersion(u16),
    #[error("unsupported TSP-2 capsule suite ID {0}")]
    UnsupportedSuiteId(u16),
    #[error("TSP-2 capsule context has a zero chain ID")]
    ZeroChainId,
    #[error("TSP-2 capsule has a zero creation suite binding")]
    ZeroCreationSuiteBinding,
    #[error("TSP-2 capsule context has a zero note commitment")]
    ZeroNoteCommitment,
    #[error("TSP-2 capsule was created for another suite binding")]
    CreationSuiteBindingMismatch,
    #[error("TSP-2 capsule opening and supplied context do not agree")]
    CreationContextMismatch,
    #[error("TSP-2 recipient record has an invalid ML-KEM public key")]
    RecipientKey,
    #[error("TSP-2 capsule sealing failed")]
    Seal,
    #[error("TSP-2 capsule has an unexpected sealed-payload length")]
    SealedPayloadLength,
    #[error("TSP-2 capsule has malformed public ciphertext bytes")]
    MalformedCiphertext,
    #[error("TSP-2 capsule construction witness does not bind this exact capsule")]
    ConstructionWitnessMismatch,
    #[error("TSP-2 capsule construction witness does not bind this recipient record")]
    ConstructionWitnessRecipientMismatch,
    #[error("TSP-2 capsule could not be opened")]
    Open,
    #[error(transparent)]
    RecipientRegistry(#[from] Tsp2RecipientRegistryError),
    #[error(transparent)]
    NoteOpening(#[from] Tsp2NoteOpeningError),
}

#[cfg(test)]
mod tests;
