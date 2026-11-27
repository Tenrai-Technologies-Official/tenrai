//! The spend of one source note. It emits a domain-separated `SourceSpendPublicClaim` digest;
//! source coordinate, owner secret, record coordinate, paths and recipient keys stay private.

#[cfg(test)]
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{
    Tag, XChaCha20Poly1305, XNonce,
    aead::{AeadInPlace, KeyInit},
};
use circuit_common::{
    N_RESERVED,
    finalize::{add_zk_blinding, pad_context},
};
use circuits::{
    context::{Context, FinalizedContext, Var},
    ivalue::{IValue, NoValue},
    ops::eq,
    wrappers::U16Wrapper,
};
use libcrux_ml_kem::mlkem768;
use stwo::core::fields::qm31::QM31;
use zeroize::Zeroizing;

#[cfg(test)]
use crate::relation::merkle_segment_leaf::{
    MerkleSegmentChainBinding, MerkleSegmentChainWitness, MerkleSegmentTerminalAnchorPublicInputs,
    MerkleSegmentTerminalAnchorWitness, build_merkle_segment_chain, validate_merkle_segment_chain,
    validate_merkle_segment_terminal_anchor,
};
use crate::{
    balance::BLINDING_ROWS,
    balance::LIMBS,
    capsule::witness::{
        TSP2_CAPSULE_BYTES, TSP2_CAPSULE_CREATION_SUITE_OFFSET, TSP2_CAPSULE_KEM_CIPHERTEXT_BYTES,
        TSP2_CAPSULE_KEM_CIPHERTEXT_OFFSET, TSP2_CAPSULE_NONCE_BYTES, TSP2_CAPSULE_NONCE_OFFSET,
        TSP2_CAPSULE_SEALED_OPENING_OFFSET, TSP2_CAPSULE_SUITE_ID, TSP2_CAPSULE_VERSION,
        TSP2_NOTE_OPENING_BLINDING_OFFSET, TSP2_NOTE_OPENING_BYTES,
        TSP2_NOTE_OPENING_NOTE_ID_OFFSET, TSP2_NOTE_OPENING_OWNER_AUTHORIZATION_OFFSET,
        TSP2_NOTE_OPENING_RECIPIENT_RECORD_DIGEST_OFFSET, TSP2_NOTE_OPENING_VALUE_OFFSET,
        Tsp2CapsuleCryptoPrivateWitness, Tsp2CapsuleCryptoPublicInputs, Tsp2CapsuleCryptoWitness,
        capsule_aad_reference, capsule_aead_key_reference, capsule_context_reference,
    },
    hash::sha384::{
        Byte, NOTE_TREE_MEMBERSHIP_LEVELS, NoteMembershipWitness, SHA384_DIGEST_BYTES,
        constant_bytes, constrain_note_leaf_hash_from_parts,
        constrain_note_membership_root_from_parts, constrained_domain_hash_bytes,
        constrained_domain_hash_claim, domain_hash_reference, note_leaf_hash_reference,
        private_bytes, private_u16_be, select_branch_children, u64_be_direction_bit,
    },
    relation::anchor::{
        AnchorWitness, ML_KEM768_PUBLIC_KEY_BYTES, OWNER_SPEND_LOCK_BYTES, RECIPIENT_RECORD_BYTES,
        RECIPIENT_RECORD_LOG_BRANCH_DOMAIN, RECIPIENT_RECORD_LOG_LEAF_DOMAIN,
        RECIPIENT_REGISTRY_KEY_DOMAIN, RECIPIENT_REGISTRY_RECORD_DIGEST_DOMAIN,
        RecipientMembershipWitness, recipient_record_digest_reference,
        recipient_record_leaf_reference, recipient_record_membership_root_reference,
        state_extension_root_reference,
    },
    relation::merkle_segment_leaf::{
        MerkleSegmentTree, constrain_initial_segment_link, initial_segment_link_reference,
    },
};

mod checks;
pub(crate) use checks::*;
mod spend_core;
pub(crate) use spend_core::*;

const TSP2_NOTE_OPENING_VERSION: u16 = 2;
const TSP2_NOTE_COMMITMENT_DOMAIN: &[u8] = b"TRAI_TSP2_V4_NOTE_COMMITMENT_V2";
const TSP2_CREATION_LINEAGE_VERSION: u16 = 1;
const TSP2_CREATION_LINEAGE_DOMAIN: &[u8] = b"TRAI_TSP2_V4_CREATION_LINEAGE_V1";
const TSP2_NOTE_NULLIFIER_VERSION: u16 = 1;
const TSP2_NOTE_NULLIFIER_DOMAIN: &[u8] = b"TRAI_TSP2_NOTE_NULLIFIER_V1";
const TSP2_OWNER_AUTHORIZATION_COMMITMENT_VERSION: u16 = 1;
const TSP2_OWNER_AUTHORIZATION_COMMITMENT_DOMAIN: &[u8] =
    b"TRAI_TSP2_OWNER_AUTHORIZATION_COMMITMENT_V1";
const TSP2_RECIPIENT_RECORD_VERSION: u16 = 1;
const TSP2_RECIPIENT_RECORD_LOG_LEAF_VERSION: u16 = 1;

const SOURCE_SPEND_CLAIM_VERSION: u16 = 1;
const SOURCE_SPEND_CLAIM_DOMAIN: &[u8] = b"TRAI_TSP2_SOURCE_SPEND_LEAF_CLAIM_V1";
const SOURCE_SPEND_CORE_CLAIM_VERSION: u16 = 1;
const SOURCE_SPEND_CORE_CLAIM_DOMAIN: &[u8] = b"TRAI_TSP2_SOURCE_SPEND_CORE_LEAF_CLAIM_V1";
pub(crate) const OWNER_AUTHORIZATION_SECRET_BYTES: usize = 32;
const NOTE_BLINDING_BYTES: usize = 32;
const SEGMENT_LINK_BLINDING_BYTES: usize = 32;
const CREATION_LINEAGE_BYTES: usize = 2 + 8 + (2 * SHA384_DIGEST_BYTES);

/// Private source-note witness. The path uses the append-only recipient log.
/// This `Copy` fixture does not zeroize on drop. Use test secrets here.
#[derive(Clone, Copy)]
pub(crate) struct SourceSpendWitness {
    pub(crate) membership: NoteMembershipWitness,
    pub(crate) creation_chain_id: [u8; SHA384_DIGEST_BYTES],
    pub(crate) creation_suite_binding_digest: [u8; SHA384_DIGEST_BYTES],
    pub(crate) note_id: [u8; SHA384_DIGEST_BYTES],
    pub(crate) value_atoms: [u16; LIMBS],
    pub(crate) recipient_record_digest: [u8; SHA384_DIGEST_BYTES],
    pub(crate) owner_authorization_commitment: [u8; SHA384_DIGEST_BYTES],
    pub(crate) note_blinding: [u8; NOTE_BLINDING_BYTES],
    pub(crate) owner_authorization_secret: [u8; OWNER_AUTHORIZATION_SECRET_BYTES],
    pub(crate) owner_spend_lock: [u8; OWNER_SPEND_LOCK_BYTES],
    pub(crate) ml_kem768_public_key: [u8; ML_KEM768_PUBLIC_KEY_BYTES],
    pub(crate) creation_admission_anchor_height: u64,
    pub(crate) creation_admission_anchor_digest: [u8; SHA384_DIGEST_BYTES],
    pub(crate) recipient_membership: RecipientMembershipWitness,
    /// Independent hiding material for the note-tree segment-zero link.
    /// This must never be reused for a recipient-record link or another
    /// source, even though all such links share the public bundle binding.
    pub(crate) note_segment_input_link_blinding: [u8; SEGMENT_LINK_BLINDING_BYTES],
    /// Independent hiding material for the recipient-record segment-zero
    /// link; see [`Self::note_segment_input_link_blinding`].
    pub(crate) recipient_segment_input_link_blinding: [u8; SEGMENT_LINK_BLINDING_BYTES],
}

impl SourceSpendWitness {
    pub(crate) fn topology_fixture() -> Self {
        Self {
            membership: NoteMembershipWitness {
                leaf: crate::hash::sha384::NoteLeafWitness {
                    leaf_index: 0,
                    note_commitment: [0; SHA384_DIGEST_BYTES],
                    capsule_digest: [0; SHA384_DIGEST_BYTES],
                    creation_lineage_commitment: [0; SHA384_DIGEST_BYTES],
                },
                siblings: [[0; SHA384_DIGEST_BYTES]; NOTE_TREE_MEMBERSHIP_LEVELS],
            },
            creation_chain_id: [0; SHA384_DIGEST_BYTES],
            creation_suite_binding_digest: [0; SHA384_DIGEST_BYTES],
            note_id: [0; SHA384_DIGEST_BYTES],
            value_atoms: [0; LIMBS],
            recipient_record_digest: [0; SHA384_DIGEST_BYTES],
            owner_authorization_commitment: [0; SHA384_DIGEST_BYTES],
            note_blinding: [0; NOTE_BLINDING_BYTES],
            owner_authorization_secret: [0; OWNER_AUTHORIZATION_SECRET_BYTES],
            owner_spend_lock: [0; OWNER_SPEND_LOCK_BYTES],
            ml_kem768_public_key: [0; ML_KEM768_PUBLIC_KEY_BYTES],
            creation_admission_anchor_height: 0,
            creation_admission_anchor_digest: [0; SHA384_DIGEST_BYTES],
            recipient_membership: RecipientMembershipWitness::zero(),
            note_segment_input_link_blinding: [0; SEGMENT_LINK_BLINDING_BYTES],
            recipient_segment_input_link_blinding: [0; SEGMENT_LINK_BLINDING_BYTES],
        }
    }
}

/// Recipient-side inputs for opening a retained capsule into one source.
///
/// The caller must authenticate `chain_id` and `expected_private_state_root` against its own
/// finalized chain state. This helper checks the two paths and their TSP-2 anchor reconstruction,
/// but does not authenticate finality or create a ZK proof. The creation anchor fields must be
/// obtained from retained note metadata; their lineage commitment is checked against the note leaf.
#[derive(Clone, Copy)]
pub(crate) struct ReceivedSourceContext {
    pub(crate) chain_id: [u8; SHA384_DIGEST_BYTES],
    pub(crate) expected_private_state_root: [u8; SHA384_DIGEST_BYTES],
    pub(crate) anchor: AnchorWitness,
    pub(crate) membership: NoteMembershipWitness,
    pub(crate) recipient_membership: RecipientMembershipWitness,
    pub(crate) creation_admission_anchor_height: u64,
    pub(crate) creation_admission_anchor_digest: [u8; SHA384_DIGEST_BYTES],
    pub(crate) note_segment_input_link_blinding: [u8; SEGMENT_LINK_BLINDING_BYTES],
    pub(crate) recipient_segment_input_link_blinding: [u8; SEGMENT_LINK_BLINDING_BYTES],
}

/// Opens one capsule with recipient-only key material and builds a witness for the existing source
/// relation. Host checks are diagnostics, never a replacement for its constraints or for proof
/// verification.
///
/// The sender's encapsulation randomness and shared secret are not inputs.
pub(crate) fn open_received_source(
    capsule: &[u8; TSP2_CAPSULE_BYTES],
    recipient_key_pair: &mlkem768::MlKem768KeyPair,
    owner_secret: &[u8; OWNER_AUTHORIZATION_SECRET_BYTES],
    context: ReceivedSourceContext,
) -> Result<SourceSpendWitness, ()> {
    if recipient_key_pair.pk() != &context.recipient_membership.ml_kem768_public_key {
        return Err(());
    }
    let creation_suite: [u8; SHA384_DIGEST_BYTES] = capsule
        [TSP2_CAPSULE_CREATION_SUITE_OFFSET..TSP2_CAPSULE_KEM_CIPHERTEXT_OFFSET]
        .try_into()
        .map_err(|_| ())?;
    let kem_bytes: [u8; TSP2_CAPSULE_KEM_CIPHERTEXT_BYTES] = capsule
        [TSP2_CAPSULE_KEM_CIPHERTEXT_OFFSET..TSP2_CAPSULE_NONCE_OFFSET]
        .try_into()
        .map_err(|_| ())?;
    let nonce: [u8; TSP2_CAPSULE_NONCE_BYTES] = capsule
        [TSP2_CAPSULE_NONCE_OFFSET..TSP2_CAPSULE_SEALED_OPENING_OFFSET]
        .try_into()
        .map_err(|_| ())?;
    let transcript = capsule_context_reference(
        &context.chain_id,
        &creation_suite,
        &context.membership.leaf.note_commitment,
        &kem_bytes,
        &nonce,
    );
    let kem_ciphertext = mlkem768::MlKem768Ciphertext::from(kem_bytes);
    let shared = Zeroizing::new(mlkem768::decapsulate(
        recipient_key_pair.private_key(),
        &kem_ciphertext,
    ));
    let key = Zeroizing::new(capsule_aead_key_reference(&shared, &transcript));
    let aad = capsule_aad_reference(&transcript);
    let sealed = &capsule[TSP2_CAPSULE_SEALED_OPENING_OFFSET..];
    let (ciphertext, tag) = sealed.split_at(TSP2_NOTE_OPENING_BYTES);
    let mut opening = Zeroizing::new([0_u8; TSP2_NOTE_OPENING_BYTES]);
    opening.copy_from_slice(ciphertext);
    XChaCha20Poly1305::new((&*key).into())
        .decrypt_in_place_detached(
            XNonce::from_slice(&nonce),
            &aad,
            &mut *opening,
            Tag::from_slice(tag),
        )
        .map_err(|_| ())?;

    source_from_opening(capsule, &opening, owner_secret, context)
}

/// The source witness of a note whose opening the wallet already decrypted: every check of
/// [`open_received_source`] except the decryption, so the prover needs no ML-KEM private key.
pub(crate) fn source_from_opening(
    capsule: &[u8; TSP2_CAPSULE_BYTES],
    opening: &[u8; TSP2_NOTE_OPENING_BYTES],
    owner_secret: &[u8; OWNER_AUTHORIZATION_SECRET_BYTES],
    context: ReceivedSourceContext,
) -> Result<SourceSpendWitness, ()> {
    if context.chain_id == [0; SHA384_DIGEST_BYTES]
        || context.expected_private_state_root == [0; SHA384_DIGEST_BYTES]
        || u128::from(context.membership.leaf.leaf_index) >= context.anchor.note_tree_cursor
        || u128::from(context.recipient_membership.record_index)
            >= context.anchor.recipient_record_log_cursor
        || capsule[..2] != TSP2_CAPSULE_VERSION.to_be_bytes()
        || capsule[2..4] != TSP2_CAPSULE_SUITE_ID.to_be_bytes()
    {
        return Err(());
    }

    let note_root = crate::hash::sha384::note_membership_root_reference(context.membership);
    let record_root = recipient_record_membership_root_reference(&context.recipient_membership);
    if state_extension_root_reference(note_root, record_root, &context.anchor)
        != context.expected_private_state_root
    {
        return Err(());
    }

    let creation_suite: [u8; SHA384_DIGEST_BYTES] = capsule
        [TSP2_CAPSULE_CREATION_SUITE_OFFSET..TSP2_CAPSULE_KEM_CIPHERTEXT_OFFSET]
        .try_into()
        .map_err(|_| ())?;
    // Reuse the existing capsule grammar and digest checks. The all-zero sender seed is unused by
    // preflight and is not source witness material.
    Tsp2CapsuleCryptoWitness::new(
        Tsp2CapsuleCryptoPublicInputs::new(
            context.chain_id,
            context.membership.leaf.note_commitment,
            context.membership.leaf.capsule_digest,
            *capsule,
        ),
        Tsp2CapsuleCryptoPrivateWitness::new(context.recipient_membership, *opening, [0; 32]),
    )
    .preflight()
    .map_err(|_| ())?;

    let mut value_atoms = [0_u16; LIMBS];
    for (limb, bytes) in value_atoms.iter_mut().zip(
        opening[TSP2_NOTE_OPENING_VALUE_OFFSET..TSP2_NOTE_OPENING_RECIPIENT_RECORD_DIGEST_OFFSET]
            .chunks_exact(2)
            .rev(),
    ) {
        *limb = u16::from_be_bytes(bytes.try_into().map_err(|_| ())?);
    }
    let source = SourceSpendWitness {
        membership: context.membership,
        creation_chain_id: context.chain_id,
        creation_suite_binding_digest: creation_suite,
        note_id: opening[TSP2_NOTE_OPENING_NOTE_ID_OFFSET..TSP2_NOTE_OPENING_VALUE_OFFSET]
            .try_into()
            .map_err(|_| ())?,
        value_atoms,
        recipient_record_digest: opening[TSP2_NOTE_OPENING_RECIPIENT_RECORD_DIGEST_OFFSET
            ..TSP2_NOTE_OPENING_OWNER_AUTHORIZATION_OFFSET]
            .try_into()
            .map_err(|_| ())?,
        owner_authorization_commitment: opening
            [TSP2_NOTE_OPENING_OWNER_AUTHORIZATION_OFFSET..TSP2_NOTE_OPENING_BLINDING_OFFSET]
            .try_into()
            .map_err(|_| ())?,
        note_blinding: opening[TSP2_NOTE_OPENING_BLINDING_OFFSET..]
            .try_into()
            .map_err(|_| ())?,
        owner_authorization_secret: *owner_secret,
        owner_spend_lock: context.recipient_membership.owner_spend_lock,
        ml_kem768_public_key: context.recipient_membership.ml_kem768_public_key,
        creation_admission_anchor_height: context.creation_admission_anchor_height,
        creation_admission_anchor_digest: context.creation_admission_anchor_digest,
        recipient_membership: context.recipient_membership,
        note_segment_input_link_blinding: context.note_segment_input_link_blinding,
        recipient_segment_input_link_blinding: context.recipient_segment_input_link_blinding,
    };
    validate_source_spend_witness(
        source,
        SourceSpendPublicInputs {
            transfer_statement_digest: [0; SHA384_DIGEST_BYTES],
            note_tree_root: note_root,
            recipient_record_log_root: record_root,
            nullifier: source_nullifier_reference(source),
        },
    )
    .map_err(|_| ())?;
    Ok(source)
}

/// Public envelope inputs which a verifier must bind to the one fixed-width leaf output.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct SourceSpendPublicInputs {
    pub(crate) transfer_statement_digest: [u8; SHA384_DIGEST_BYTES],
    pub(crate) note_tree_root: [u8; SHA384_DIGEST_BYTES],
    pub(crate) recipient_record_log_root: [u8; SHA384_DIGEST_BYTES],
    pub(crate) nullifier: [u8; SHA384_DIGEST_BYTES],
}

/// Public envelope for the bounded source-opening core used with the eight fixed note-tree and
/// recipient-record membership segments.
///
/// The two link commitments are the only bridge to segment zero. A qualified composite verifier
/// must additionally verify all sixteen segments, ensure their public links form two continuous
/// chains, and bind the final links to the historic public roots in the anchor role.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct SourceSpendCorePublicInputs {
    pub(crate) transfer_statement_digest: [u8; SHA384_DIGEST_BYTES],
    pub(crate) shared_opaque_k: [u8; SHA384_DIGEST_BYTES],
    pub(crate) nullifier: [u8; SHA384_DIGEST_BYTES],
    pub(crate) note_segment_input_link_commitment: [u8; SHA384_DIGEST_BYTES],
    pub(crate) recipient_segment_input_link_commitment: [u8; SHA384_DIGEST_BYTES],
}

/// The only generic-circuit public output of this source leaf.
///
/// Its 48 bytes fit losslessly into the backend's eight raw output words.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct SourceSpendPublicClaim {
    pub(crate) digest: [u8; SHA384_DIGEST_BYTES],
}

impl SourceSpendPublicClaim {
    pub(crate) fn from_inputs(inputs: SourceSpendPublicInputs) -> Self {
        Self {
            digest: source_spend_public_claim_reference(inputs),
        }
    }
}

/// The fixed-width public output of the bounded source-opening core.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct SourceSpendCorePublicClaim {
    pub(crate) digest: [u8; SHA384_DIGEST_BYTES],
}

impl SourceSpendCorePublicClaim {
    pub(crate) fn from_inputs(inputs: SourceSpendCorePublicInputs) -> Self {
        Self {
            digest: source_spend_core_public_claim_reference(inputs),
        }
    }
}

/// Host-side validation errors are only fixture/preflight diagnostics.  A
/// proof must independently enforce the same equalities.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SourceSpendWitnessError {
    ZeroOwnerAuthorizationSecret,
    ZeroNoteBlinding,
    ZeroNoteOpeningField,
    ZeroNullifier,
    NoteCommitmentMismatch,
    CreationLineageMismatch,
    NoteTreeRootMismatch,
    OwnerAuthorizationCommitmentMismatch,
    RecipientOwnerSpendLockMismatch,
    RecipientMlKemPublicKeyMismatch,
    RecipientOwnerAuthorizationCommitmentMismatch,
    RecipientRecordDigestMismatch,
    RecipientRecordLogRootMismatch,
    NullifierMismatch,
}

/// Host-side preflight errors for the segmented source-opening core.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SourceSpendCoreWitnessError {
    ZeroOwnerAuthorizationSecret,
    ZeroNoteBlinding,
    ZeroNoteOpeningField,
    ZeroNullifier,
    NoteCommitmentMismatch,
    CreationLineageMismatch,
    OwnerAuthorizationCommitmentMismatch,
    RecipientOwnerSpendLockMismatch,
    RecipientMlKemPublicKeyMismatch,
    RecipientOwnerAuthorizationCommitmentMismatch,
    RecipientRecordDigestMismatch,
    NullifierMismatch,
    NoteSegmentInputLinkMismatch,
    RecipientSegmentInputLinkMismatch,
}

fn source_note_opening_has_zero_field(witness: &SourceSpendWitness) -> bool {
    witness.creation_chain_id == [0; SHA384_DIGEST_BYTES]
        || witness.creation_suite_binding_digest == [0; SHA384_DIGEST_BYTES]
        || witness.note_id == [0; SHA384_DIGEST_BYTES]
        || witness.value_atoms == [0; LIMBS]
        || witness.recipient_record_digest == [0; SHA384_DIGEST_BYTES]
        || witness.owner_authorization_commitment == [0; SHA384_DIGEST_BYTES]
        || witness.membership.leaf.note_commitment == [0; SHA384_DIGEST_BYTES]
}

#[cfg(test)]
mod tests;
