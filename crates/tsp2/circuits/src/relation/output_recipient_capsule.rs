//! Constrain the note opening, recipient membership, ML-KEM encapsulation and
//! capsule AEAD in one context. Reuse the authenticated recipient-key and
//! ciphertext handles across those checks.

use circuits::{context::Context, ivalue::IValue};

#[cfg(test)]
use crate::cost_trace::{Reporter as GateCostReporter, report_contiguous_gate_storage};

use crate::{
    capsule::aead::constrain_output_capsule_aead_from_opening,
    capsule::witness::{
        TSP2_CAPSULE_BYTES, TSP2_CAPSULE_CREATION_SUITE_BYTES, TSP2_CAPSULE_CREATION_SUITE_OFFSET,
        TSP2_CAPSULE_KEM_CIPHERTEXT_BYTES, TSP2_CAPSULE_KEM_CIPHERTEXT_OFFSET,
        TSP2_NOTE_OPENING_BYTES,
    },
    hash::sha384::{Byte, SHA384_DIGEST_BYTES, require_boolean_bytes},
    mlkem768::ciphertext_decode::constrain_mlkem768_ciphertext_byte_decode,
    mlkem768::hash_frontend::{
        ML_KEM768_ENCAPSULATION_SEED_BYTES, ML_KEM768_PUBLIC_KEY_BYTES,
        carry_mlkem768_secret_and_ciphertext, constrain_mlkem768_encapsulation_hash_frontend,
    },
    mlkem768::kpke_algebra::constrain_mlkem768_kpke_algebra,
    mlkem768::kpke_noise::constrain_mlkem768_kpke_encryption_noise,
    mlkem768::matrix_expand::constrain_mlkem768_matrix_transpose,
    mlkem768::message_poly::constrain_mlkem768_message_polynomial,
    mlkem768::public_key::constrain_mlkem768_canonical_public_key,
    relation::anchor::RecipientMembershipWitness,
    relation::merkle_segment_leaf::MerkleSegmentContinuationBlindings,
    relation::output_note_opening::constrain_output_note_opening,
    relation::output_recipient_membership::{
        ConstrainedOutputRecipientMembership, constrain_output_recipient_membership_path,
    },
};

/// Circuit-local handles for the capsule and the recipient membership path.
/// The role and anchor relation consume its root and index.
pub(crate) struct ConstrainedOutputRecipientCapsule {
    pub(crate) recipient_membership: ConstrainedOutputRecipientMembership,
}

/// Emits the one-context the output-capsule relation into `context`.
///
/// The sender-only `encapsulation_seed` is FIPS's encapsulation message `m`; no recipient spend or
/// decapsulation secret appears anywhere in this API.
pub(crate) fn constrain_output_recipient_capsule<Value: IValue>(
    context: &mut Context<Value>,
    chain_id: &[Byte; SHA384_DIGEST_BYTES],
    raw_capsule: &[Byte; TSP2_CAPSULE_BYTES],
    note_opening: &[Byte; TSP2_NOTE_OPENING_BYTES],
    claimed_note_commitment: &[Byte; SHA384_DIGEST_BYTES],
    claimed_capsule_digest: &[Byte; SHA384_DIGEST_BYTES],
    claimed_capsule_context: &[Byte; SHA384_DIGEST_BYTES],
    recipient_membership_witness: RecipientMembershipWitness,
    transfer_statement_digest: &[Byte],
    shared_opaque_k: &[Byte],
    recipient_path_initial_link_blinding: &[u8; 32],
    recipient_path_continuation_blindings: &MerkleSegmentContinuationBlindings,
    encapsulation_seed: &[Byte; ML_KEM768_ENCAPSULATION_SEED_BYTES],
) -> ConstrainedOutputRecipientCapsule {
    #[cfg(test)]
    {
        report_contiguous_gate_storage("capsule/pre-input-bitness", context);
    }
    #[cfg(test)]
    let mut cost_reporter = GateCostReporter::new(context);
    require_boolean_bytes(context, chain_id);
    require_boolean_bytes(context, raw_capsule);
    require_boolean_bytes(context, note_opening);
    require_boolean_bytes(context, claimed_note_commitment);
    require_boolean_bytes(context, claimed_capsule_digest);
    require_boolean_bytes(context, claimed_capsule_context);
    require_boolean_bytes(context, encapsulation_seed);
    #[cfg(test)]
    cost_reporter.mark("capsule/input-bitness", context);

    let creation_suite_binding: [Byte; TSP2_CAPSULE_CREATION_SUITE_BYTES] = raw_capsule
        [TSP2_CAPSULE_CREATION_SUITE_OFFSET
            ..TSP2_CAPSULE_CREATION_SUITE_OFFSET + TSP2_CAPSULE_CREATION_SUITE_BYTES]
        .try_into()
        .expect("the fixed TSP-2 capsule includes its creation-suite binding");
    let opening = constrain_output_note_opening(
        context,
        chain_id,
        &creation_suite_binding,
        note_opening,
        claimed_note_commitment,
    );
    #[cfg(test)]
    cost_reporter.mark("capsule/note-opening-and-commitment", context);

    let recipient_membership = constrain_output_recipient_membership_path(
        context,
        &opening,
        recipient_membership_witness,
        transfer_statement_digest,
        shared_opaque_k,
        recipient_path_initial_link_blinding,
        recipient_path_continuation_blindings,
    );
    #[cfg(test)]
    cost_reporter.mark("capsule/recipient-membership-total", context);
    let recipient_public_key: &[Byte; ML_KEM768_PUBLIC_KEY_BYTES] = recipient_membership
        .ml_kem768_public_key
        .as_slice()
        .try_into()
        .expect("the authenticated TSP-2 recipient record has an ML-KEM-768 key");
    let recipient_key = constrain_mlkem768_canonical_public_key(context, recipient_public_key);
    let encapsulation_hashes = constrain_mlkem768_encapsulation_hash_frontend(
        context,
        recipient_public_key,
        encapsulation_seed,
    );
    #[cfg(test)]
    cost_reporter.mark("capsule/mlkem-key-and-hash-frontend", context);
    let noise = constrain_mlkem768_kpke_encryption_noise(context, &encapsulation_hashes.coins);
    let message = constrain_mlkem768_message_polynomial(context, encapsulation_seed);
    #[cfg(test)]
    cost_reporter.mark("capsule/kpke-noise-and-message", context);

    let raw_kem_ciphertext: [Byte; TSP2_CAPSULE_KEM_CIPHERTEXT_BYTES] = raw_capsule
        [TSP2_CAPSULE_KEM_CIPHERTEXT_OFFSET
            ..TSP2_CAPSULE_KEM_CIPHERTEXT_OFFSET + TSP2_CAPSULE_KEM_CIPHERTEXT_BYTES]
        .try_into()
        .expect("the fixed TSP-2 capsule includes its ML-KEM ciphertext");
    let ciphertext = constrain_mlkem768_ciphertext_byte_decode(context, &raw_kem_ciphertext);
    #[cfg(test)]
    cost_reporter.mark("capsule/kpke-ciphertext-decode", context);
    // Derive the matrix from the authenticated key's rho wires.
    // Check the K-PKE result against the raw capsule ciphertext.
    // The finite sampler and this complete relation are still unqualified.
    let matrix_transpose = constrain_mlkem768_matrix_transpose(context, &recipient_key.rho);
    #[cfg(test)]
    cost_reporter.mark("capsule/kpke-matrix-expand", context);
    let _algebra = constrain_mlkem768_kpke_algebra(
        context,
        &matrix_transpose,
        &recipient_key,
        &noise,
        &message,
        &ciphertext,
    );
    #[cfg(test)]
    cost_reporter.mark("capsule/kpke-algebra-and-ciphertext-equality", context);
    let final_mlkem_secret =
        carry_mlkem768_secret_and_ciphertext(context, &encapsulation_hashes, &raw_kem_ciphertext);
    #[cfg(test)]
    cost_reporter.mark("capsule/mlkem-final-secret-bind", context);
    let _aead = constrain_output_capsule_aead_from_opening(
        context,
        chain_id,
        raw_capsule,
        opening,
        claimed_capsule_digest,
        claimed_capsule_context,
        &final_mlkem_secret,
    );
    #[cfg(test)]
    cost_reporter.mark("capsule/aead-total", context);

    ConstrainedOutputRecipientCapsule {
        recipient_membership,
    }
}
