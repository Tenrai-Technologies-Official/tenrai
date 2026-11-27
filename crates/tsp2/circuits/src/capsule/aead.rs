//! Constrain the raw capsule, note opening and AEAD over shared handles.
//! The enclosing relation binds the ML-KEM ciphertext and recipient membership.

use circuits::{context::Context, ivalue::IValue, ops::eq};

#[cfg(test)]
use crate::cost_trace::Reporter as GateCostReporter;

use crate::{
    capsule::aad::constrain_capsule_aad_from_context,
    capsule::context::constrain_capsule_context_from_parts,
    capsule::digest::constrain_capsule_digest,
    capsule::kdf::constrain_capsule_aead_key_from_shared_secret_and_context,
    capsule::poly1305::constrain_poly1305_tag,
    capsule::witness::{
        TSP2_CAPSULE_AEAD_CIPHERTEXT_BYTES, TSP2_CAPSULE_AEAD_TAG_BYTES,
        TSP2_CAPSULE_AEAD_TAG_OFFSET, TSP2_CAPSULE_BYTES, TSP2_CAPSULE_CREATION_SUITE_BYTES,
        TSP2_CAPSULE_CREATION_SUITE_OFFSET, TSP2_CAPSULE_KEM_CIPHERTEXT_BYTES,
        TSP2_CAPSULE_KEM_CIPHERTEXT_OFFSET, TSP2_CAPSULE_NONCE_BYTES, TSP2_CAPSULE_NONCE_OFFSET,
        TSP2_CAPSULE_SEALED_OPENING_OFFSET, TSP2_CAPSULE_SUITE_BYTES, TSP2_CAPSULE_SUITE_OFFSET,
        TSP2_CAPSULE_VERSION_BYTES, TSP2_CAPSULE_VERSION_OFFSET, TSP2_NOTE_OPENING_BYTES,
    },
    capsule::xchacha20::constrain_xchacha20_note_opening_ciphertext,
    hash::sha384::{Byte, SHA384_DIGEST_BYTES, require_boolean_bytes},
    mlkem768::hash_frontend::ConstrainedMlKem768FinalSharedSecret,
    relation::output_note_opening::{ConstrainedOutputNoteOpening, constrain_output_note_opening},
};

const _: () = assert!(TSP2_CAPSULE_VERSION_OFFSET == 0);
const _: () = assert!(TSP2_CAPSULE_SUITE_OFFSET == 2);
const _: () = assert!(TSP2_CAPSULE_CREATION_SUITE_OFFSET == 4);
const _: () = assert!(TSP2_CAPSULE_KEM_CIPHERTEXT_OFFSET == 52);
const _: () = assert!(TSP2_CAPSULE_NONCE_OFFSET == 1_140);
const _: () = assert!(TSP2_CAPSULE_SEALED_OPENING_OFFSET == 1_164);
const _: () = assert!(TSP2_CAPSULE_AEAD_TAG_OFFSET == 1_404);
const _: () =
    assert!(TSP2_CAPSULE_AEAD_TAG_OFFSET + TSP2_CAPSULE_AEAD_TAG_BYTES == TSP2_CAPSULE_BYTES);

/// The derived handles that an eventual output-capsule role must bind to its fixed role links and
/// recipient-membership relation.
#[derive(Clone, Copy)]
#[expect(
    dead_code,
    reason = "the fields name what the relation binds, for its review"
)]
pub(crate) struct ConstrainedOutputCapsuleAeadCore {
    pub(crate) opening: ConstrainedOutputNoteOpening,
    pub(crate) capsule_digest: [Byte; SHA384_DIGEST_BYTES],
    pub(crate) capsule_context: [Byte; SHA384_DIGEST_BYTES],
}

/// Bind the ML-KEM ciphertext handles to the capsule before deriving the AEAD key.
/// The enclosing K-PKE relation constrains encapsulation with those handles.
pub(crate) fn constrain_output_capsule_aead_core<Value: IValue>(
    context: &mut Context<Value>,
    chain_id: &[Byte; SHA384_DIGEST_BYTES],
    raw_capsule: &[Byte; TSP2_CAPSULE_BYTES],
    note_opening: &[Byte; TSP2_NOTE_OPENING_BYTES],
    claimed_note_commitment: &[Byte; SHA384_DIGEST_BYTES],
    claimed_capsule_digest: &[Byte; SHA384_DIGEST_BYTES],
    claimed_capsule_context: &[Byte; SHA384_DIGEST_BYTES],
    final_mlkem_secret: &ConstrainedMlKem768FinalSharedSecret,
) -> ConstrainedOutputCapsuleAeadCore {
    require_boolean_bytes(context, chain_id);
    require_boolean_bytes(context, raw_capsule);
    require_boolean_bytes(context, note_opening);
    require_boolean_bytes(context, claimed_note_commitment);
    require_boolean_bytes(context, claimed_capsule_digest);
    require_boolean_bytes(context, claimed_capsule_context);

    // The shared opening relation binds the capsule, including its AEAD bytes.
    let creation_suite_binding: [Byte; TSP2_CAPSULE_CREATION_SUITE_BYTES] = raw_capsule
        [TSP2_CAPSULE_CREATION_SUITE_OFFSET
            ..TSP2_CAPSULE_CREATION_SUITE_OFFSET + TSP2_CAPSULE_CREATION_SUITE_BYTES]
        .try_into()
        .expect("the fixed capsule includes its creation-suite binding");
    let opening = constrain_output_note_opening(
        context,
        chain_id,
        &creation_suite_binding,
        note_opening,
        claimed_note_commitment,
    );
    constrain_output_capsule_aead_from_opening(
        context,
        chain_id,
        raw_capsule,
        opening,
        claimed_capsule_digest,
        claimed_capsule_context,
        final_mlkem_secret,
    )
}

/// Reuse the output of `constrain_output_note_opening` from this context.
/// The enclosing relation binds K-PKE and recipient membership to those same handles.
pub(crate) fn constrain_output_capsule_aead_from_opening<Value: IValue>(
    context: &mut Context<Value>,
    chain_id: &[Byte; SHA384_DIGEST_BYTES],
    raw_capsule: &[Byte; TSP2_CAPSULE_BYTES],
    opening: ConstrainedOutputNoteOpening,
    claimed_capsule_digest: &[Byte; SHA384_DIGEST_BYTES],
    claimed_capsule_context: &[Byte; SHA384_DIGEST_BYTES],
    final_mlkem_secret: &ConstrainedMlKem768FinalSharedSecret,
) -> ConstrainedOutputCapsuleAeadCore {
    #[cfg(test)]
    let mut cost_reporter = GateCostReporter::new(context);
    require_boolean_bytes(context, chain_id);
    require_boolean_bytes(context, raw_capsule);
    require_boolean_bytes(context, claimed_capsule_digest);
    require_boolean_bytes(context, claimed_capsule_context);

    let version: [Byte; TSP2_CAPSULE_VERSION_BYTES] = raw_capsule
        [TSP2_CAPSULE_VERSION_OFFSET..TSP2_CAPSULE_VERSION_OFFSET + TSP2_CAPSULE_VERSION_BYTES]
        .try_into()
        .expect("the fixed capsule includes the TSP-2 version field");
    let suite: [Byte; TSP2_CAPSULE_SUITE_BYTES] = raw_capsule
        [TSP2_CAPSULE_SUITE_OFFSET..TSP2_CAPSULE_SUITE_OFFSET + TSP2_CAPSULE_SUITE_BYTES]
        .try_into()
        .expect("the fixed capsule includes the TSP-2 suite field");
    let creation_suite_binding: [Byte; TSP2_CAPSULE_CREATION_SUITE_BYTES] = raw_capsule
        [TSP2_CAPSULE_CREATION_SUITE_OFFSET
            ..TSP2_CAPSULE_CREATION_SUITE_OFFSET + TSP2_CAPSULE_CREATION_SUITE_BYTES]
        .try_into()
        .expect("the fixed capsule includes its creation-suite binding");
    let kem_ciphertext: [Byte; TSP2_CAPSULE_KEM_CIPHERTEXT_BYTES] = raw_capsule
        [TSP2_CAPSULE_KEM_CIPHERTEXT_OFFSET
            ..TSP2_CAPSULE_KEM_CIPHERTEXT_OFFSET + TSP2_CAPSULE_KEM_CIPHERTEXT_BYTES]
        .try_into()
        .expect("the fixed capsule includes its ML-KEM ciphertext");
    let nonce: [Byte; TSP2_CAPSULE_NONCE_BYTES] = raw_capsule
        [TSP2_CAPSULE_NONCE_OFFSET..TSP2_CAPSULE_NONCE_OFFSET + TSP2_CAPSULE_NONCE_BYTES]
        .try_into()
        .expect("the fixed capsule includes its XChaCha nonce");
    let ciphertext: [Byte; TSP2_CAPSULE_AEAD_CIPHERTEXT_BYTES] = raw_capsule
        [TSP2_CAPSULE_SEALED_OPENING_OFFSET
            ..TSP2_CAPSULE_SEALED_OPENING_OFFSET + TSP2_CAPSULE_AEAD_CIPHERTEXT_BYTES]
        .try_into()
        .expect("the fixed capsule includes its sealed-opening ciphertext");
    let tag: [Byte; TSP2_CAPSULE_AEAD_TAG_BYTES] = raw_capsule
        [TSP2_CAPSULE_AEAD_TAG_OFFSET..TSP2_CAPSULE_AEAD_TAG_OFFSET + TSP2_CAPSULE_AEAD_TAG_BYTES]
        .try_into()
        .expect("the fixed capsule includes its Poly1305 tag");
    require_equal_bytes(
        context,
        &creation_suite_binding,
        &opening.creation_suite_binding_digest,
    );
    require_equal_bytes(context, final_mlkem_secret.ciphertext(), &kem_ciphertext);
    #[cfg(test)]
    cost_reporter.mark("aead/header-and-raw-ciphertext-bind", context);

    let capsule_digest =
        constrain_capsule_digest(context, chain_id, &opening.note_commitment, raw_capsule);
    require_equal_bytes(context, &capsule_digest.bytes, claimed_capsule_digest);
    #[cfg(test)]
    cost_reporter.mark("aead/capsule-digest", context);

    let capsule_context = constrain_capsule_context_from_parts(
        context,
        &version,
        &suite,
        chain_id,
        &creation_suite_binding,
        &opening.note_commitment,
        &kem_ciphertext,
        &nonce,
    );
    require_equal_bytes(context, &capsule_context.bytes, claimed_capsule_context);
    #[cfg(test)]
    cost_reporter.mark("aead/context", context);

    let aead_key = constrain_capsule_aead_key_from_shared_secret_and_context(
        context,
        final_mlkem_secret.shared_secret(),
        &capsule_context.bytes,
    );
    #[cfg(test)]
    cost_reporter.mark("aead/kdf", context);
    let aad = constrain_capsule_aad_from_context(context, &capsule_context.bytes);
    #[cfg(test)]
    cost_reporter.mark("aead/aad", context);
    let stream = constrain_xchacha20_note_opening_ciphertext(
        context,
        &aead_key.bytes,
        &nonce,
        &opening.raw_opening,
        &ciphertext,
    );
    #[cfg(test)]
    cost_reporter.mark("aead/xchacha20", context);
    let _tag = constrain_poly1305_tag(
        context,
        &stream.poly1305_one_time_key,
        &aad.bytes,
        &ciphertext,
        &tag,
    );
    #[cfg(test)]
    cost_reporter.mark("aead/poly1305", context);

    ConstrainedOutputCapsuleAeadCore {
        opening,
        capsule_digest: capsule_digest.bytes,
        capsule_context: capsule_context.bytes,
    }
}

fn require_equal_bytes<Value: IValue>(context: &mut Context<Value>, left: &[Byte], right: &[Byte]) {
    assert_eq!(
        left.len(),
        right.len(),
        "fixed capsule fields have equal widths"
    );
    for (left_byte, right_byte) in left.iter().zip(right) {
        for (left_bit, right_bit) in left_byte.iter().zip(right_byte) {
            eq(context, *left_bit, *right_bit);
        }
    }
}
