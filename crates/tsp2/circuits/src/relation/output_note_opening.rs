//! From the output note opening to its commitment: the 240-byte opening, the capsule's
//! creation-suite binding and the public commitment come from the same handles.
//!
//! The sender supplies no recipient spend secret here: the opening holds only the recipient record
//! digest and the owner-authorization commitment, which the recipient-membership relation binds to
//! the recipient's immutable record.

use circuits::{context::Context, ivalue::IValue, ops::eq};

#[cfg(test)]
use crate::hash::sha384::domain_hash_reference;
use crate::{
    capsule::witness::{
        TSP2_NOTE_COMMITMENT_DOMAIN, TSP2_NOTE_OPENING_BLINDING_BYTES,
        TSP2_NOTE_OPENING_BLINDING_OFFSET, TSP2_NOTE_OPENING_BYTES,
        TSP2_NOTE_OPENING_CHAIN_ID_BYTES, TSP2_NOTE_OPENING_CHAIN_ID_OFFSET,
        TSP2_NOTE_OPENING_NOTE_ID_BYTES, TSP2_NOTE_OPENING_NOTE_ID_OFFSET,
        TSP2_NOTE_OPENING_OWNER_AUTHORIZATION_BYTES, TSP2_NOTE_OPENING_OWNER_AUTHORIZATION_OFFSET,
        TSP2_NOTE_OPENING_RECIPIENT_RECORD_DIGEST_BYTES,
        TSP2_NOTE_OPENING_RECIPIENT_RECORD_DIGEST_OFFSET, TSP2_NOTE_OPENING_VALUE_BYTES,
        TSP2_NOTE_OPENING_VALUE_OFFSET, TSP2_NOTE_OPENING_VERSION,
    },
    hash::sha384::{
        Byte, SHA384_DIGEST_BYTES, constant_bytes, constrained_domain_hash_bytes,
        require_boolean_bytes,
    },
    relation::source_leaf::{
        constrain_nonzero_note_blinding, constrain_nonzero_note_opening_fields,
    },
};

const _: () = assert!(TSP2_NOTE_OPENING_CHAIN_ID_OFFSET == 0);
const _: () = assert!(TSP2_NOTE_OPENING_CHAIN_ID_BYTES == SHA384_DIGEST_BYTES);
const _: () = assert!(TSP2_NOTE_OPENING_NOTE_ID_OFFSET == SHA384_DIGEST_BYTES);
const _: () = assert!(TSP2_NOTE_OPENING_NOTE_ID_BYTES == SHA384_DIGEST_BYTES);
const _: () = assert!(TSP2_NOTE_OPENING_VALUE_OFFSET == 2 * SHA384_DIGEST_BYTES);
const _: () = assert!(TSP2_NOTE_OPENING_VALUE_BYTES == 16);
const _: () = assert!(
    TSP2_NOTE_OPENING_RECIPIENT_RECORD_DIGEST_OFFSET
        == 2 * SHA384_DIGEST_BYTES + TSP2_NOTE_OPENING_VALUE_BYTES
);
const _: () = assert!(TSP2_NOTE_OPENING_RECIPIENT_RECORD_DIGEST_BYTES == SHA384_DIGEST_BYTES);
const _: () = assert!(
    TSP2_NOTE_OPENING_OWNER_AUTHORIZATION_OFFSET
        == 3 * SHA384_DIGEST_BYTES + TSP2_NOTE_OPENING_VALUE_BYTES
);
const _: () = assert!(TSP2_NOTE_OPENING_OWNER_AUTHORIZATION_BYTES == SHA384_DIGEST_BYTES);
const _: () = assert!(
    TSP2_NOTE_OPENING_BLINDING_OFFSET == 4 * SHA384_DIGEST_BYTES + TSP2_NOTE_OPENING_VALUE_BYTES
);
const _: () = assert!(TSP2_NOTE_OPENING_BLINDING_BYTES == 32);
const _: () = assert!(
    TSP2_NOTE_OPENING_BLINDING_OFFSET + TSP2_NOTE_OPENING_BLINDING_BYTES == TSP2_NOTE_OPENING_BYTES
);

/// Parsed handles and the derived note commitment.  Each field is a slice of
/// the caller's one opening allocation; no equal-looking duplicate witness is
/// created by this relation.
#[derive(Clone, Copy)]
#[expect(
    dead_code,
    reason = "the fields name what the relation binds, for its review"
)]
pub(crate) struct ConstrainedOutputNoteOpening {
    /// The one opening allocation from which every parsed field below was derived. A later capsule
    /// composition reuses it for XChaCha20 rather than accepting a second equal-looking plaintext
    /// witness.
    pub(crate) raw_opening: [Byte; TSP2_NOTE_OPENING_BYTES],
    /// The creation-suite binding consumed by the note commitment. The enclosing capsule relation
    /// must equate it with the raw capsule's corresponding field before hashing or encrypting
    /// anything else.
    pub(crate) creation_suite_binding_digest: [Byte; SHA384_DIGEST_BYTES],
    pub(crate) note_id: [Byte; SHA384_DIGEST_BYTES],
    pub(crate) value_atoms: [Byte; TSP2_NOTE_OPENING_VALUE_BYTES],
    pub(crate) recipient_record_digest: [Byte; SHA384_DIGEST_BYTES],
    pub(crate) owner_authorization_commitment: [Byte; SHA384_DIGEST_BYTES],
    pub(crate) blinding: [Byte; TSP2_NOTE_OPENING_BLINDING_BYTES],
    pub(crate) note_commitment: [Byte; SHA384_DIGEST_BYTES],
}

/// Bind the note opening to the chain and to the capsule's creation-suite handle.
/// Reuse the claimed note commitment in the role claim. The enclosing transfer
/// enforces a positive value on the same amount handles.
pub(crate) fn constrain_output_note_opening<Value: IValue>(
    context: &mut Context<Value>,
    chain_id: &[Byte; SHA384_DIGEST_BYTES],
    creation_suite_binding_digest: &[Byte; SHA384_DIGEST_BYTES],
    opening: &[Byte; TSP2_NOTE_OPENING_BYTES],
    claimed_note_commitment: &[Byte; SHA384_DIGEST_BYTES],
) -> ConstrainedOutputNoteOpening {
    require_boolean_bytes(context, chain_id);
    require_boolean_bytes(context, creation_suite_binding_digest);
    require_boolean_bytes(context, opening);
    require_boolean_bytes(context, claimed_note_commitment);

    let opening_chain_id: [Byte; SHA384_DIGEST_BYTES] = opening[TSP2_NOTE_OPENING_CHAIN_ID_OFFSET
        ..TSP2_NOTE_OPENING_CHAIN_ID_OFFSET + TSP2_NOTE_OPENING_CHAIN_ID_BYTES]
        .try_into()
        .expect("the fixed note opening includes its chain id");
    let note_id: [Byte; SHA384_DIGEST_BYTES] = opening[TSP2_NOTE_OPENING_NOTE_ID_OFFSET
        ..TSP2_NOTE_OPENING_NOTE_ID_OFFSET + TSP2_NOTE_OPENING_NOTE_ID_BYTES]
        .try_into()
        .expect("the fixed note opening includes its note id");
    let value_atoms: [Byte; TSP2_NOTE_OPENING_VALUE_BYTES] = opening[TSP2_NOTE_OPENING_VALUE_OFFSET
        ..TSP2_NOTE_OPENING_VALUE_OFFSET + TSP2_NOTE_OPENING_VALUE_BYTES]
        .try_into()
        .expect("the fixed note opening includes a 128-bit value");
    let recipient_record_digest: [Byte; SHA384_DIGEST_BYTES] = opening
        [TSP2_NOTE_OPENING_RECIPIENT_RECORD_DIGEST_OFFSET
            ..TSP2_NOTE_OPENING_RECIPIENT_RECORD_DIGEST_OFFSET
                + TSP2_NOTE_OPENING_RECIPIENT_RECORD_DIGEST_BYTES]
        .try_into()
        .expect("the fixed note opening includes its recipient record digest");
    let owner_authorization_commitment: [Byte; SHA384_DIGEST_BYTES] = opening
        [TSP2_NOTE_OPENING_OWNER_AUTHORIZATION_OFFSET
            ..TSP2_NOTE_OPENING_OWNER_AUTHORIZATION_OFFSET
                + TSP2_NOTE_OPENING_OWNER_AUTHORIZATION_BYTES]
        .try_into()
        .expect("the fixed note opening includes owner authorization");
    let blinding: [Byte; TSP2_NOTE_OPENING_BLINDING_BYTES] = opening
        [TSP2_NOTE_OPENING_BLINDING_OFFSET
            ..TSP2_NOTE_OPENING_BLINDING_OFFSET + TSP2_NOTE_OPENING_BLINDING_BYTES]
        .try_into()
        .expect("the fixed note opening includes its blinding");
    constrain_nonzero_note_blinding(context, &blinding);

    require_equal_bytes(context, &opening_chain_id, chain_id);
    let version: [Byte; 2] = constant_bytes(context, &TSP2_NOTE_OPENING_VERSION.to_be_bytes())
        .try_into()
        .expect("the note-opening version has exactly two bytes");
    let note_commitment: [Byte; SHA384_DIGEST_BYTES] = constrained_domain_hash_bytes(
        context,
        TSP2_NOTE_COMMITMENT_DOMAIN,
        &[
            &version,
            chain_id,
            creation_suite_binding_digest,
            &note_id,
            &value_atoms,
            &recipient_record_digest,
            &owner_authorization_commitment,
            &blinding,
        ],
    )
    .try_into()
    .expect("SHA-384 has the fixed note-commitment width");
    require_boolean_bytes(context, &note_commitment);
    require_equal_bytes(context, &note_commitment, claimed_note_commitment);
    constrain_nonzero_note_opening_fields(
        context,
        chain_id,
        creation_suite_binding_digest,
        &note_id,
        &recipient_record_digest,
        &owner_authorization_commitment,
        &note_commitment,
    );

    ConstrainedOutputNoteOpening {
        raw_opening: *opening,
        creation_suite_binding_digest: *creation_suite_binding_digest,
        note_id,
        value_atoms,
        recipient_record_digest,
        owner_authorization_commitment,
        blinding,
        note_commitment,
    }
}

fn require_equal_bytes<Value: IValue>(context: &mut Context<Value>, left: &[Byte], right: &[Byte]) {
    assert_eq!(
        left.len(),
        right.len(),
        "fixed note fields have equal widths"
    );
    for (left_byte, right_byte) in left.iter().zip(right) {
        for (left_bit, right_bit) in left_byte.iter().zip(right_byte) {
            eq(context, *left_bit, *right_bit);
        }
    }
}

/// Host reference for test-vector construction only; it is not a substitute
/// for relation above.
#[cfg(test)]
fn note_commitment_reference(
    chain_id: &[u8; SHA384_DIGEST_BYTES],
    creation_suite_binding_digest: &[u8; SHA384_DIGEST_BYTES],
    opening: &[u8; TSP2_NOTE_OPENING_BYTES],
) -> [u8; SHA384_DIGEST_BYTES] {
    let version = TSP2_NOTE_OPENING_VERSION.to_be_bytes();
    let note_id = &opening[TSP2_NOTE_OPENING_NOTE_ID_OFFSET
        ..TSP2_NOTE_OPENING_NOTE_ID_OFFSET + TSP2_NOTE_OPENING_NOTE_ID_BYTES];
    let value = &opening[TSP2_NOTE_OPENING_VALUE_OFFSET
        ..TSP2_NOTE_OPENING_VALUE_OFFSET + TSP2_NOTE_OPENING_VALUE_BYTES];
    let recipient = &opening[TSP2_NOTE_OPENING_RECIPIENT_RECORD_DIGEST_OFFSET
        ..TSP2_NOTE_OPENING_RECIPIENT_RECORD_DIGEST_OFFSET
            + TSP2_NOTE_OPENING_RECIPIENT_RECORD_DIGEST_BYTES];
    let owner = &opening[TSP2_NOTE_OPENING_OWNER_AUTHORIZATION_OFFSET
        ..TSP2_NOTE_OPENING_OWNER_AUTHORIZATION_OFFSET
            + TSP2_NOTE_OPENING_OWNER_AUTHORIZATION_BYTES];
    let blinding = &opening[TSP2_NOTE_OPENING_BLINDING_OFFSET
        ..TSP2_NOTE_OPENING_BLINDING_OFFSET + TSP2_NOTE_OPENING_BLINDING_BYTES];
    domain_hash_reference(
        TSP2_NOTE_COMMITMENT_DOMAIN,
        &[
            &version,
            chain_id,
            creation_suite_binding_digest,
            note_id,
            value,
            recipient,
            owner,
            blinding,
        ],
    )
}

#[cfg(test)]
mod tests;
