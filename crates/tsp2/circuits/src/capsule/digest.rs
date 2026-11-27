//! SHA-384 binding of one capsule: the raw 1,420 bytes, the note commitment and the chain id. The
//! version and suite bytes occur both in the capsule and in the digest grammar, and both are
//! constrained.

use circuits::{context::Context, ivalue::IValue, ops::eq};

#[cfg(test)]
use crate::hash::sha384::{domain_hash_reference, private_bytes};
use crate::{
    capsule::witness::{
        TSP2_CAPSULE_BYTES, TSP2_CAPSULE_CREATION_SUITE_BYTES, TSP2_CAPSULE_CREATION_SUITE_OFFSET,
        TSP2_CAPSULE_DIGEST_DOMAIN, TSP2_CAPSULE_SUITE_BYTES, TSP2_CAPSULE_SUITE_ID,
        TSP2_CAPSULE_SUITE_OFFSET, TSP2_CAPSULE_VERSION, TSP2_CAPSULE_VERSION_BYTES,
        TSP2_CAPSULE_VERSION_OFFSET,
    },
    hash::sha384::{
        Byte, SHA384_DIGEST_BYTES, constant_bytes, constrained_domain_hash_bytes,
        require_boolean_bytes,
    },
};

const _: () = assert!(TSP2_CAPSULE_VERSION_OFFSET == 0);
const _: () = assert!(TSP2_CAPSULE_VERSION_BYTES == 2);
const _: () = assert!(TSP2_CAPSULE_SUITE_OFFSET == 2);
const _: () = assert!(TSP2_CAPSULE_SUITE_BYTES == 2);
const _: () = assert!(TSP2_CAPSULE_CREATION_SUITE_OFFSET == 4);
const _: () = assert!(TSP2_CAPSULE_CREATION_SUITE_BYTES == SHA384_DIGEST_BYTES);

/// The digest wires used by the enclosing output-note and output-capsule role claims. They are
/// handles rather than a separately allocated digest witness, so the role must commit to this same
/// SHA-384 calculation.
#[derive(Clone, Copy)]
pub(crate) struct ConstrainedCapsuleDigest {
    pub(crate) bytes: [Byte; SHA384_DIGEST_BYTES],
}

/// Hash the framed domain, version, suite, chain ID, creation binding, note commitment
/// and raw capsule. Bind the capsule's embedded version and suite to the fixed constants.
pub(crate) fn constrain_capsule_digest<Value: IValue>(
    context: &mut Context<Value>,
    chain_id: &[Byte; SHA384_DIGEST_BYTES],
    note_commitment: &[Byte; SHA384_DIGEST_BYTES],
    raw_capsule: &[Byte; TSP2_CAPSULE_BYTES],
) -> ConstrainedCapsuleDigest {
    require_boolean_bytes(context, chain_id);
    require_boolean_bytes(context, note_commitment);
    require_boolean_bytes(context, raw_capsule);

    let raw_version: [Byte; TSP2_CAPSULE_VERSION_BYTES] = raw_capsule
        [TSP2_CAPSULE_VERSION_OFFSET..TSP2_CAPSULE_VERSION_OFFSET + TSP2_CAPSULE_VERSION_BYTES]
        .try_into()
        .expect("the fixed raw capsule includes a two-byte version");
    let raw_suite: [Byte; TSP2_CAPSULE_SUITE_BYTES] = raw_capsule
        [TSP2_CAPSULE_SUITE_OFFSET..TSP2_CAPSULE_SUITE_OFFSET + TSP2_CAPSULE_SUITE_BYTES]
        .try_into()
        .expect("the fixed raw capsule includes a two-byte suite");
    let creation_suite_binding: [Byte; TSP2_CAPSULE_CREATION_SUITE_BYTES] = raw_capsule
        [TSP2_CAPSULE_CREATION_SUITE_OFFSET
            ..TSP2_CAPSULE_CREATION_SUITE_OFFSET + TSP2_CAPSULE_CREATION_SUITE_BYTES]
        .try_into()
        .expect("the fixed raw capsule includes its creation-suite digest");

    let fixed_version: [Byte; TSP2_CAPSULE_VERSION_BYTES] =
        constant_bytes(context, &TSP2_CAPSULE_VERSION.to_be_bytes())
            .try_into()
            .expect("the fixed TSP-2 version has exactly two bytes");
    let fixed_suite: [Byte; TSP2_CAPSULE_SUITE_BYTES] =
        constant_bytes(context, &TSP2_CAPSULE_SUITE_ID.to_be_bytes())
            .try_into()
            .expect("the fixed TSP-2 suite has exactly two bytes");
    require_equal_bytes(context, &raw_version, &fixed_version);
    require_equal_bytes(context, &raw_suite, &fixed_suite);

    let digest: [Byte; SHA384_DIGEST_BYTES] = constrained_domain_hash_bytes(
        context,
        TSP2_CAPSULE_DIGEST_DOMAIN,
        &[
            &fixed_version,
            &fixed_suite,
            chain_id,
            &creation_suite_binding,
            note_commitment,
            raw_capsule,
        ],
    )
    .try_into()
    .expect("SHA-384 has the fixed digest width");
    require_boolean_bytes(context, &digest);
    ConstrainedCapsuleDigest { bytes: digest }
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

/// Host reference solely for vector construction and a matching constrained
/// test.  Consensus code must never use it as a replacement for circuit
/// relation above.
#[cfg(test)]
fn capsule_digest_reference(
    chain_id: &[u8; SHA384_DIGEST_BYTES],
    note_commitment: &[u8; SHA384_DIGEST_BYTES],
    raw_capsule: &[u8; TSP2_CAPSULE_BYTES],
) -> [u8; SHA384_DIGEST_BYTES] {
    let version = TSP2_CAPSULE_VERSION.to_be_bytes();
    let suite = TSP2_CAPSULE_SUITE_ID.to_be_bytes();
    let creation_suite_binding = &raw_capsule[TSP2_CAPSULE_CREATION_SUITE_OFFSET
        ..TSP2_CAPSULE_CREATION_SUITE_OFFSET + TSP2_CAPSULE_CREATION_SUITE_BYTES];
    domain_hash_reference(
        TSP2_CAPSULE_DIGEST_DOMAIN,
        &[
            &version,
            &suite,
            chain_id,
            creation_suite_binding,
            note_commitment,
            raw_capsule,
        ],
    )
}

#[cfg(test)]
mod tests;
