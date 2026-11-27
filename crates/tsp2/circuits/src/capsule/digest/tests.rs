use circuit_common::N_RESERVED;
use circuits::{context::Context, wrappers::M31Wrapper};
use stwo::core::fields::{m31::M31, qm31::QM31};

use super::*;

fn fixture() -> (
    [u8; SHA384_DIGEST_BYTES],
    [u8; SHA384_DIGEST_BYTES],
    [u8; TSP2_CAPSULE_BYTES],
) {
    let chain_id = std::array::from_fn(|index| 0x41_u8.wrapping_add(index as u8));
    let note_commitment = std::array::from_fn(|index| 0x93_u8.wrapping_sub(index as u8));
    let mut capsule =
        std::array::from_fn(|index| 0x37_u8.wrapping_add((index as u8).wrapping_mul(29)));
    capsule[TSP2_CAPSULE_VERSION_OFFSET..TSP2_CAPSULE_VERSION_OFFSET + TSP2_CAPSULE_VERSION_BYTES]
        .copy_from_slice(&TSP2_CAPSULE_VERSION.to_be_bytes());
    capsule[TSP2_CAPSULE_SUITE_OFFSET..TSP2_CAPSULE_SUITE_OFFSET + TSP2_CAPSULE_SUITE_BYTES]
        .copy_from_slice(&TSP2_CAPSULE_SUITE_ID.to_be_bytes());
    (chain_id, note_commitment, capsule)
}

#[test]
fn host_digest_binds_every_raw_capsule_byte() {
    let (chain_id, note_commitment, mut capsule) = fixture();
    let original = capsule_digest_reference(&chain_id, &note_commitment, &capsule);
    assert_eq!(
        original,
        [
            0xcb, 0x86, 0xa9, 0xa6, 0x89, 0x23, 0x26, 0x0f, 0xa1, 0xba, 0x63, 0xf1, 0xa2, 0x3f,
            0xea, 0xc1, 0x09, 0xe1, 0xc1, 0x62, 0xc7, 0x54, 0x85, 0x74, 0x22, 0x11, 0xfe, 0x21,
            0x3a, 0x21, 0x13, 0x77, 0x27, 0x6b, 0xec, 0x16, 0x69, 0xf9, 0x05, 0x91, 0xa9, 0xeb,
            0x28, 0x14, 0x8b, 0xe1, 0x11, 0xd8,
        ],
        "independent SHA-384 KAT pins the complete capsule digest grammar"
    );
    capsule[TSP2_CAPSULE_BYTES - 1] ^= 1;
    assert_ne!(
        original,
        capsule_digest_reference(&chain_id, &note_commitment, &capsule),
        "the final retained capsule byte must be bound by the digest"
    );
}

#[test]
#[ignore = "the full raw-capsule SHA-384 relation is intentionally too large for routine unit runs"]
fn constrained_digest_accepts_only_the_exact_header_and_bytes() {
    let (chain_id, note_commitment, capsule) = fixture();
    let expected = capsule_digest_reference(&chain_id, &note_commitment, &capsule);
    let mut context = Context::<QM31>::new(N_RESERVED);
    let chain_handles: [Byte; SHA384_DIGEST_BYTES] = private_bytes(&mut context, &chain_id)
        .try_into()
        .expect("fixed chain id width");
    let note_handles: [Byte; SHA384_DIGEST_BYTES] = private_bytes(&mut context, &note_commitment)
        .try_into()
        .expect("fixed note commitment width");
    let capsule_handles: [Byte; TSP2_CAPSULE_BYTES] = private_bytes(&mut context, &capsule)
        .try_into()
        .expect("fixed capsule width");
    let digest = constrain_capsule_digest(
        &mut context,
        &chain_handles,
        &note_handles,
        &capsule_handles,
    );
    for (byte, expected) in digest.bytes.iter().zip(expected) {
        for (bit, expected) in byte
            .iter()
            .zip((0..8).map(|shift| (expected & (1 << (7 - shift))) != 0))
        {
            let expected_bit = M31Wrapper::const_m31(&mut context, M31::from(u32::from(expected)))
                .raw()
                .to_owned();
            eq(&mut context, *bit, expected_bit);
        }
    }
    let zero = context.zero();
    context.set_outputs(&[zero; N_RESERVED]);
    let finalized = context.finalize(false);
    assert!(
        finalized.is_circuit_valid(),
        "the exact capsule digest must satisfy its circuit"
    );
}
