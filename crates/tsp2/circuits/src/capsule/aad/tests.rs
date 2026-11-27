use circuit_common::N_RESERVED;
use circuits::context::{Context, FinalizedContext};
use stwo::core::fields::qm31::QM31;

use super::*;

fn fixture_context() -> [u8; SHA384_DIGEST_BYTES] {
    [
        0x8f, 0x42, 0xb7, 0x71, 0xac, 0x7b, 0xf8, 0x78, 0x89, 0x31, 0x74, 0x76, 0xf0, 0x30, 0xff,
        0x4a, 0x22, 0x86, 0xed, 0xe4, 0x8b, 0xa5, 0xc0, 0xb4, 0xc1, 0xdf, 0x09, 0x93, 0xaf, 0x2d,
        0xd7, 0x30, 0x96, 0xfd, 0x5b, 0x9e, 0x0e, 0xce, 0x64, 0xfb, 0x6e, 0xe2, 0xf5, 0xc1, 0x1b,
        0xe0, 0x55, 0x10,
    ]
}

fn expected_aad() -> [u8; SHA384_DIGEST_BYTES] {
    [
        0x1d, 0xc8, 0xa8, 0x24, 0x07, 0x62, 0x8c, 0x5f, 0x35, 0x86, 0x79, 0x35, 0x73, 0x12, 0x4e,
        0x1e, 0x3f, 0xcb, 0x16, 0xa8, 0x88, 0xdd, 0x0e, 0xc6, 0xb2, 0xdf, 0x0f, 0xf1, 0xff, 0x40,
        0x13, 0xd0, 0x22, 0xfc, 0x41, 0xb7, 0x47, 0x48, 0xb3, 0x92, 0x2d, 0x50, 0xa9, 0x24, 0x34,
        0x91, 0x90, 0x86,
    ]
}

#[test]
fn host_aad_matches_the_fixed_kat() {
    assert_eq!(capsule_aad_reference(&fixture_context()), expected_aad());
}

fn constrain_claimed_aad(
    context_bytes: [u8; SHA384_DIGEST_BYTES],
    claimed: [u8; SHA384_DIGEST_BYTES],
) -> (FinalizedContext<QM31>, [Byte; SHA384_DIGEST_BYTES]) {
    let mut context = Context::<QM31>::new(N_RESERVED);
    let capsule_context: [Byte; SHA384_DIGEST_BYTES] = private_bytes(&mut context, &context_bytes)
        .try_into()
        .expect("the fixed context has its declared width");
    let constrained = constrain_capsule_aad_from_context(&mut context, &capsule_context);
    let claimed: [Byte; SHA384_DIGEST_BYTES] = private_bytes(&mut context, &claimed)
        .try_into()
        .expect("the fixed AAD has its declared width");
    require_equal_bytes(&mut context, &constrained.bytes, &claimed);
    let zero = context.zero();
    context.set_outputs(&[zero; N_RESERVED]);
    (context.finalize(false), constrained.bytes)
}

fn decode_circuit_bytes(context: &FinalizedContext<QM31>, bytes: &[Byte]) -> Vec<u8> {
    bytes
        .iter()
        .map(|byte| {
            byte.iter().fold(0_u8, |value, bit| {
                let coordinates = context.get(*bit).to_m31_array();
                assert!(coordinates[1..].iter().all(|coordinate| coordinate.0 == 0));
                assert!(coordinates[0].0 <= 1);
                (value << 1) | u8::try_from(coordinates[0].0).unwrap()
            })
        })
        .collect()
}

#[test]
#[ignore = "candidate-backend qualification: bit-level SHAKE256-384 capsule AAD"]
fn generic_aad_leaf_matches_the_fixed_kat() {
    let (assignment, aad) = constrain_claimed_aad(fixture_context(), expected_aad());
    assignment.validate_circuit();
    assert_eq!(decode_circuit_bytes(&assignment, &aad), expected_aad());
}

#[test]
#[ignore = "candidate-backend qualification: bit-level SHAKE256-384 capsule AAD"]
fn generic_aad_leaf_rejects_a_changed_context_byte() {
    let mut changed = fixture_context();
    changed[0] ^= 1;
    let (assignment, _) = constrain_claimed_aad(changed, expected_aad());
    assert!(!assignment.is_circuit_valid());
}

#[test]
#[ignore = "candidate-backend qualification: bit-level SHAKE256-384 capsule AAD"]
fn generic_aad_leaf_rejects_a_changed_claimed_aad() {
    let mut changed = expected_aad();
    changed[SHA384_DIGEST_BYTES - 1] ^= 1;
    let (assignment, _) = constrain_claimed_aad(fixture_context(), changed);
    assert!(!assignment.is_circuit_valid());
}

#[test]
fn generic_aad_leaf_rejects_a_nonboolean_context_handle() {
    let mut context = Context::<QM31>::new(N_RESERVED);
    let mut capsule_context: [Byte; SHA384_DIGEST_BYTES] =
        constant_bytes(&mut context, &fixture_context())
            .try_into()
            .unwrap();
    capsule_context[0][0] = circuits::ops::guess(&mut context, QM31::from(2_u32));
    let _ = constrain_capsule_aad_from_context(&mut context, &capsule_context);
    let zero = context.zero();
    context.set_outputs(&[zero; N_RESERVED]);
    assert!(!context.finalize(false).is_circuit_valid());
}
