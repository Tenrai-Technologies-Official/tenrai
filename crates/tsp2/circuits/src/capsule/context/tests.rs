use circuit_common::N_RESERVED;
use circuits::{
    context::{Context, FinalizedContext},
    ivalue::IValue,
};
use stwo::core::fields::qm31::QM31;

use super::*;

#[derive(Clone, Copy)]
struct Fixture {
    version: [u8; 2],
    suite: [u8; 2],
    chain_id: [u8; SHA384_DIGEST_BYTES],
    creation_suite_binding_digest: [u8; SHA384_DIGEST_BYTES],
    note_commitment: [u8; SHA384_DIGEST_BYTES],
    kem_ciphertext: [u8; TSP2_CAPSULE_KEM_CIPHERTEXT_BYTES],
    nonce: [u8; TSP2_CAPSULE_NONCE_BYTES],
}

fn fixture() -> Fixture {
    Fixture {
        version: TSP2_CAPSULE_VERSION.to_be_bytes(),
        suite: TSP2_CAPSULE_SUITE_ID.to_be_bytes(),
        chain_id: std::array::from_fn(|index| 0x10_u8.wrapping_add(index as u8)),
        creation_suite_binding_digest: std::array::from_fn(|index| {
            0x40_u8.wrapping_add(index as u8)
        }),
        note_commitment: std::array::from_fn(|index| 0x70_u8.wrapping_add(index as u8)),
        kem_ciphertext: std::array::from_fn(|index| {
            (index as u8).wrapping_mul(29).wrapping_add(0x33)
        }),
        nonce: std::array::from_fn(|index| 0xc0_u8.wrapping_add(index as u8)),
    }
}

fn expected_context() -> [u8; SHA384_DIGEST_BYTES] {
    [
        0x8f, 0x42, 0xb7, 0x71, 0xac, 0x7b, 0xf8, 0x78, 0x89, 0x31, 0x74, 0x76, 0xf0, 0x30, 0xff,
        0x4a, 0x22, 0x86, 0xed, 0xe4, 0x8b, 0xa5, 0xc0, 0xb4, 0xc1, 0xdf, 0x09, 0x93, 0xaf, 0x2d,
        0xd7, 0x30, 0x96, 0xfd, 0x5b, 0x9e, 0x0e, 0xce, 0x64, 0xfb, 0x6e, 0xe2, 0xf5, 0xc1, 0x1b,
        0xe0, 0x55, 0x10,
    ]
}

#[test]
fn host_context_matches_the_fixed_multiblock_kat() {
    let fixture = fixture();
    assert_eq!(
        capsule_context_reference(
            fixture.version,
            fixture.suite,
            fixture.chain_id,
            fixture.creation_suite_binding_digest,
            fixture.note_commitment,
            fixture.kem_ciphertext,
            fixture.nonce,
        ),
        expected_context()
    );
}

fn constrain_claimed_context(
    fixture: Fixture,
    claimed: [u8; SHA384_DIGEST_BYTES],
) -> (FinalizedContext<QM31>, [Byte; SHA384_DIGEST_BYTES]) {
    let mut context = Context::<QM31>::new(N_RESERVED);
    let version = private_array(&mut context, &fixture.version);
    let suite = private_array(&mut context, &fixture.suite);
    let chain_id = private_array(&mut context, &fixture.chain_id);
    let creation_suite = private_array(&mut context, &fixture.creation_suite_binding_digest);
    let note_commitment = private_array(&mut context, &fixture.note_commitment);
    let kem_ciphertext = private_array(&mut context, &fixture.kem_ciphertext);
    let nonce = private_array(&mut context, &fixture.nonce);
    let constrained = constrain_capsule_context_from_parts(
        &mut context,
        &version,
        &suite,
        &chain_id,
        &creation_suite,
        &note_commitment,
        &kem_ciphertext,
        &nonce,
    );
    let claimed = private_array(&mut context, &claimed);
    require_equal_bytes(&mut context, &constrained.bytes, &claimed);
    let zero = context.zero();
    context.set_outputs(&[zero; N_RESERVED]);
    (context.finalize(false), constrained.bytes)
}

fn private_array<Value: IValue, const N: usize>(
    context: &mut Context<Value>,
    bytes: &[u8; N],
) -> [Byte; N] {
    private_bytes(context, bytes)
        .try_into()
        .expect("the fixed-width fixture has its declared byte count")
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
#[ignore = "candidate-backend qualification: ten-block bit-level SHAKE256-384 capsule context"]
fn generic_context_leaf_matches_the_fixed_kat() {
    let (assignment, context) = constrain_claimed_context(fixture(), expected_context());
    assignment.validate_circuit();
    assert_eq!(
        decode_circuit_bytes(&assignment, &context),
        expected_context()
    );
}

#[test]
#[ignore = "candidate-backend qualification: ten-block bit-level SHAKE256-384 capsule context"]
fn generic_context_leaf_rejects_a_changed_capsule_byte() {
    let mut changed = fixture();
    changed.kem_ciphertext[0] ^= 1;
    let (assignment, _) = constrain_claimed_context(changed, expected_context());
    assert!(!assignment.is_circuit_valid());
}

#[test]
#[ignore = "candidate-backend qualification: ten-block bit-level SHAKE256-384 capsule context"]
fn generic_context_leaf_rejects_a_wrong_version() {
    let mut changed = fixture();
    changed.version[1] ^= 1;
    let (assignment, _) = constrain_claimed_context(changed, expected_context());
    assert!(!assignment.is_circuit_valid());
}

#[test]
#[ignore = "candidate-backend qualification: ten-block bit-level SHAKE256-384 capsule context"]
fn generic_context_leaf_rejects_a_wrong_suite() {
    let mut changed = fixture();
    changed.suite[1] ^= 1;
    let (assignment, _) = constrain_claimed_context(changed, expected_context());
    assert!(!assignment.is_circuit_valid());
}

#[test]
#[ignore = "candidate-backend qualification: ten-block bit-level SHAKE256-384 capsule context"]
fn generic_context_leaf_rejects_a_changed_claimed_context() {
    let mut wrong = expected_context();
    wrong[SHA384_DIGEST_BYTES - 1] ^= 1;
    let (assignment, _) = constrain_claimed_context(fixture(), wrong);
    assert!(!assignment.is_circuit_valid());
}
