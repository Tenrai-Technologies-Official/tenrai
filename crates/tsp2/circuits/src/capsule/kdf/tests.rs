use circuit_common::N_RESERVED;
use circuits::{
    context::{Context, FinalizedContext},
    ivalue::IValue,
};
use stwo::core::fields::qm31::QM31;

use super::*;

fn fixture_secret() -> [u8; TSP2_ML_KEM768_SHARED_SECRET_BYTES] {
    std::array::from_fn(|index| u8::try_from(index).expect("fixture index fits u8"))
}

fn fixture_context() -> [u8; TSP2_CAPSULE_KDF_CONTEXT_BYTES] {
    std::array::from_fn(|index| {
        0xa0_u8.wrapping_add(u8::try_from(index).expect("fixture index fits u8"))
    })
}

fn constrain_claimed_key(
    shared_secret: [u8; TSP2_ML_KEM768_SHARED_SECRET_BYTES],
    verifier_context: [u8; TSP2_CAPSULE_KDF_CONTEXT_BYTES],
    claimed_key: [u8; TSP2_CAPSULE_AEAD_KEY_BYTES],
) -> (FinalizedContext<QM31>, [Byte; TSP2_CAPSULE_AEAD_KEY_BYTES]) {
    let mut context = Context::<QM31>::new(N_RESERVED);
    let witness = CapsuleKdfWitness::new(shared_secret);
    let constrained = constrain_capsule_aead_key(&mut context, &witness, &verifier_context);
    let claimed: [Byte; TSP2_CAPSULE_AEAD_KEY_BYTES] = private_bytes(&mut context, &claimed_key)
        .try_into()
        .expect("the AEAD key has a fixed byte width");
    require_equal_bytes(&mut context, &constrained.bytes, &claimed);
    let zero = context.zero();
    context.set_outputs(&[zero; N_RESERVED]);
    (context.finalize(false), constrained.bytes)
}

fn constrain_claimed_key_from_constrained_context(
    shared_secret: [u8; TSP2_ML_KEM768_SHARED_SECRET_BYTES],
    capsule_context: [u8; TSP2_CAPSULE_KDF_CONTEXT_BYTES],
    claimed_key: [u8; TSP2_CAPSULE_AEAD_KEY_BYTES],
) -> (FinalizedContext<QM31>, [Byte; TSP2_CAPSULE_AEAD_KEY_BYTES]) {
    let mut context = Context::<QM31>::new(N_RESERVED);
    let shared_secret: [Byte; TSP2_ML_KEM768_SHARED_SECRET_BYTES] =
        private_bytes(&mut context, &shared_secret)
            .try_into()
            .expect("the ML-KEM-768 shared secret has a fixed byte width");
    let capsule_context: [Byte; TSP2_CAPSULE_KDF_CONTEXT_BYTES] =
        private_bytes(&mut context, &capsule_context)
            .try_into()
            .expect("the TSP-2 capsule KDF context has a fixed byte width");
    let constrained = constrain_capsule_aead_key_from_shared_secret_and_context(
        &mut context,
        &shared_secret,
        &capsule_context,
    );
    let claimed: [Byte; TSP2_CAPSULE_AEAD_KEY_BYTES] = private_bytes(&mut context, &claimed_key)
        .try_into()
        .expect("the AEAD key has a fixed byte width");
    require_equal_bytes(&mut context, &constrained.bytes, &claimed);
    let zero = context.zero();
    context.set_outputs(&[zero; N_RESERVED]);
    (context.finalize(false), constrained.bytes)
}

fn require_equal_bytes<Value: IValue>(context: &mut Context<Value>, left: &[Byte], right: &[Byte]) {
    assert_eq!(left.len(), right.len());
    for (left, right) in left.iter().zip(right) {
        for (left, right) in left.iter().zip(right) {
            eq(context, *left, *right);
        }
    }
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
fn host_kdf_matches_the_fixed_capsule_grammar_kat() {
    let expected = [
        0x27, 0xf2, 0xb4, 0x87, 0xe0, 0x03, 0xe0, 0xc4, 0xa5, 0x47, 0x64, 0xf7, 0x0d, 0xdb, 0xf4,
        0xd9, 0x64, 0xce, 0x85, 0xc4, 0x3a, 0x49, 0x16, 0x04, 0xbd, 0xe3, 0xd5, 0x3a, 0xcd, 0xc6,
        0x66, 0x2e,
    ];
    assert_eq!(
        capsule_aead_key_kdf_reference(&fixture_secret(), &fixture_context()),
        expected
    );
}

#[test]
#[ignore = "candidate-backend qualification: bit-level Keccak-f[1600] capsule KDF leaf"]
fn generic_kdf_leaf_rejects_non_boolean_secret_or_context() {
    for non_boolean_is_secret in [true, false] {
        let mut context = Context::<QM31>::new(N_RESERVED);
        let mut shared_secret: [Byte; TSP2_ML_KEM768_SHARED_SECRET_BYTES] =
            private_bytes(&mut context, &fixture_secret())
                .try_into()
                .unwrap();
        let mut capsule_context: [Byte; TSP2_CAPSULE_KDF_CONTEXT_BYTES] =
            private_bytes(&mut context, &fixture_context())
                .try_into()
                .unwrap();
        let non_boolean = circuits::ops::guess(&mut context, QM31::from(2_u32));
        if non_boolean_is_secret {
            shared_secret[0][0] = non_boolean;
        } else {
            capsule_context[0][0] = non_boolean;
        }
        constrain_capsule_aead_key_from_shared_secret_and_context(
            &mut context,
            &shared_secret,
            &capsule_context,
        );
        let zero = context.zero();
        context.set_outputs(&[zero; N_RESERVED]);
        assert!(
            !context.finalize(false).is_circuit_valid(),
            "the KDF must reject a non-bit in {}",
            if non_boolean_is_secret {
                "the secret"
            } else {
                "the context"
            }
        );
    }
}

#[test]
#[ignore = "candidate-backend qualification: bit-level Keccak-f[1600] capsule KDF leaf"]
fn generic_kdf_leaf_matches_the_host_kat() {
    let expected = capsule_aead_key_kdf_reference(&fixture_secret(), &fixture_context());
    let (assignment, derived) =
        constrain_claimed_key(fixture_secret(), fixture_context(), expected);
    assignment.validate_circuit();
    assert_eq!(decode_circuit_bytes(&assignment, &derived), expected);
}

#[test]
#[ignore = "candidate-backend qualification: bit-level Keccak-f[1600] capsule KDF leaf"]
fn generic_kdf_leaf_rejects_a_wrong_private_key_claim() {
    let mut wrong = capsule_aead_key_kdf_reference(&fixture_secret(), &fixture_context());
    wrong[0] ^= 1;
    let (assignment, _) = constrain_claimed_key(fixture_secret(), fixture_context(), wrong);
    assert!(!assignment.is_circuit_valid());
}

#[test]
#[ignore = "candidate-backend qualification: bit-level Keccak-f[1600] capsule KDF leaf"]
fn generic_kdf_leaf_uses_the_exact_constrained_context_wires() {
    let expected = capsule_aead_key_kdf_reference(&fixture_secret(), &fixture_context());
    let (assignment, derived) = constrain_claimed_key_from_constrained_context(
        fixture_secret(),
        fixture_context(),
        expected,
    );
    assignment.validate_circuit();
    assert_eq!(decode_circuit_bytes(&assignment, &derived), expected);
}

#[test]
#[ignore = "candidate-backend qualification: bit-level Keccak-f[1600] capsule KDF leaf"]
fn generic_kdf_leaf_rejects_a_changed_constrained_context() {
    let expected = capsule_aead_key_kdf_reference(&fixture_secret(), &fixture_context());
    let mut changed_context = fixture_context();
    changed_context[17] ^= 1;
    let (assignment, _) =
        constrain_claimed_key_from_constrained_context(fixture_secret(), changed_context, expected);
    assert!(!assignment.is_circuit_valid());
}

#[test]
#[ignore = "candidate-backend qualification: bit-level Keccak-f[1600] capsule KDF leaf"]
fn generic_kdf_leaf_rejects_a_changed_constrained_shared_secret() {
    let expected = capsule_aead_key_kdf_reference(&fixture_secret(), &fixture_context());
    let mut changed_secret = fixture_secret();
    changed_secret[13] ^= 1;
    let (assignment, _) =
        constrain_claimed_key_from_constrained_context(changed_secret, fixture_context(), expected);
    assert!(!assignment.is_circuit_valid());
}
