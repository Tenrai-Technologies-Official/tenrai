use circuit_common::N_RESERVED;
use circuits::{
    context::{Context, FinalizedContext},
    ivalue::{NoValue, qm31_from_u32s},
    ops::guess,
};
use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use stwo::core::fields::qm31::QM31;

use super::*;
use crate::{
    cost_trace::GateCounts, hash::sha384::private_bytes,
    mlkem768::hash_frontend::keccak_f1600_scalar_bit_reference,
};

fn host_prf2(
    coins: &[u8; ML_KEM768_KPKE_COINS_BYTES],
    nonce: u8,
) -> [u8; ML_KEM768_CBD2_PRF_BYTES] {
    let mut hasher = Shake256::default();
    hasher.update(coins);
    hasher.update(&[nonce]);
    let mut output = [0_u8; ML_KEM768_CBD2_PRF_BYTES];
    hasher.finalize_xof().read(&mut output);
    output
}

fn decode_circuit_bytes(
    context: &circuits::context::FinalizedContext<QM31>,
    bytes: &[Byte],
) -> Vec<u8> {
    bytes
        .iter()
        .map(|byte| {
            byte.iter().fold(0_u8, |value, bit| {
                let [bit, a, b, c] = context.get(*bit).to_m31_array().map(|value| value.0);
                assert_eq!([a, b, c], [0; 3]);
                assert!(bit <= 1);
                (value << 1) | bit as u8
            })
        })
        .collect()
}

fn fixture_coins(salt: u8) -> [u8; ML_KEM768_KPKE_COINS_BYTES] {
    std::array::from_fn(|index| (index as u8).wrapping_mul(37).wrapping_add(salt))
}

fn ordered_outputs(
    output: ConstrainedMlKem768KpkeEncryptionPrf2Outputs,
) -> [ConstrainedMlKem768Prf2Output; ML_KEM768_KPKE_ENCRYPTION_NOISE_PRFS] {
    [
        output.y[0],
        output.y[1],
        output.y[2],
        output.e1[0],
        output.e1[1],
        output.e1[2],
        output.e2,
    ]
}

fn packed_fixture<Value: IValue>(
    salt: u8,
) -> (
    FinalizedContext<Value>,
    [ConstrainedMlKem768Prf2Output; ML_KEM768_KPKE_ENCRYPTION_NOISE_PRFS],
    [Byte; ML_KEM768_KPKE_COINS_BYTES],
) {
    let mut context = Context::<Value>::new(0);
    let coins = private_bytes(&mut context, &fixture_coins(salt))
        .try_into()
        .expect("coins width");
    let outputs = ordered_outputs(constrain_mlkem768_kpke_encryption_prf2_outputs(
        &mut context,
        &coins,
    ));
    (context.finalize(false), outputs, coins)
}

#[test]
fn packed_prf2_matches_all_seven_native_nonces_and_reduces_qm31_rows() {
    let coins = fixture_coins(0x39);
    let mut scalar = Context::<NoValue>::new(0);
    let scalar_coins: [Byte; ML_KEM768_KPKE_COINS_BYTES] = private_bytes(&mut scalar, &coins)
        .try_into()
        .expect("coins width");
    let before = GateCounts::capture(&scalar);
    for nonce in 0..7 {
        let nonce = constant_byte(&mut scalar, nonce);
        require_boolean_bytes(&mut scalar, &scalar_coins);
        require_boolean_bytes(&mut scalar, &[nonce]);
        let block = prf2_rate_block(&mut scalar, &scalar_coins, nonce);
        let mut state = absorb_single_rate_block(&mut scalar, &block);
        keccak_f1600_scalar_bit_reference(&mut scalar, &mut state);
    }
    let scalar_bit_cost = GateCounts::capture(&scalar).checked_delta_from(before);
    drop(scalar);
    let mut scalar = Context::<NoValue>::new(0);
    let scalar_coins = private_bytes(&mut scalar, &coins)
        .try_into()
        .expect("coins width");
    let before = GateCounts::capture(&scalar);
    for nonce in 0..7 {
        let nonce = constant_byte(&mut scalar, nonce);
        let _ = constrain_mlkem768_prf2_from_coins_and_nonce(&mut scalar, &scalar_coins, nonce);
    }
    let native_scalar_cost = GateCounts::capture(&scalar).checked_delta_from(before);
    drop(scalar);
    let mut context = Context::<QM31>::new(0);
    let coin_wires = private_bytes(&mut context, &coins)
        .try_into()
        .expect("coins width");
    let before = GateCounts::capture(&context);
    let outputs = ordered_outputs(constrain_mlkem768_kpke_encryption_prf2_outputs(
        &mut context,
        &coin_wires,
    ));
    let packed_cost = GateCounts::capture(&context).checked_delta_from(before);
    let context = context.finalize(false);
    assert!(context.is_circuit_valid());
    for (nonce, output) in outputs.iter().enumerate() {
        assert_eq!(
            decode_circuit_bytes(&context, &[output.nonce]),
            [nonce as u8]
        );
        assert_eq!(
            decode_circuit_bytes(&context, &output.bytes),
            host_prf2(&coins, nonce as u8)
        );
    }
    for wire in [
        coin_wires[31][0],
        outputs[0].bytes[0][0],
        outputs[6].bytes[127][7],
        outputs[6].nonce[7],
    ] {
        let mut altered = context.values().clone();
        altered[wire.idx] += QM31::from(1u32);
        assert!(context.circuit().check(&altered).is_err());
    }
    eprintln!(
        "TSP2_PRF2_PACKING_JSON {}",
        serde_json::json!({
            "schema": "tsp2-prf2-four-coordinate-keccak-cost-v1",
            "nonce_count": 7,
            "previous_scalar_bit_permutations": 7,
            "native_scalar_permutations": 7,
            "packed_coordinate_permutations": 2,
            "previous_scalar_bit_same_relation_cost": scalar_bit_cost,
            "native_scalar_same_relation_cost": native_scalar_cost,
            "four_coordinate_same_relation_cost": packed_cost,
            "packed_finalized_qm31_rows": context.circuit().n_qm31_ops_rows(),
        })
    );
    assert!(packed_cost.qm31_ops_rows * 2 < scalar_bit_cost.qm31_ops_rows);
}

#[test]
fn packed_prf2_topology_is_independent_of_coin_witnesses() {
    let (template, _, _) = packed_fixture::<NoValue>(0);
    for salt in [0x39, 0xa7] {
        let (context, _, _) = packed_fixture::<QM31>(salt);
        assert!(context.is_circuit_valid());
        assert_eq!(template.circuit(), context.circuit());
    }
}

#[test]
fn packed_prf2_rejects_non_boolean_or_non_scalar_coin_bits() {
    for value in [QM31::from(2u32), qm31_from_u32s(0, 1, 0, 0)] {
        let mut context = Context::<QM31>::new(0);
        let mut coins: [Byte; ML_KEM768_KPKE_COINS_BYTES] =
            private_bytes(&mut context, &fixture_coins(0x39))
                .try_into()
                .expect("coins width");
        coins[9][0] = guess(&mut context, value);
        let _ = constrain_mlkem768_kpke_encryption_prf2_outputs(&mut context, &coins);
        assert!(!context.finalize(false).is_circuit_valid());
    }
}

#[test]
fn kpke_encrypt_noise_nonce_schedule_is_exact_and_contiguous() {
    assert_eq!(
        mlkem768_kpke_encryption_noise_nonce_schedule(),
        MlKem768KpkeEncryptionNoiseNonceSchedule {
            y: [0, 1, 2],
            e1: [3, 4, 5],
            e2: 6,
        }
    );
}

#[test]
fn host_prf2_binds_the_nonce_byte_after_all_coins_bytes() {
    let coins = std::array::from_fn(|index| (0x91_u8).wrapping_add(index as u8));
    assert_ne!(host_prf2(&coins, 4), host_prf2(&coins, 5));
    let mut changed_coins = coins;
    changed_coins[31] ^= 1;
    assert_ne!(host_prf2(&coins, 4), host_prf2(&changed_coins, 4));
}

#[test]
#[ignore = "candidate-backend qualification: ML-KEM-768 PRF2 SHAKE256 circuit"]
fn prf2_circuit_matches_the_fixed_shake256_reference() {
    let coins = std::array::from_fn(|index| (0x24_u8).wrapping_add((index as u8).wrapping_mul(11)));
    let expected = host_prf2(&coins, 6);
    let mut context = Context::<QM31>::new(N_RESERVED);
    let coins: [Byte; ML_KEM768_KPKE_COINS_BYTES] = private_bytes(&mut context, &coins)
        .try_into()
        .expect("the ML-KEM-768 coins width is fixed");
    let nonce = constant_byte(&mut context, 6);
    let output = constrain_mlkem768_prf2_from_coins_and_nonce(&mut context, &coins, nonce);
    let zero = context.zero();
    context.set_outputs(&[zero; N_RESERVED]);
    let assignment = context.finalize(false);
    let decoded = decode_circuit_bytes(&assignment, &output.bytes);
    assert_eq!(decoded, expected);
}
