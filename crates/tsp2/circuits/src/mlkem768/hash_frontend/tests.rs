use circuit_common::N_RESERVED;
use circuits::{
    context::{Context, FinalizedContext},
    ivalue::{IValue, NoValue},
    ops::eq,
};
use sha3::{Sha3_256, Sha3_512, digest::Digest};
use stwo::core::fields::qm31::QM31;

use super::*;
use crate::{cost_trace::GateCounts, hash::sha384::private_bytes};

fn permutation_input<Value: IValue>(context: &mut Context<Value>, words: [u64; 25]) -> [Lane; 25] {
    words.map(|word| {
        std::array::from_fn(|bit| {
            let value = guess(
                context,
                Value::from_qm31(QM31::from(((word >> bit) & 1) as u32)),
            );
            context.require_boolean_once(value);
            value
        })
    })
}

fn decode_permutation(context: &FinalizedContext<QM31>, state: [Lane; 25]) -> [u64; 25] {
    state.map(|lane| {
        lane.iter().enumerate().fold(0u64, |word, (bit, value)| {
            let [value, a, b, c] = context.get(*value).to_m31_array().map(|x| x.0);
            assert_eq!([a, b, c], [0; 3]);
            assert!(value <= 1);
            word | ((value as u64) << bit)
        })
    })
}

#[test]
fn native_scalar_keccak_matches_bit_reference_for_complete_nonuniform_states_and_cost() {
    for (case, words) in [
        [0; 25],
        [u64::MAX; 25],
        std::array::from_fn(|index| {
            (index as u64)
                .wrapping_mul(0x9e37_79b9_7f4a_7c15)
                .rotate_left(index as u32)
        }),
    ]
    .into_iter()
    .enumerate()
    {
        let mut previous = None;
        let mut old_rows = 0;
        for legacy in [true, false] {
            let mut context = Context::<QM31>::new(0);
            let mut state = permutation_input(&mut context, words);
            let before = GateCounts::capture(&context);
            if legacy {
                keccak_f1600_scalar_bit_reference(&mut context, &mut state);
            } else {
                keccak_f1600(&mut context, &mut state);
            }
            let raw = GateCounts::capture(&context).checked_delta_from(before);
            let context = context.finalize(false);
            context.circuit().check_yields();
            assert!(context.is_circuit_valid());
            let result = decode_permutation(&context, state);
            let rows = context.circuit().n_qm31_ops_rows();
            if legacy {
                previous = Some(result);
                old_rows = rows;
            } else {
                assert_eq!(result, previous.unwrap());
                assert!(rows * 2 < old_rows);
            }
            eprintln!(
                "TSP2_NATIVE_KECCAK_COST_JSON {}",
                serde_json::json!({
                    "schema": "tsp2-native-scalar-keccak-cost-v1", "case": case,
                    "scalar_bit_reference": legacy, "raw": raw,
                    "complete": GateCounts::capture(&context.context),
                    "complete_qm31_rows": rows,
                })
            );
        }
    }
}

fn native_permutation_fixture<Value: IValue>(
    salt: u64,
) -> (FinalizedContext<Value>, [Lane; 25], [Lane; 25]) {
    let mut context = Context::<Value>::new(0);
    let words = std::array::from_fn(|index| {
        (index as u64)
            .wrapping_mul(0xd134_2543_de82_ef95)
            .wrapping_add(salt)
    });
    let input = permutation_input(&mut context, words);
    let mut state = input;
    keccak_f1600(&mut context, &mut state);
    let context = context.finalize(false);
    context.circuit().check_yields();
    (context, input, state)
}

#[test]
fn native_scalar_keccak_is_witness_independent_and_rejects_tampering() {
    let (template, _, _) = native_permutation_fixture::<NoValue>(0);
    for salt in [0x39, 0xa7] {
        let (context, input, output) = native_permutation_fixture::<QM31>(salt);
        assert!(context.is_circuit_valid());
        assert_eq!(template.circuit(), context.circuit());
        for wire in [input[0][0], input[24][63], output[0][0], output[24][63]] {
            for extension in [false, true] {
                let mut altered = context.values().clone();
                altered[wire.idx] = if extension {
                    qm31_from_u32s(1, 1, 0, 0)
                } else {
                    QM31::from(1u32) - altered[wire.idx]
                };
                assert!(context.circuit().check(&altered).is_err());
            }
        }
    }
}

#[test]
fn native_scalar_keccak_rejects_nonboolean_or_extension_input_bits_without_panicking() {
    for invalid in [QM31::from(2u32), qm31_from_u32s(0, 1, 0, 0)] {
        let mut context = Context::<QM31>::new(0);
        let mut state = permutation_input(&mut context, [0; 25]);
        state[24][63] = guess(&mut context, invalid);
        keccak_f1600(&mut context, &mut state);
        let context = context.finalize(false);
        context.circuit().check_yields();
        assert!(!context.is_circuit_valid());
    }
}

#[test]
fn native_scalar_sha3_and_shake_match_rustcrypto_at_rate_boundaries() {
    use sha3::{
        Shake128, Shake256,
        digest::{ExtendableOutput, Update, XofReader},
    };
    fn decode(context: &FinalizedContext<QM31>, bytes: &[Byte]) -> Vec<u8> {
        bytes
            .iter()
            .map(|byte| {
                byte.iter().fold(0u8, |value, bit| {
                    let [bit, a, b, c] = context.get(*bit).to_m31_array().map(|x| x.0);
                    assert_eq!([a, b, c], [0; 3]);
                    assert!(bit <= 1);
                    (value << 1) | bit as u8
                })
            })
            .collect()
    }
    for length in [0, 1, 34, 71, 72, 73, 135, 136, 137, 167, 168, 169, 1184] {
        let message: Vec<_> = (0..length)
            .map(|index| (index as u8).wrapping_mul(37).wrapping_add(0x39))
            .collect();
        let mut context = Context::<QM31>::new(0);
        let input = private_bytes(&mut context, &message);
        let sha256 = sha3_fixed::<136, 32, QM31>(&mut context, &input);
        let sha512 = sha3_fixed::<72, 64, QM31>(&mut context, &input);
        let shake128 = keccak_fixed::<168, 64, QM31>(&mut context, &input, 0x1f);
        let shake256 = keccak_fixed::<136, 64, QM31>(&mut context, &input, 0x1f);
        let context = context.finalize(false);
        context.circuit().check_yields();
        assert!(context.is_circuit_valid());
        assert_eq!(
            decode(&context, &sha256),
            Sha3_256::digest(&message).to_vec()
        );
        assert_eq!(
            decode(&context, &sha512),
            Sha3_512::digest(&message).to_vec()
        );
        let mut hash = Shake128::default();
        Update::update(&mut hash, &message);
        let mut expected = [0u8; 64];
        hash.finalize_xof().read(&mut expected);
        assert_eq!(decode(&context, &shake128), expected);
        let mut hash = Shake256::default();
        Update::update(&mut hash, &message);
        hash.finalize_xof().read(&mut expected);
        assert_eq!(decode(&context, &shake256), expected);
    }
}

fn fixture_public_key() -> [u8; ML_KEM768_PUBLIC_KEY_BYTES] {
    std::array::from_fn(|index| (0x31_u8).wrapping_add((index as u8).wrapping_mul(29)))
}

fn fixture_seed() -> [u8; ML_KEM768_ENCAPSULATION_SEED_BYTES] {
    std::array::from_fn(|index| (0xa7_u8).wrapping_add((index as u8).wrapping_mul(17)))
}

fn host_frontend(
    public_key: &[u8; ML_KEM768_PUBLIC_KEY_BYTES],
    seed: &[u8; ML_KEM768_ENCAPSULATION_SEED_BYTES],
) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let mut public_key_hash = [0_u8; ML_KEM768_SHARED_SECRET_BYTES];
    public_key_hash.copy_from_slice(&Sha3_256::digest(public_key));
    let mut g_input = [0_u8; ML_KEM768_G_INPUT_BYTES];
    g_input[..ML_KEM768_ENCAPSULATION_SEED_BYTES].copy_from_slice(seed);
    g_input[ML_KEM768_ENCAPSULATION_SEED_BYTES..].copy_from_slice(&public_key_hash);
    let g = Sha3_512::digest(g_input);
    let mut shared_secret = [0_u8; ML_KEM768_SHARED_SECRET_BYTES];
    let mut coins = [0_u8; ML_KEM768_KPKE_COINS_BYTES];
    shared_secret.copy_from_slice(&g[..ML_KEM768_SHARED_SECRET_BYTES]);
    coins.copy_from_slice(&g[ML_KEM768_SHARED_SECRET_BYTES..]);
    (public_key_hash, shared_secret, coins)
}

#[test]
fn host_frontend_matches_the_fixed_fips_sha3_kat() {
    let (hpk, shared_secret, coins) = host_frontend(&fixture_public_key(), &fixture_seed());
    assert_eq!(
        hpk,
        [
            0x95, 0xd1, 0xf1, 0x1c, 0x31, 0xd5, 0x44, 0xab, 0x79, 0x1b, 0x68, 0xe5, 0x51, 0x4d,
            0x7e, 0xe8, 0xd1, 0xfc, 0xb1, 0x96, 0xeb, 0x4d, 0xeb, 0xa7, 0xcb, 0xe0, 0x2d, 0xf2,
            0xea, 0x50, 0x2e, 0x88,
        ]
    );
    assert_eq!(
        shared_secret,
        [
            0xf9, 0x03, 0x5b, 0x8d, 0x8e, 0xb0, 0xef, 0xae, 0x07, 0x4c, 0xf0, 0xc7, 0x52, 0xbc,
            0x7a, 0xb8, 0x70, 0xeb, 0xe4, 0xf8, 0x23, 0x46, 0x35, 0x1e, 0x2b, 0xcb, 0xcd, 0x1c,
            0x04, 0x40, 0xbd, 0xef,
        ]
    );
    assert_eq!(
        coins,
        [
            0xf8, 0xd4, 0x1f, 0x9d, 0x0f, 0xa2, 0x7b, 0x75, 0xfa, 0x99, 0x5c, 0x29, 0xdb, 0xb4,
            0xdd, 0x03, 0x01, 0xf4, 0xf9, 0xbc, 0x8a, 0x6a, 0x34, 0xef, 0x5b, 0xb4, 0x1f, 0x2f,
            0x39, 0xcd, 0xec, 0xcd,
        ]
    );
}

#[test]
fn fips_shared_secret_matches_libcrux_encapsulation_and_decapsulation() {
    use libcrux_ml_kem::mlkem768;
    let key_pair = mlkem768::generate_key_pair([7; libcrux_ml_kem::KEY_GENERATION_SEED_SIZE]);
    let public_bytes = *key_pair.pk();
    let (private_key, public_key) = key_pair.into_parts();
    let message = [0xa7; ML_KEM768_ENCAPSULATION_SEED_BYTES];
    let (ciphertext, libcrux_secret) = mlkem768::encapsulate(&public_key, message);
    let (_, derived_secret, _) = host_frontend(&public_bytes, &message);
    assert_eq!(derived_secret, libcrux_secret);
    assert_eq!(
        mlkem768::decapsulate(&private_key, &ciphertext),
        libcrux_secret
    );
}

fn constrain_claimed_frontend(
    public_key: [u8; ML_KEM768_PUBLIC_KEY_BYTES],
    seed: [u8; ML_KEM768_ENCAPSULATION_SEED_BYTES],
    claimed_hpk: [u8; ML_KEM768_SHARED_SECRET_BYTES],
    claimed_secret: [u8; ML_KEM768_SHARED_SECRET_BYTES],
    claimed_coins: [u8; ML_KEM768_KPKE_COINS_BYTES],
) -> FinalizedContext<QM31> {
    let mut context = Context::<QM31>::new(N_RESERVED);
    let public_key: [Byte; ML_KEM768_PUBLIC_KEY_BYTES] = private_bytes(&mut context, &public_key)
        .try_into()
        .expect("the ML-KEM public key has a fixed byte width");
    let seed: [Byte; ML_KEM768_ENCAPSULATION_SEED_BYTES] = private_bytes(&mut context, &seed)
        .try_into()
        .expect("the ML-KEM seed has a fixed byte width");
    let derived = constrain_mlkem768_encapsulation_hash_frontend(&mut context, &public_key, &seed);
    let claimed_hpk = private_array(&mut context, &claimed_hpk);
    let claimed_secret = private_array(&mut context, &claimed_secret);
    let claimed_coins = private_array(&mut context, &claimed_coins);
    require_equal_bytes(&mut context, &derived.public_key_hash, &claimed_hpk);
    require_equal_bytes(&mut context, &derived.shared_secret, &claimed_secret);
    require_equal_bytes(&mut context, &derived.coins, &claimed_coins);
    let zero = context.zero();
    context.set_outputs(&[zero; N_RESERVED]);
    context.finalize(false)
}

fn private_array<Value: IValue, const N: usize>(
    context: &mut Context<Value>,
    bytes: &[u8; N],
) -> [Byte; N] {
    private_bytes(context, bytes)
        .try_into()
        .expect("the fixed-width test witness has its declared length")
}

fn require_equal_bytes<Value: IValue>(context: &mut Context<Value>, left: &[Byte], right: &[Byte]) {
    assert_eq!(left.len(), right.len());
    for (left_byte, right_byte) in left.iter().zip(right) {
        for (left_bit, right_bit) in left_byte.iter().zip(right_byte) {
            eq(context, *left_bit, *right_bit);
        }
    }
}

// This checks the FIPS output wiring, not K-PKE correctness: the latter
// must still constrain the ciphertext against the authenticated key.
fn secret_wiring_matches(expected_secret: [u8; 32]) -> bool {
    let mut context = Context::<QM31>::new(N_RESERVED);
    let k: [Byte; 32] = private_array(&mut context, &[0x5a; 32]);
    let ciphertext: [Byte; TSP2_CAPSULE_KEM_CIPHERTEXT_BYTES] =
        private_array(&mut context, &[0xa7; TSP2_CAPSULE_KEM_CIPHERTEXT_BYTES]);
    let zero = context.zero();
    let hashes = ConstrainedMlKem768EncapsulationHashes {
        public_key_hash: [[zero; 8]; 32],
        shared_secret: k,
        coins: [[zero; 8]; 32],
    };
    let carried = carry_mlkem768_secret_and_ciphertext(&mut context, &hashes, &ciphertext);
    let expected = private_array(&mut context, &expected_secret);
    require_equal_bytes(&mut context, carried.shared_secret(), &expected);
    require_equal_bytes(&mut context, carried.ciphertext(), &ciphertext);
    context.set_outputs(&[zero; N_RESERVED]);
    context.finalize(false).is_circuit_valid()
}

#[test]
fn fips_shared_secret_is_first_half_of_g_without_extra_kdf() {
    assert!(secret_wiring_matches([0x5a; 32]));
    let mut altered = [0x5a; 32];
    altered[0] ^= 1;
    assert!(!secret_wiring_matches(altered));
}

#[test]
#[ignore = "candidate-backend qualification: ML-KEM-768 SHA3 front-end circuit"]
fn generic_frontend_matches_the_fixed_fips_sha3_kat() {
    let (hpk, shared_secret, coins) = host_frontend(&fixture_public_key(), &fixture_seed());
    let assignment = constrain_claimed_frontend(
        fixture_public_key(),
        fixture_seed(),
        hpk,
        shared_secret,
        coins,
    );
    assert!(assignment.is_circuit_valid());
}

#[test]
#[ignore = "candidate-backend qualification: ML-KEM-768 SHA3 front-end circuit"]
fn generic_frontend_matches_libcrux_shared_secret() {
    use libcrux_ml_kem::mlkem768;
    let key_pair = mlkem768::generate_key_pair([7; libcrux_ml_kem::KEY_GENERATION_SEED_SIZE]);
    let public_bytes = *key_pair.pk();
    let (_, public_key) = key_pair.into_parts();
    let message = [0xa7; ML_KEM768_ENCAPSULATION_SEED_BYTES];
    let (_, secret) = mlkem768::encapsulate(&public_key, message);
    let (hpk, _, coins) = host_frontend(&public_bytes, &message);
    let assignment = constrain_claimed_frontend(public_bytes, message, hpk, secret, coins);
    assert!(assignment.is_circuit_valid());
}

#[test]
#[ignore = "candidate-backend qualification: ML-KEM-768 SHA3 front-end circuit"]
fn generic_frontend_rejects_a_changed_public_key() {
    let (hpk, shared_secret, coins) = host_frontend(&fixture_public_key(), &fixture_seed());
    let mut changed_key = fixture_public_key();
    changed_key[537] ^= 1;
    let assignment =
        constrain_claimed_frontend(changed_key, fixture_seed(), hpk, shared_secret, coins);
    assert!(!assignment.is_circuit_valid());
}

#[test]
#[ignore = "candidate-backend qualification: ML-KEM-768 SHA3 front-end circuit"]
fn generic_frontend_rejects_a_changed_seed() {
    let (hpk, shared_secret, coins) = host_frontend(&fixture_public_key(), &fixture_seed());
    let mut changed_seed = fixture_seed();
    changed_seed[17] ^= 1;
    let assignment = constrain_claimed_frontend(
        fixture_public_key(),
        changed_seed,
        hpk,
        shared_secret,
        coins,
    );
    assert!(!assignment.is_circuit_valid());
}
