use super::*;
use crate::{
    capsule::witness::TSP2_CAPSULE_KEM_CIPHERTEXT_BYTES,
    hash::sha384::{Byte, private_bytes},
    mlkem768::ciphertext_decode::constrain_mlkem768_ciphertext_byte_decode,
    mlkem768::hash_frontend::{
        ML_KEM768_ENCAPSULATION_SEED_BYTES, ML_KEM768_PUBLIC_KEY_BYTES,
        constrain_mlkem768_encapsulation_hash_frontend,
    },
    mlkem768::kpke_noise::constrain_mlkem768_kpke_encryption_noise,
    mlkem768::matrix_expand::constrain_mlkem768_matrix_transpose,
    mlkem768::message_poly::constrain_mlkem768_message_polynomial,
    mlkem768::ntt::{Coefficient, Residue},
    mlkem768::public_key::constrain_mlkem768_canonical_public_key,
};
use circuit_common::N_RESERVED;
use stwo::core::fields::qm31::QM31;

fn coefficient_domain_constant(context: &mut Context<QM31>, value: u16) -> Polynomial {
    let zero = Residue::constant(context, 0);
    let mut result = [zero; ML_KEM768_N];
    result[0] = Residue::constant(context, i64::from(value));
    result
}

fn ntt_domain_constant(context: &mut Context<QM31>, value: u16) -> ScalarPolynomial {
    let zero = Coefficient::constant(context, 0);
    let value = Coefficient::constant(context, value);
    std::array::from_fn(|index| if index % 2 == 0 { value } else { zero })
}

fn compressed(value: u16, bits: usize) -> u16 {
    let scaled = u32::from(value) << bits;
    (((scaled + 3329 / 2) / 3329) % (1 << bits)) as u16
}

fn fixture(alter_ciphertext: bool) -> bool {
    let mut context = Context::<QM31>::new(N_RESERVED);
    let matrix = std::array::from_fn(|row| {
        std::array::from_fn(|column| {
            ntt_domain_constant(&mut context, (1 + row * 3 + column) as u16)
        })
    });
    let public_key = std::array::from_fn(|i| ntt_domain_constant(&mut context, [2, 7, 11][i]));
    let y = std::array::from_fn(|i| coefficient_domain_constant(&mut context, i as u16 + 1));
    let e1 = std::array::from_fn(|i| coefficient_domain_constant(&mut context, i as u16 + 1));
    let e2 = coefficient_domain_constant(&mut context, 5);
    let message = coefficient_domain_constant(&mut context, 1665);
    let calculated = derive_algebra(&mut context, &matrix, &public_key, &y, &e1, e2, message);

    let zero = context.zero();
    let one = context.one();
    let mut ciphertext = ConstrainedMlKem768CiphertextByteDecode {
        u: [[[zero; 10]; ML_KEM768_N]; ML_KEM768_K],
        v: [[zero; 4]; ML_KEM768_N],
    };
    for (row, value) in [15, 34, 53].into_iter().enumerate() {
        let expected = compressed(value, 10);
        for bit in 0..10 {
            if (expected >> bit) & 1 == 1 {
                ciphertext.u[row][0][bit] = one;
            }
        }
    }
    let expected_v = compressed(1719, 4);
    for bit in 0..4 {
        if (expected_v >> bit) & 1 == 1 {
            ciphertext.v[0][bit] = one;
        }
    }
    if alter_ciphertext {
        ciphertext.u[1][0][0] = if compressed(34, 10) & 1 == 0 {
            one
        } else {
            zero
        };
    }
    bind_ciphertext(&mut context, &calculated, &ciphertext);
    context.set_outputs(&[zero; N_RESERVED]);
    context.finalize(false).is_circuit_valid()
}

#[test]
fn asymmetric_matrix_and_ciphertext_match() {
    assert!(fixture(false));
}

#[test]
fn altered_ciphertext_is_rejected() {
    assert!(!fixture(true));
}

fn libcrux_encapsulation_matches(tamper_ciphertext: bool, tamper_seed: bool) -> bool {
    libcrux_encapsulation_matches_with(
        [7; libcrux_ml_kem::KEY_GENERATION_SEED_SIZE],
        [0xa7; 32],
        tamper_ciphertext,
        tamper_seed,
    )
}

fn libcrux_encapsulation_matches_with(
    key_seed: [u8; libcrux_ml_kem::KEY_GENERATION_SEED_SIZE],
    encapsulation_seed: [u8; ML_KEM768_ENCAPSULATION_SEED_BYTES],
    tamper_ciphertext: bool,
    tamper_seed: bool,
) -> bool {
    use libcrux_ml_kem::mlkem768;
    let key_pair = mlkem768::generate_key_pair(key_seed);
    let public_key_bytes = *key_pair.pk();
    let (_, public_key) = key_pair.into_parts();
    let (ciphertext, _) = mlkem768::encapsulate(&public_key, encapsulation_seed);
    let mut raw_ciphertext: [u8; TSP2_CAPSULE_KEM_CIPHERTEXT_BYTES] = ciphertext.into();
    if tamper_ciphertext {
        raw_ciphertext[513] ^= 1;
    }
    let mut constrained_seed = encapsulation_seed;
    if tamper_seed {
        // Keep the Libcrux ciphertext fixed.
        // Change the sender seed used by both G and K-PKE.
        // The relation must reject the mismatch.
        constrained_seed[17] ^= 1;
    }

    let mut context = Context::<QM31>::new(N_RESERVED);
    let pk_wires: [Byte; ML_KEM768_PUBLIC_KEY_BYTES] =
        private_bytes(&mut context, &public_key_bytes)
            .try_into()
            .unwrap();
    let m_wires: [Byte; ML_KEM768_ENCAPSULATION_SEED_BYTES] =
        private_bytes(&mut context, &constrained_seed)
            .try_into()
            .unwrap();
    let ct_wires: [Byte; TSP2_CAPSULE_KEM_CIPHERTEXT_BYTES] =
        private_bytes(&mut context, &raw_ciphertext)
            .try_into()
            .unwrap();
    let key = constrain_mlkem768_canonical_public_key(&mut context, &pk_wires);
    let hashes = constrain_mlkem768_encapsulation_hash_frontend(&mut context, &pk_wires, &m_wires);
    let noise = constrain_mlkem768_kpke_encryption_noise(&mut context, &hashes.coins);
    let message = constrain_mlkem768_message_polynomial(&mut context, &m_wires);
    let matrix = constrain_mlkem768_matrix_transpose(&mut context, &key.rho);
    let decoded = constrain_mlkem768_ciphertext_byte_decode(&mut context, &ct_wires);
    constrain_mlkem768_kpke_algebra(&mut context, &matrix, &key, &noise, &message, &decoded);
    let zero = context.zero();
    context.set_outputs(&[zero; N_RESERVED]);
    context.finalize(false).is_circuit_valid()
}

#[test]
fn full_kpke_matches_libcrux_encapsulation() {
    assert!(libcrux_encapsulation_matches(false, false));
}

#[test]
fn full_kpke_rejects_changed_libcrux_ciphertext() {
    assert!(!libcrux_encapsulation_matches(true, false));
}

#[test]
fn full_kpke_rejects_changed_libcrux_encapsulation_seed() {
    assert!(!libcrux_encapsulation_matches(false, true));
}

/// Independent FIPS 203 encapsulations of libcrux for several keys and seeds, each also refused
/// with one changed ciphertext byte.
#[test]
fn full_kpke_matches_libcrux_for_several_keys_and_seeds() {
    let mut state = 0x5eed_0009_u64;
    let mut next = || {
        state = state
            .wrapping_mul(0x9e37_79b9_7f4a_7c15)
            .wrapping_add(0x6a09_e667);
        (state >> 33) as u8
    };
    for _ in 0..6 {
        let key_seed = std::array::from_fn(|_| next());
        let encapsulation_seed = std::array::from_fn(|_| next());
        assert!(libcrux_encapsulation_matches_with(
            key_seed,
            encapsulation_seed,
            false,
            false
        ));
        assert!(!libcrux_encapsulation_matches_with(
            key_seed,
            encapsulation_seed,
            true,
            false
        ));
    }
}
