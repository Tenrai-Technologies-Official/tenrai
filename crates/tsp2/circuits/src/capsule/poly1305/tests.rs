use circuit_common::N_RESERVED;
use circuits::{context::Context, ivalue::NoValue};
use stwo::core::fields::{m31::M31, qm31::QM31};

use super::*;
use crate::hash::sha384::private_bytes;

fn fixture_key() -> [u8; POLY1305_ONE_TIME_KEY_BYTES] {
    std::array::from_fn(|index| (index as u8).wrapping_mul(19).wrapping_add(0x21))
}

fn fixture_aad() -> [u8; POLY1305_AAD_BYTES] {
    std::array::from_fn(|index| (index as u8).wrapping_mul(11).wrapping_add(0x44))
}

fn fixture_ciphertext() -> [u8; POLY1305_CIPHERTEXT_BYTES] {
    std::array::from_fn(|index| (index as u8).wrapping_mul(29).wrapping_add(0xa3))
}

#[test]
fn poly1305_matches_the_rfc8439_known_answer_vector() {
    let key = [
        0x85, 0xd6, 0xbe, 0x78, 0x57, 0x55, 0x6d, 0x33, 0x7f, 0x44, 0x52, 0xfe, 0x42, 0xd5, 0x06,
        0xa8, 0x01, 0x03, 0x80, 0x8a, 0xfb, 0x0d, 0xb2, 0xfd, 0x4a, 0xbf, 0xf6, 0xaf, 0x41, 0x49,
        0xf5, 0x1b,
    ];
    assert_eq!(
        poly1305_mac_reference(&key, b"Cryptographic Forum Research Group"),
        [
            0xa8, 0x06, 0x1d, 0xc1, 0x30, 0x51, 0x36, 0xc6, 0xc2, 0x2b, 0x8b, 0xaf, 0x0c, 0x01,
            0x27, 0xa9,
        ]
    );
}

#[test]
fn fixed_tag_matches_independent_poly1305_vector() {
    // Generate the vector independently with OpenSSL Poly1305.
    // The input is AAD, ciphertext and their byte lengths
    // encoded as little-endian u64s.
    let tag = poly1305_tag_reference(&fixture_key(), &fixture_aad(), &fixture_ciphertext());
    assert_eq!(
        tag,
        [
            0xa0, 0xfd, 0xbd, 0xbf, 0x59, 0x29, 0xa8, 0x54, 0x42, 0x35, 0xc7, 0x5f, 0x89, 0xf9,
            0xda, 0xf6,
        ]
    );
    assert_ne!(
        tag,
        [
            0x9b, 0xbe, 0x0d, 0xd1, 0x0e, 0xb8, 0xc1, 0x2f, 0xcf, 0xff, 0xc9, 0x98, 0xd0, 0x43,
            0x65, 0xb7,
        ]
    );
}

fn xchacha_library_fixture() -> (
    [u8; POLY1305_ONE_TIME_KEY_BYTES],
    [u8; POLY1305_AAD_BYTES],
    [u8; POLY1305_CIPHERTEXT_BYTES],
    [u8; POLY1305_TAG_BYTES],
) {
    use crate::capsule::xchacha20::{
        xchacha20_encrypt_reference, xchacha20_poly1305_one_time_key_reference,
    };
    use chacha20poly1305::{
        XChaCha20Poly1305, XNonce,
        aead::{Aead, KeyInit, Payload},
    };

    let key = fixture_key();
    let nonce = std::array::from_fn(|index| (index as u8).wrapping_mul(7).wrapping_add(0x53));
    let plaintext = std::array::from_fn(|index| (index as u8).wrapping_mul(13).wrapping_add(0x12));
    let aad = fixture_aad();
    let cipher = XChaCha20Poly1305::new((&key).into());
    let sealed = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &plaintext,
                aad: &aad,
            },
        )
        .expect("fixed XChaCha20-Poly1305 fixture");
    assert_eq!(sealed.len(), POLY1305_CIPHERTEXT_BYTES + POLY1305_TAG_BYTES);
    let ciphertext: [u8; POLY1305_CIPHERTEXT_BYTES] = sealed[..POLY1305_CIPHERTEXT_BYTES]
        .try_into()
        .expect("fixed ciphertext width");
    let tag: [u8; POLY1305_TAG_BYTES] = sealed[POLY1305_CIPHERTEXT_BYTES..]
        .try_into()
        .expect("fixed tag width");
    assert_eq!(
        ciphertext,
        xchacha20_encrypt_reference(&key, &nonce, &plaintext)
    );
    let one_time_key = xchacha20_poly1305_one_time_key_reference(&key, &nonce);
    (one_time_key, aad, ciphertext, tag)
}

#[test]
fn fixed_tag_matches_xchacha20_poly1305_library() {
    let (one_time_key, aad, ciphertext, expected) = xchacha_library_fixture();
    assert_eq!(
        poly1305_tag_reference(&one_time_key, &aad, &ciphertext),
        expected
    );
}

#[test]
fn fixed_reference_tag_binds_aad_and_ciphertext() {
    let key = fixture_key();
    let aad = fixture_aad();
    let ciphertext = fixture_ciphertext();
    let tag = poly1305_tag_reference(&key, &aad, &ciphertext);
    let mut changed_aad = aad;
    changed_aad[17] ^= 1;
    let mut changed_ciphertext = ciphertext;
    changed_ciphertext[181] ^= 1;
    assert_ne!(tag, poly1305_tag_reference(&key, &changed_aad, &ciphertext));
    assert_ne!(tag, poly1305_tag_reference(&key, &aad, &changed_ciphertext));
}

#[test]
fn r_clamping_masks_raw_counter_zero_bits() {
    let key = fixture_key();
    let aad = fixture_aad();
    let ciphertext = fixture_ciphertext();
    let tag = poly1305_tag_reference(&key, &aad, &ciphertext);

    let mut changed_only_discarded_bits = key;
    changed_only_discarded_bits[3] ^= 0xf0;
    changed_only_discarded_bits[4] ^= 0x03;
    changed_only_discarded_bits[7] ^= 0xf0;
    changed_only_discarded_bits[8] ^= 0x03;
    changed_only_discarded_bits[11] ^= 0xf0;
    changed_only_discarded_bits[12] ^= 0x03;
    changed_only_discarded_bits[15] ^= 0xf0;
    assert_eq!(
        tag,
        poly1305_tag_reference(&changed_only_discarded_bits, &aad, &ciphertext)
    );

    let mut changed_retained_bit = key;
    changed_retained_bit[0] ^= 1;
    assert_ne!(
        tag,
        poly1305_tag_reference(&changed_retained_bit, &aad, &ciphertext)
    );
}

fn constrained_assignment(
    key: [u8; POLY1305_ONE_TIME_KEY_BYTES],
    aad: [u8; POLY1305_AAD_BYTES],
    ciphertext: [u8; POLY1305_CIPHERTEXT_BYTES],
    tag: [u8; POLY1305_TAG_BYTES],
) -> circuits::context::FinalizedContext<QM31> {
    let mut context = Context::<QM31>::new(N_RESERVED);
    let key = private_bytes(&mut context, &key)
        .try_into()
        .expect("the one-time key has fixed width");
    let aad = private_bytes(&mut context, &aad)
        .try_into()
        .expect("the TSP-2 context has fixed width");
    let ciphertext = private_bytes(&mut context, &ciphertext)
        .try_into()
        .expect("the TSP-2 ciphertext has fixed width");
    let tag = private_bytes(&mut context, &tag)
        .try_into()
        .expect("the TSP-2 tag has fixed width");
    let _derived = constrain_poly1305_tag(&mut context, &key, &aad, &ciphertext, &tag);
    let zero = context.zero();
    context.set_outputs(&[zero; N_RESERVED]);
    context.finalize(false)
}

#[test]
fn limb_poly1305_complete_mac_matches_library_and_extreme_key_references() {
    let (key, aad, ciphertext, tag) = xchacha_library_fixture();
    assert!(constrained_assignment(key, aad, ciphertext, tag).is_circuit_valid());
    for (key, aad, ciphertext) in [
        (
            [0; POLY1305_ONE_TIME_KEY_BYTES],
            [0; POLY1305_AAD_BYTES],
            [0; POLY1305_CIPHERTEXT_BYTES],
        ),
        (
            [0xff; POLY1305_ONE_TIME_KEY_BYTES],
            [0xff; POLY1305_AAD_BYTES],
            [0xff; POLY1305_CIPHERTEXT_BYTES],
        ),
    ] {
        let tag = poly1305_tag_reference(&key, &aad, &ciphertext);
        assert!(constrained_assignment(key, aad, ciphertext, tag).is_circuit_valid());
    }
}

#[test]
fn generic_poly1305_leaf_matches_the_fixed_reference() {
    let key = fixture_key();
    // ChaCha20 block zero supplies the raw Poly1305 key.
    // Set bits that clamping must clear.
    // The test should succeed with those bits set.
    assert_ne!(key[3] & 0xf0, 0);
    assert_ne!(key[4] & 0x03, 0);
    let aad = fixture_aad();
    let ciphertext = fixture_ciphertext();
    let tag = poly1305_tag_reference(&key, &aad, &ciphertext);
    assert!(constrained_assignment(key, aad, ciphertext, tag).is_circuit_valid());
}

#[test]
fn generic_poly1305_leaf_matches_xchacha20_poly1305_library() {
    let (key, aad, ciphertext, tag) = xchacha_library_fixture();
    assert!(constrained_assignment(key, aad, ciphertext, tag).is_circuit_valid());
}

#[test]
fn generic_poly1305_leaf_rejects_a_changed_capsule_tag() {
    let key = fixture_key();
    let aad = fixture_aad();
    let ciphertext = fixture_ciphertext();
    let mut tag = poly1305_tag_reference(&key, &aad, &ciphertext);
    tag[7] ^= 1;
    assert!(!constrained_assignment(key, aad, ciphertext, tag).is_circuit_valid());
}

#[test]
fn generic_poly1305_leaf_rejects_a_changed_aad_or_ciphertext() {
    let key = fixture_key();
    let aad = fixture_aad();
    let ciphertext = fixture_ciphertext();
    let tag = poly1305_tag_reference(&key, &aad, &ciphertext);

    let mut changed_aad = aad;
    changed_aad[17] ^= 1;
    assert!(!constrained_assignment(key, changed_aad, ciphertext, tag).is_circuit_valid());

    let mut changed_ciphertext = ciphertext;
    changed_ciphertext[181] ^= 1;
    assert!(!constrained_assignment(key, aad, changed_ciphertext, tag).is_circuit_valid());
}

fn random_bytes<const N: usize>(state: &mut u64) -> [u8; N] {
    std::array::from_fn(|_| {
        *state = state
            .wrapping_mul(0x9e37_79b9_7f4a_7c15)
            .wrapping_add(0x2545_f491);
        (*state >> 40) as u8
    })
}

#[test]
fn the_circuit_agrees_with_the_reference_on_random_keys_and_messages() {
    let mut state = 0x5eed_0001;
    for _ in 0..24 {
        let key = random_bytes(&mut state);
        let aad = random_bytes(&mut state);
        let ciphertext = random_bytes(&mut state);
        let tag = poly1305_tag_reference(&key, &aad, &ciphertext);
        assert!(constrained_assignment(key, aad, ciphertext, tag).is_circuit_valid());
        let mut other = tag;
        other[(state % 16) as usize] ^= 1 << (state % 8);
        assert!(!constrained_assignment(key, aad, ciphertext, other).is_circuit_valid());
    }
}

#[test]
fn the_integer_division_matches_the_reference_at_its_boundaries() {
    let as_u128s = |limbs: &[u64; LIMBS]| {
        limbs
            .iter()
            .rev()
            .fold((0_u128, 0_u128), |(high, low), &limb| {
                (
                    (high << LIMB_BITS) | (low >> (128 - LIMB_BITS)),
                    (low << LIMB_BITS) | u128::from(limb),
                )
            })
    };
    // Every remainder near the modulus, from a product of one limb.
    let mut below = vec![LIMB_MASK; LIMBS];
    below[0] = LIMB_MASK - 5;
    let (quotient, remainder) = divide(below.clone());
    assert_eq!(quotient, [0; LIMBS]);
    assert_eq!(remainder[..], below[..], "p - 1 is canonical");
    let mut modulus = vec![LIMB_MASK; LIMBS];
    modulus[0] = LIMB_MASK - 4;
    let (quotient, remainder) = divide(modulus);
    assert_eq!(
        (as_u128s(&quotient).1, as_u128s(&remainder).1),
        (1, 0),
        "p leaves nothing"
    );
    let (quotient, remainder) = divide(vec![LIMB_MASK; LIMBS]);
    assert_eq!(
        (as_u128s(&quotient).1, as_u128s(&remainder).1),
        (1, 4),
        "2^130 - 1 is p + 4"
    );
    let mut power = vec![0; LIMBS + 1];
    power[LIMBS] = 1;
    let (quotient, remainder) = divide(power);
    assert_eq!(
        (as_u128s(&quotient).1, as_u128s(&remainder).1),
        (1, 5),
        "2^130 is p + 5"
    );
}

fn private_limbs(context: &mut Context<QM31>, value: &[u32; LIMBS]) -> Limbs {
    value.map(|limb| private_limb(context, QM31::from(limb)))
}

fn accepted(mut context: Context<QM31>) -> bool {
    let zero = context.zero();
    context.set_outputs(&[zero; N_RESERVED]);
    context.finalize(false).is_circuit_valid()
}

#[test]
fn only_a_canonical_final_accumulator_passes() {
    let mask = LIMB_MASK as u32;
    let accepts = |low: u32, rest: u32| {
        let mut context = Context::<QM31>::new(N_RESERVED);
        let mut value = [rest; LIMBS];
        value[0] = low;
        let limbs = private_limbs(&mut context, &value);
        require_below_modulus(&mut context, &limbs);
        accepted(context)
    };
    assert!(accepts(0, 0));
    assert!(accepts(mask - 5, mask), "p - 1");
    assert!(!accepts(mask - 4, mask), "p");
    assert!(!accepts(mask, mask), "2^130 - 1");
}

#[test]
fn a_step_binds_each_of_its_private_values() {
    let build = || {
        let mut context = Context::<QM31>::new(N_RESERVED);
        let mut state = 0x5eed_0002;
        let bytes: [u8; 33] = random_bytes(&mut state);
        let sum = private_limbs(
            &mut context,
            &std::array::from_fn(|limb| u32::from(bytes[limb]) << 5),
        );
        let right = private_limbs(
            &mut context,
            &std::array::from_fn(|limb| u32::from(bytes[limb + 10]) << 4),
        );
        let before = context.values().len();
        let _ = multiply_modulo(&mut context, &sum, &right);
        let after = context.values().len();
        let zero = context.zero();
        context.set_outputs(&[zero; N_RESERVED]);
        (context.finalize(false), before, after)
    };
    let (finalized, before, after) = build();
    assert!(finalized.is_circuit_valid());
    for var in before..after {
        for change in [1_u32, 8192, 65536] {
            let mut changed = finalized.values().clone();
            changed[var] += QM31::from(M31::from(change));
            assert!(
                finalized.circuit().check(&changed).is_err(),
                "variable {var} changed by {change}"
            );
        }
    }
}

#[test]
fn a_carry_cannot_reach_the_field_size() {
    // Total = 0 with a remainder and carry that add up to the field size.
    let accepts = |high: u32, low: u32, output: u32| {
        let mut context = Context::<QM31>::new(N_RESERVED);
        let total = context.zero();
        let output = private_limb(&mut context, QM31::from(output));
        let radix = constant(&mut context, 1 << LIMB_BITS);
        let word = constant(&mut context, 1 << 16);
        let room = constant(&mut context, (1 << 16) - CARRY_HIGH_LIMIT as u32);
        let low = private_limb(&mut context, QM31::from(low));
        let high = private_limb(&mut context, QM31::from(high));
        let shifted_high = eval!(&mut context, (high) + (room));
        require_u16(&mut context, shifted_high);
        let carry = eval!(&mut context, (low) + ((high) * (word)));
        let rebuilt = eval!(&mut context, (output) + ((carry) * (radix)));
        eq(&mut context, total, rebuilt);
        accepted(context)
    };
    assert!(accepts(0, 0, 0));
    assert!(!accepts(3, 0xffff, 0x1fff), "2^31 - 1 is zero in the field");
}

#[test]
fn the_topology_does_not_depend_on_the_key_or_the_message() {
    let topology = {
        let mut context = Context::<NoValue>::new(N_RESERVED);
        let key = private_bytes(&mut context, &[0; 32])
            .try_into()
            .expect("key");
        let aad = private_bytes(&mut context, &[0; 48])
            .try_into()
            .expect("aad");
        let ciphertext = private_bytes(&mut context, &[0; 240])
            .try_into()
            .expect("ciphertext");
        let tag = private_bytes(&mut context, &[0; 16])
            .try_into()
            .expect("tag");
        let _ = constrain_poly1305_tag(&mut context, &key, &aad, &ciphertext, &tag);
        let zero = context.zero();
        context.set_outputs(&[zero; N_RESERVED]);
        context.finalize(false)
    };
    let mut state = 0x5eed_0003;
    for _ in 0..3 {
        let key = random_bytes(&mut state);
        let aad = random_bytes(&mut state);
        let ciphertext = random_bytes(&mut state);
        let tag = poly1305_tag_reference(&key, &aad, &ciphertext);
        let assignment = constrained_assignment(key, aad, ciphertext, tag);
        assert!(
            topology.circuit() == assignment.circuit(),
            "the topology depends on the witness"
        );
    }
}
