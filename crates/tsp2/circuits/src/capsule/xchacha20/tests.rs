use crate::cost_trace::GateCounts;
use circuit_common::N_RESERVED;
use circuits::{
    context::{Context, FinalizedContext},
    ivalue::NoValue,
};
use stwo::core::fields::qm31::QM31;

use super::*;

fn finish_checked<Value: IValue>(context: Context<Value>) -> FinalizedContext<Value> {
    let context = context.finalize(false);
    context.circuit().check_yields();
    context
}

fn fixture_key() -> [u8; XCHACHA20_KEY_BYTES] {
    std::array::from_fn(|index| u8::try_from(index).expect("the fixture index fits u8"))
}

fn fixture_nonce() -> [u8; XCHACHA20_NONCE_BYTES] {
    std::array::from_fn(|index| {
        0x80_u8.wrapping_add(u8::try_from(index).expect("the fixture index fits u8"))
    })
}

fn fixture_plaintext() -> [u8; XCHACHA20_PLAINTEXT_BYTES] {
    std::array::from_fn(|index| {
        (u8::try_from(index)
            .expect("the fixture index fits u8")
            .wrapping_mul(37))
            ^ 0xa5
    })
}

#[test]
fn hchacha20_matches_the_draft_known_answer_vector() {
    let key = std::array::from_fn(|index| u8::try_from(index).expect("the key index fits u8"));
    let nonce = [
        0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00, 0x31, 0x41, 0x59,
        0x27,
    ];
    assert_eq!(
        hchacha20_reference(&key, &nonce),
        [
            0x82, 0x41, 0x3b, 0x42, 0x27, 0xb2, 0x7b, 0xfe, 0xd3, 0x0e, 0x42, 0x50, 0x8a, 0x87,
            0x7d, 0x73, 0xa0, 0xf9, 0xe4, 0xd5, 0x8a, 0x74, 0xa8, 0x53, 0xc1, 0x2e, 0xc4, 0x13,
            0x26, 0xd3, 0xec, 0xdc,
        ]
    );
}

#[test]
fn chacha20_block_matches_rfc8439_known_answer_vector() {
    let key = std::array::from_fn(|index| u8::try_from(index).expect("the key index fits u8"));
    let nonce = [
        0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00,
    ];
    assert_eq!(
        chacha20_block_reference(&key, 1, &nonce),
        [
            0x10, 0xf1, 0xe7, 0xe4, 0xd1, 0x3b, 0x59, 0x15, 0x50, 0x0f, 0xdd, 0x1f, 0xa3, 0x20,
            0x71, 0xc4, 0xc7, 0xd1, 0xf4, 0xc7, 0x33, 0xc0, 0x68, 0x03, 0x04, 0x22, 0xaa, 0x9a,
            0xc3, 0xd4, 0x6c, 0x4e, 0xd2, 0x82, 0x64, 0x46, 0x07, 0x9f, 0xaa, 0x09, 0x14, 0xc2,
            0xd7, 0x05, 0xd9, 0x8b, 0x02, 0xa2, 0xb5, 0x12, 0x9c, 0xd1, 0xde, 0x16, 0x4e, 0xb9,
            0xcb, 0xd0, 0x83, 0xe8, 0xa2, 0x50, 0x3c, 0x4e,
        ]
    );
}

fn decode(context: &FinalizedContext<QM31>, bytes: &[Byte]) -> Vec<u8> {
    bytes
        .iter()
        .map(|byte| {
            byte.iter().fold(0u8, |value, bit| {
                let [bit, a, b, c] = context.get(*bit).to_m31_array().map(|value| value.0);
                assert_eq!([a, b, c], [0; 3]);
                assert!(bit <= 1);
                (value << 1) | bit as u8
            })
        })
        .collect()
}

#[test]
fn limb_chacha20_and_hchacha20_match_rfc_and_native_block_vectors() {
    let key = fixture_key();
    let h_nonce = [
        0, 0, 0, 9, 0, 0, 0, 0x4a, 0, 0, 0, 0, 0x31, 0x41, 0x59, 0x27,
    ];
    let nonce = [0, 0, 0, 9, 0, 0, 0, 0x4a, 0, 0, 0, 0];
    let mut context = Context::<QM31>::new(0);
    let key_wires = private_bytes(&mut context, &key).try_into().expect("key");
    let h_nonce_wires = private_bytes(&mut context, &h_nonce)
        .try_into()
        .expect("HChaCha nonce");
    let nonce_wires = private_bytes(&mut context, &nonce)
        .try_into()
        .expect("nonce");
    let h_output = hchacha20(&mut context, &key_wires, &h_nonce_wires);
    let outputs = [0, 1, u32::MAX]
        .map(|counter| chacha20_block(&mut context, &key_wires, counter, &nonce_wires));
    let context = finish_checked(context);
    assert!(context.is_circuit_valid());
    assert_eq!(
        decode(&context, &h_output),
        hchacha20_reference(&key, &h_nonce)
    );
    for (output, counter) in outputs.iter().zip([0, 1, u32::MAX]) {
        assert_eq!(
            decode(&context, output),
            chacha20_block_reference(&key, counter, &nonce)
        );
    }
}

fn stream_fixture<Value: IValue, Words: ChachaWords<Value>>(
    salt: u8,
) -> (
    FinalizedContext<Value>,
    ConstrainedXChaCha20Stream,
    GateCounts,
) {
    let key = fixture_key().map(|value| value.wrapping_add(salt));
    let nonce = fixture_nonce().map(|value| value ^ salt);
    let plaintext = fixture_plaintext().map(|value| value.wrapping_add(salt));
    let ciphertext = xchacha20_encrypt_reference(&key, &nonce, &plaintext);
    let mut context = Context::<Value>::new(0);
    let key = private_bytes(&mut context, &key).try_into().expect("key");
    let nonce = private_bytes(&mut context, &nonce)
        .try_into()
        .expect("nonce");
    let plaintext = private_bytes(&mut context, &plaintext)
        .try_into()
        .expect("plaintext");
    let ciphertext = private_bytes(&mut context, &ciphertext)
        .try_into()
        .expect("ciphertext");
    let before = GateCounts::capture(&context);
    let stream = constrain_xchacha20_with_words::<Value, Words>(
        &mut context,
        &key,
        &nonce,
        &plaintext,
        &ciphertext,
    );
    let cost = GateCounts::capture(&context).checked_delta_from(before);
    (finish_checked(context), stream, cost)
}

#[test]
fn limb_xchacha20_full_stream_matches_native_aead_and_reduces_bit_reference_cost() {
    use chacha20poly1305::{
        XChaCha20Poly1305, XNonce,
        aead::{AeadInPlace, KeyInit},
    };
    let (reference, _, reference_cost) = stream_fixture::<NoValue, BitWords>(0);
    let reference_rows = reference.circuit().n_qm31_ops_rows();
    drop(reference);
    let (context, stream, limb_cost) = stream_fixture::<QM31, LimbWords>(0);
    assert!(context.is_circuit_valid());
    let key = fixture_key();
    let nonce = fixture_nonce();
    let mut native = fixture_plaintext().to_vec();
    let cipher = XChaCha20Poly1305::new((&key).into());
    cipher
        .encrypt_in_place_detached(XNonce::from_slice(&nonce), b"", &mut native)
        .expect("native AEAD");
    assert_eq!(decode(&context, &stream.ciphertext), native);
    assert_eq!(
        decode(&context, &stream.poly1305_one_time_key),
        xchacha20_poly1305_one_time_key_reference(&key, &nonce)
    );
    for wire in [
        stream.ciphertext[0][0],
        stream.ciphertext[239][7],
        stream.poly1305_one_time_key[31][7],
    ] {
        let mut altered = context.values().clone();
        altered[wire.idx] += QM31::from(1u32);
        assert!(context.circuit().check(&altered).is_err());
    }
    eprintln!(
        "TSP2_XCHACHA20_LIMB_COST_JSON {}",
        serde_json::json!({
            "schema": "tsp2-xchacha20-u16-limb-cost-v1",
            "hchacha_rounds": 20,
            "chacha_rounds_per_block": 20,
            "counter_zero_blocks": 1,
            "payload_blocks": 4,
            "bit_reference_cost": reference_cost,
            "limb_cost": limb_cost,
            "bit_reference_finalized_qm31_rows": reference_rows,
            "limb_finalized_qm31_rows": context.circuit().n_qm31_ops_rows(),
        })
    );
    assert!(context.circuit().n_qm31_ops_rows() * 2 < reference_rows);
}

#[test]
fn limb_xchacha20_topology_is_independent_of_witness_values() {
    use chacha20poly1305::{
        XChaCha20Poly1305, XNonce,
        aead::{AeadInPlace, KeyInit},
    };
    let (template, _, _) = stream_fixture::<NoValue, LimbWords>(0);
    for salt in [0x39, 0xa7] {
        let (context, stream, _) = stream_fixture::<QM31, LimbWords>(salt);
        assert!(context.is_circuit_valid());
        assert_eq!(template.circuit(), context.circuit());
        let key = fixture_key().map(|value| value.wrapping_add(salt));
        let nonce = fixture_nonce().map(|value| value ^ salt);
        let mut native = fixture_plaintext()
            .map(|value| value.wrapping_add(salt))
            .to_vec();
        let cipher = XChaCha20Poly1305::new((&key).into());
        cipher
            .encrypt_in_place_detached(XNonce::from_slice(&nonce), b"", &mut native)
            .expect("native AEAD");
        assert_eq!(decode(&context, &stream.ciphertext), native);
    }
}

fn decode_word(context: &FinalizedContext<QM31>, word: Word32) -> u32 {
    let limbs = word.limbs.map(|limb| {
        let [value, a, b, c] = context.get(limb).to_m31_array().map(|value| value.0);
        assert_eq!([a, b, c], [0; 3]);
        assert!(value <= LIMB_MASK);
        value
    });
    limbs[0] | (limbs[1] << 16)
}

fn private_word(context: &mut Context<QM31>, value: u32) -> Word32 {
    Word32 {
        limbs: [
            private_limb(context, value & LIMB_MASK),
            private_limb(context, value >> 16),
        ],
    }
}

#[test]
fn limb_chacha_word_operations_match_wrapping_u32_at_carry_and_rotation_boundaries() {
    let mut context = Context::<QM31>::new(0);
    let mut outputs = Vec::new();
    for left in [0u32, 1, 65535, 65536, 0x7fff_ffff, 0x8000_0000, u32::MAX] {
        for right in [0u32, 1, 65535, u32::MAX] {
            let a = private_word(&mut context, left);
            let b = private_word(&mut context, right);
            outputs.push((LimbWords::add(&mut context, a, b), left.wrapping_add(right)));
            outputs.push((LimbWords::xor(&mut context, a, b), left ^ right));
            for amount in [16, 12, 8, 7] {
                outputs.push((
                    LimbWords::rotate_left(&mut context, a, amount),
                    left.rotate_left(amount as u32),
                ));
            }
        }
    }
    let context = finish_checked(context);
    assert!(context.is_circuit_valid());
    for (output, expected) in outputs {
        assert_eq!(decode_word(&context, output), expected);
    }
}

#[test]
fn limb_chacha_rejects_forged_carry_split_and_extension_witnesses() {
    let mut context = Context::<QM31>::new(0);
    let left = private_word(&mut context, u32::MAX);
    let right = private_word(&mut context, 1);
    let witness = add_witness(&mut context, left, right);
    constrain_add(&mut context, left, right, &witness);
    let context = finish_checked(context);
    assert!(context.is_circuit_valid());
    for carry in witness.carries {
        let mut altered = context.values().clone();
        altered[carry.idx] = QM31::from(0u32);
        assert!(context.circuit().check(&altered).is_err());
    }
    for low_bits in [4, 8, 9, 15] {
        let mut context = Context::<QM31>::new(0);
        let input = private_limb(&mut context, LIMB_MASK);
        // Correct reconstruction with an oversized low part: only the
        // proved split bounds, rather than equality alone, rejects it.
        let low = private_limb(&mut context, (1 << (low_bits + 1)) - 1);
        let high = private_limb(&mut context, (LIMB_MASK >> low_bits) - 1);
        let _ = constrain_split(&mut context, input, low, high, low_bits);
        assert!(!finish_checked(context).is_circuit_valid());
    }
    let mut context = Context::<QM31>::new(0);
    let input = guess(&mut context, qm31_from_u32s(65535, 1, 0, 0));
    let _ = split_limb(&mut context, input, 8);
    assert!(!finish_checked(context).is_circuit_valid());
}

#[test]
fn limb_xchacha20_rejects_non_boolean_or_extension_key_bits_without_panicking() {
    for value in [QM31::from(2u32), qm31_from_u32s(0, 1, 0, 0)] {
        let mut context = Context::<QM31>::new(0);
        let mut key: [Byte; XCHACHA20_KEY_BYTES] = private_bytes(&mut context, &fixture_key())
            .try_into()
            .expect("key");
        let nonce = private_bytes(&mut context, &fixture_nonce())
            .try_into()
            .expect("nonce");
        let plaintext = private_bytes(&mut context, &fixture_plaintext())
            .try_into()
            .expect("plaintext");
        let ciphertext = private_bytes(
            &mut context,
            &xchacha20_encrypt_reference(&fixture_key(), &fixture_nonce(), &fixture_plaintext()),
        )
        .try_into()
        .expect("ciphertext");
        key[0][0] = guess(&mut context, value);
        let _ = constrain_xchacha20_note_opening_ciphertext(
            &mut context,
            &key,
            &nonce,
            &plaintext,
            &ciphertext,
        );
        assert!(!finish_checked(context).is_circuit_valid());
    }
}

#[test]
fn xchacha20_reference_is_a_fixed_width_xor_stream() {
    let key = fixture_key();
    let nonce = fixture_nonce();
    let plaintext = fixture_plaintext();
    let ciphertext = xchacha20_encrypt_reference(&key, &nonce, &plaintext);
    assert_ne!(ciphertext, plaintext);
    assert_eq!(
        xchacha20_encrypt_reference(&key, &nonce, &ciphertext),
        plaintext
    );
    let one_time_key = xchacha20_poly1305_one_time_key_reference(&key, &nonce);
    let mut hchacha_nonce = [0_u8; 16];
    hchacha_nonce.copy_from_slice(&nonce[..16]);
    let subkey = hchacha20_reference(&key, &hchacha_nonce);
    let mut ietf_nonce = [0_u8; CHACHA20_IETF_NONCE_BYTES];
    ietf_nonce[4..].copy_from_slice(&nonce[16..]);
    let expected_one_time_key: [u8; 32] = chacha20_block_reference(&subkey, 0, &ietf_nonce)[..32]
        .try_into()
        .expect("the ChaCha20 block has a 32-byte Poly1305 key prefix");
    assert_eq!(one_time_key, expected_one_time_key);
}

fn constrained_assignment(
    key: [u8; XCHACHA20_KEY_BYTES],
    nonce: [u8; XCHACHA20_NONCE_BYTES],
    plaintext: [u8; XCHACHA20_PLAINTEXT_BYTES],
    ciphertext: [u8; XCHACHA20_CIPHERTEXT_BYTES],
) -> circuits::context::FinalizedContext<QM31> {
    let mut context = Context::<QM31>::new(N_RESERVED);
    let key = private_bytes(&mut context, &key)
        .try_into()
        .expect("the TSP-2 key has its fixed width");
    let nonce = private_bytes(&mut context, &nonce)
        .try_into()
        .expect("the TSP-2 nonce has its fixed width");
    let plaintext = private_bytes(&mut context, &plaintext)
        .try_into()
        .expect("the TSP-2 opening has its fixed width");
    let ciphertext = private_bytes(&mut context, &ciphertext)
        .try_into()
        .expect("the TSP-2 ciphertext has its fixed width");
    let _stream = constrain_xchacha20_note_opening_ciphertext(
        &mut context,
        &key,
        &nonce,
        &plaintext,
        &ciphertext,
    );
    let zero = context.zero();
    context.set_outputs(&[zero; N_RESERVED]);
    finish_checked(context)
}

#[test]
#[ignore = "candidate-backend qualification: fixed 240-byte XChaCha20 circuit leaf"]
fn xchacha20_circuit_matches_the_host_reference() {
    let key = fixture_key();
    let nonce = fixture_nonce();
    let plaintext = fixture_plaintext();
    let ciphertext = xchacha20_encrypt_reference(&key, &nonce, &plaintext);
    assert!(constrained_assignment(key, nonce, plaintext, ciphertext).is_circuit_valid());
}

#[test]
#[ignore = "candidate-backend qualification: fixed 240-byte XChaCha20 circuit leaf"]
fn xchacha20_circuit_rejects_a_changed_capsule_ciphertext_byte() {
    let key = fixture_key();
    let nonce = fixture_nonce();
    let plaintext = fixture_plaintext();
    let mut ciphertext = xchacha20_encrypt_reference(&key, &nonce, &plaintext);
    ciphertext[177] ^= 1;
    assert!(!constrained_assignment(key, nonce, plaintext, ciphertext).is_circuit_valid());
}
