use super::*;
use crate::{
    cost_trace::{GateCounts, report_padding},
    hash::sha384::{digest_words_to_bytes, private_bytes, sha384_packed_bit_reference},
};
use circuit_common::finalize::{compute_padded_sizes, raw_component_sizes};
use circuits::context::FinalizedContext;
use sha2::{Digest, Sha384};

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

fn fixture(salt: u8) -> [Vec<u8>; 4] {
    [112, 128, 181, 239].map(|len| {
        (0..len)
            .map(|index| {
                (index as u8)
                    .wrapping_mul(37)
                    .wrapping_add(salt)
                    .rotate_left((index & 7) as u32)
            })
            .collect()
    })
}

#[test]
fn scalar_sha384_matches_native_at_padding_boundaries() {
    for length in [0, 1, 54, 111, 112, 127, 128, 181, 239, 240, 255, 256, 367] {
        let message = (0..length)
            .map(|index| ((index * 73 + length * 11) as u8).rotate_right((index % 8) as u32))
            .collect::<Vec<_>>();
        let mut context = Context::<QM31>::new(0);
        let input = private_bytes(&mut context, &message);
        let digest = super::super::sha384(&mut context, &input);
        let context = context.finalize(false);
        assert!(context.is_circuit_valid());
        assert_eq!(
            decode(&context, &digest_words_to_bytes(digest)),
            Sha384::digest(message).to_vec()
        );
    }
}

#[test]
fn scalar_sha384_uses_one_lane_and_keeps_witness_independent_topology() {
    fn scalar<Value: IValue>(salt: u8) -> (FinalizedContext<Value>, Vec<Byte>) {
        let message = (0..181)
            .map(|index| (index as u8).wrapping_mul(37).wrapping_add(salt))
            .collect::<Vec<_>>();
        let mut context = Context::<Value>::new(0);
        let input = private_bytes(&mut context, &message);
        let digest = super::super::sha384(&mut context, &input);
        (context.finalize(false), digest_words_to_bytes(digest))
    }
    let (template, _) = scalar::<circuits::ivalue::NoValue>(0);
    let (single, digest) = scalar::<QM31>(0x39);
    let (other, _) = scalar::<QM31>(0xa7);
    assert!(single.is_circuit_valid());
    assert!(other.is_circuit_valid());
    assert_eq!(template.circuit(), single.circuit());
    assert_eq!(template.circuit(), other.circuit());
    let mut altered = single.values().clone();
    altered[digest[47][7].idx] += QM31::from(1u32);
    assert!(single.circuit().check(&altered).is_err());

    let mut context = Context::<QM31>::new(0);
    let inputs: [Vec<Byte>; 4] = std::array::from_fn(|_| private_bytes(&mut context, &[0; 181]));
    let _ = constrained_sha384_four_from_canonical_preimages(
        &mut context,
        inputs.each_ref().map(Vec::as_slice),
    );
    let four = context.finalize(false);
    assert!(four.is_circuit_valid());
    assert!(!single.circuit().native.is_empty());
    assert_eq!(
        four.circuit().native.len(),
        4 * single.circuit().native.len()
    );
    assert_eq!(four.stats().m31_to_u32, 4 * single.stats().m31_to_u32);
}

#[test]
fn scalar_sha384_rejects_invalid_input_coordinates_without_panicking() {
    use circuits::ivalue::qm31_from_u32s;

    for value in [QM31::from(2u32), qm31_from_u32s(0, 1, 0, 0)] {
        let mut context = Context::<QM31>::new(0);
        let mut input = private_bytes(&mut context, &[0; 112]);
        input[0][0] = guess(&mut context, value);
        let _ = super::super::sha384(&mut context, &input);
        assert!(!context.finalize(false).is_circuit_valid());
    }
}

#[test]
fn four_sha384_matches_native_and_reduces_rows_against_packed_bit_reference() {
    let messages = fixture(0x39);
    let mut context = Context::<QM31>::new(0);
    let inputs = messages
        .each_ref()
        .map(|message| private_bytes(&mut context, message));
    let before = GateCounts::capture(&context);
    let digests = constrained_sha384_four_from_canonical_preimages(
        &mut context,
        inputs.each_ref().map(Vec::as_slice),
    );
    let cost = GateCounts::capture(&context).checked_delta_from(before);
    let finalized = context.finalize(false);
    assert!(finalized.is_circuit_valid());
    for lane in 0..4 {
        assert_eq!(
            decode(&finalized, &digests[lane]),
            Sha384::digest(&messages[lane]).to_vec()
        );
        for wire in [digests[lane][0][0], inputs[lane][0][0]] {
            let mut altered = finalized.values().clone();
            altered[wire.idx] = QM31::from(2u32);
            assert!(finalized.circuit().check(&altered).is_err());
        }
    }
    let mut scalar_rows = 0;
    for message in &messages {
        let mut context = Context::<QM31>::new(0);
        let input = private_bytes(&mut context, message);
        let before = GateCounts::capture(&context);
        let digest = sha384_packed_bit_reference(&mut context, &input);
        scalar_rows += GateCounts::capture(&context)
            .checked_delta_from(before)
            .qm31_ops_rows;
        let context = context.finalize(false);
        assert!(context.is_circuit_valid());
        assert_eq!(
            decode(&context, &digest_words_to_bytes(digest)),
            Sha384::digest(message).to_vec()
        );
    }
    let raw = raw_component_sizes(&finalized);
    let padded = compute_padded_sizes(&finalized);
    eprintln!(
        "sha384 four-lane: four_scalar_rows={scalar_rows}, packed_rows={}, packed_gates={}, packed_pointwise_mul={}, packed_final_rows={}, triple_xor={}, m31_to_u32={}, padded_qm31={}, padded_xor={}, padded_m31={}",
        cost.qm31_ops_rows,
        cost.gate_total,
        cost.pointwise_mul,
        finalized.circuit().n_qm31_ops_rows(),
        raw.triple_xor,
        raw.m31_to_u32,
        padded.qm31_ops,
        padded.triple_xor,
        padded.m31_to_u32
    );
    report_padding("four-sha384-limb-complete", &finalized);
    assert!(cost.qm31_ops_rows < scalar_rows);
}

#[test]
fn four_sha384_topology_is_independent_of_witness_values() {
    fn topology<Value: IValue>(salt: u8) -> FinalizedContext<Value> {
        let mut context = Context::<Value>::new(0);
        let messages = fixture(salt);
        let inputs = messages
            .each_ref()
            .map(|message| private_bytes(&mut context, message));
        let _ = constrained_sha384_four_from_canonical_preimages(
            &mut context,
            inputs.each_ref().map(Vec::as_slice),
        );
        context.finalize(false)
    }
    let template = topology::<circuits::ivalue::NoValue>(0);
    for salt in [0x39, 0xa7] {
        let context = topology::<QM31>(salt);
        assert!(context.is_circuit_valid());
        assert_eq!(template.circuit(), context.circuit());
    }
}

#[test]
fn four_sha384_checks_padding_boundaries_and_random_inputs() {
    for lengths in [[0, 1, 54, 111], [112, 128, 181, 239], [240, 255, 256, 367]] {
        let messages = lengths.map(|len| {
            (0..len)
                .map(|i| ((i * 73 + len * 11) as u8).rotate_right((i % 8) as u32))
                .collect::<Vec<_>>()
        });
        let mut context = Context::<QM31>::new(0);
        let inputs = messages
            .each_ref()
            .map(|message| private_bytes(&mut context, message));
        let outputs = constrained_sha384_four_from_canonical_preimages(
            &mut context,
            inputs.each_ref().map(Vec::as_slice),
        );
        let context = context.finalize(false);
        assert!(context.is_circuit_valid());
        for lane in 0..4 {
            assert_eq!(
                decode(&context, &outputs[lane]),
                Sha384::digest(&messages[lane]).to_vec()
            );
        }
    }
}

#[test]
fn four_sha384_rejects_invalid_input_coordinates_without_panicking() {
    use circuits::ivalue::qm31_from_u32s;

    for lane in 0..4 {
        for value in [QM31::from(2u32), qm31_from_u32s(0, 1, 0, 0)] {
            let mut context = Context::<QM31>::new(0);
            let mut inputs: [Vec<Byte>; 4] =
                std::array::from_fn(|_| private_bytes(&mut context, &[0; 112]));
            inputs[lane][0][0] = guess(&mut context, value);
            let _ = constrained_sha384_four_from_canonical_preimages(
                &mut context,
                inputs.each_ref().map(Vec::as_slice),
            );
            assert!(!context.finalize(false).is_circuit_valid());
        }
    }
}
