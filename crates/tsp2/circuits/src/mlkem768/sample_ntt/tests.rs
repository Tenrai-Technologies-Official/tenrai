use super::*;
use crate::cost_trace::{GateCounts, report_inclusive_total, report_padding};
use circuit_common::N_RESERVED;
use circuits::ivalue::NoValue;

fn fixture() -> [u8; ML_KEM768_SAMPLE_NTT_PREFIX_BYTES] {
    let mut stream = [0; ML_KEM768_SAMPLE_NTT_PREFIX_BYTES];
    for triple in 0..ML_KEM768_SAMPLE_NTT_PREFIX_BYTES / 3 {
        let value = |index: usize| -> u16 {
            match index % 11 {
                0 => 3329,
                1 => 4095,
                2 => 3328,
                _ => ((index * 43 + 19) % 3329) as u16,
            }
        };
        let a = value(2 * triple);
        let b = value(2 * triple + 1);
        stream[3 * triple] = a as u8;
        stream[3 * triple + 1] = ((a >> 8) | ((b & 15) << 4)) as u8;
        stream[3 * triple + 2] = (b >> 4) as u8;
    }
    stream
}

fn reference(stream: &[u8; ML_KEM768_SAMPLE_NTT_PREFIX_BYTES]) -> Option<[u16; ML_KEM768_N]> {
    let mut values = Vec::new();
    for bytes in stream.chunks_exact(3) {
        let a = u16::from(bytes[0]) | (u16::from(bytes[1] & 15) << 8);
        let b = u16::from(bytes[1] >> 4) | (u16::from(bytes[2]) << 4);
        for value in [a, b] {
            if value < ML_KEM768_Q && values.len() < ML_KEM768_N {
                values.push(value);
            }
        }
    }
    values.try_into().ok()
}

fn private_stream<V: IValue>(
    context: &mut Context<V>,
    stream: &[u8; ML_KEM768_SAMPLE_NTT_PREFIX_BYTES],
) -> [Var; ML_KEM768_SAMPLE_NTT_PREFIX_LIMBS] {
    std::array::from_fn(|limb| {
        let value = u32::from(stream[2 * limb]) | (u32::from(stream[2 * limb + 1]) << 8);
        private_limb(context, V::from_qm31(QM31::from(value)))
    })
}

#[test]
fn host_selector_handles_boundaries_and_order() {
    let got = reference(&fixture()).expect("enough valid candidates");
    assert_eq!(got[0], 3328);
    assert_eq!(got[1], 148);
    assert_eq!(got[2], 191);
    assert!(got.iter().all(|&x| x < ML_KEM768_Q));
    assert!(reference(&[0xff; ML_KEM768_SAMPLE_NTT_PREFIX_BYTES]).is_none());
}

/// The parse of three limbs against the FIPS parse of six bytes, on every split boundary.
#[test]
fn candidates_follow_the_fips_parse_of_the_bytes() {
    for seed in 0..64_u64 {
        let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        let bytes: [u8; 6] = std::array::from_fn(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        });
        let mut context = Context::<QM31>::new(N_RESERVED);
        let limbs = std::array::from_fn(|limb| {
            let value = u32::from(bytes[2 * limb]) | (u32::from(bytes[2 * limb + 1]) << 8);
            private_limb(&mut context, QM31::from(value))
        });
        let got = candidates_of_limbs(&mut context, limbs)
            .map(|candidate| hint(&context, candidate) as u16);
        let want = [
            u16::from(bytes[0]) | (u16::from(bytes[1] & 15) << 8),
            u16::from(bytes[1] >> 4) | (u16::from(bytes[2]) << 4),
            u16::from(bytes[3]) | (u16::from(bytes[4] & 15) << 8),
            u16::from(bytes[4] >> 4) | (u16::from(bytes[5]) << 4),
        ];
        assert_eq!(got, want);
        let zero = context.zero();
        context.set_outputs(&[zero; N_RESERVED]);
        assert!(context.finalize(false).is_circuit_valid());
    }
}

/// A prover may not move value between the two parts of a limb, nor claim a false comparison.
#[test]
fn splits_and_comparisons_cannot_be_forged() {
    let forged_split = |low_value: u32, high_value: u32, bits: u32| {
        let mut context = Context::<QM31>::new(N_RESERVED);
        let limb = private_limb(&mut context, QM31::from(low_value + (high_value << bits)));
        let low = private_limb(&mut context, QM31::from(low_value));
        let room = constant(&mut context, 1 << (16 - bits));
        let shifted = eval!(&mut context, (low) * (room));
        require_u16(&mut context, shifted);
        let high = private_limb(&mut context, QM31::from(high_value));
        let weight = constant(&mut context, 1 << bits);
        let rebuilt = eval!(&mut context, (low) + ((high) * (weight)));
        eq(&mut context, rebuilt, limb);
        let zero = context.zero();
        context.set_outputs(&[zero; N_RESERVED]);
        context.finalize(false).is_circuit_valid()
    };
    assert!(forged_split(0xfff, 0xf, 12));
    assert!(
        !forged_split(0x1000, 0xe, 12),
        "a low part of 13 bits passed"
    );

    let claim = |candidate: u32, valid_value: u32| {
        let mut context = Context::<QM31>::new(N_RESERVED);
        let candidate = private_limb(&mut context, QM31::from(candidate));
        let valid = guess(&mut context, QM31::from(valid_value));
        context.require_boolean_once(valid);
        let modulus = constant(&mut context, 3329);
        let largest = constant(&mut context, 3328);
        let above = eval!(&mut context, (candidate) - (modulus));
        let below = eval!(&mut context, (largest) - (candidate));
        let selected = eval!(&mut context, (above) + ((valid) * ((below) - (above))));
        require_u16(&mut context, selected);
        let zero = context.zero();
        context.set_outputs(&[zero; N_RESERVED]);
        context.finalize(false).is_circuit_valid()
    };
    for (candidate, truth) in [(0, 1), (3328, 1), (3329, 0), (4095, 0)] {
        assert!(claim(candidate, truth), "candidate {candidate}");
        assert!(
            !claim(candidate, 1 - truth),
            "false claim for candidate {candidate}"
        );
    }
}

/// Isolated accounting for the selector only. This neither preprocesses
/// nor proves and therefore separates the selector from the five SHAKE128 blocks.
#[test]
#[ignore = "manual gate-cost diagnosis only; builds the existing selector but never preprocesses or proves"]
fn gate_cost_model_reports_rank_permutation_selector() {
    assert!(
        crate::cost_trace::enabled(),
        "set TSP2_TEST_GATE_COST_MODEL=1 for the deliberate diagnostic run"
    );
    let mut context = Context::<NoValue>::new(N_RESERVED);
    let input = private_stream(&mut context, &fixture());
    let before = GateCounts::capture(&context);
    let _ = constrain_mlkem768_sample_ntt(&mut context, &input);
    report_inclusive_total("mlkem768/sample-ntt-rank-permutation", before, &context);
    let zero = context.zero();
    context.set_outputs(&[zero; N_RESERVED]);
    let finalized = context.finalize(false);
    report_padding("mlkem768/sample-ntt-rank-permutation", &finalized);
}

fn check(
    stream: &[u8; ML_KEM768_SAMPLE_NTT_PREFIX_BYTES],
    want: Option<[u16; ML_KEM768_N]>,
) -> bool {
    let mut context = Context::<QM31>::new(N_RESERVED);
    let input = private_stream(&mut context, stream);
    let got = constrain_mlkem768_sample_ntt(&mut context, &input);
    if let Some(want) = want {
        for index in 0..ML_KEM768_N {
            let expected = constant(&mut context, u32::from(want[index]));
            eq(&mut context, got[index].value(), expected);
        }
    }
    let zero = context.zero();
    context.set_outputs(&[zero; N_RESERVED]);
    context.finalize(false).is_circuit_valid()
}

#[test]
fn selector_circuit_matches_fips_reference() {
    let stream = fixture();
    assert!(check(&stream, reference(&stream)));
}

#[test]
fn selector_circuit_rejects_altered_output() {
    let stream = fixture();
    let mut want = reference(&stream).unwrap();
    want[1] = (want[1] + 1) % ML_KEM768_Q;
    assert!(!check(&stream, Some(want)));
}

#[test]
fn selector_circuit_rejects_reordered_output() {
    let stream = fixture();
    let mut want = reference(&stream).unwrap();
    assert_ne!(want[1], want[2], "fixture must exercise rank binding");
    want.swap(1, 2);
    assert!(
        !check(&stream, Some(want)),
        "the permutation must bind each coefficient to its pre-increment rank, not just the value multiset"
    );
}

#[test]
fn selector_circuit_rejects_insufficient_candidates() {
    assert!(!check(&[0xff; ML_KEM768_SAMPLE_NTT_PREFIX_BYTES], None));
}

#[test]
fn selector_circuit_enforces_exact_capacity_and_coefficient_boundary() {
    // Each zero triple contributes two accepted coefficients. All remaining
    // 0xff triples contribute none. The last accepted values exercise both
    // packed positions and the FIPS threshold immediately below/at q.
    let mut stream = [0xff; ML_KEM768_SAMPLE_NTT_PREFIX_BYTES];
    stream[..127 * 3].fill(0); // 254 accepted coefficients.
    // First candidate 3328 (accepted), second candidate 3329 (rejected).
    stream[127 * 3..128 * 3].copy_from_slice(&[0x00, 0x1d, 0xd0]);
    assert!(reference(&stream).is_none()); // Exactly 255 accepted.
    assert!(!check(&stream, None));

    // First candidate 3329 (rejected), second candidate 3328 (accepted).
    stream[128 * 3..129 * 3].copy_from_slice(&[0x01, 0x0d, 0xd0]);
    let expected = reference(&stream).expect("exactly 256 candidates must suffice");
    assert_eq!(expected[254..], [3328, 3328]);
    assert!(check(&stream, Some(expected)));
}

#[test]
fn selector_circuit_saturates_at_the_256th_candidate() {
    let mut stream = [0xff; ML_KEM768_SAMPLE_NTT_PREFIX_BYTES];
    // The first 127 triples contain 254 accepted zero coefficients. In
    // the next triple only the first candidate is valid, giving 255.
    stream[..127 * 3].fill(0);
    stream[127 * 3..128 * 3].copy_from_slice(&[0x00, 0xf0, 0xff]);
    assert!(reference(&stream).is_none());
    assert!(!check(&stream, None));

    // Making candidate 256 valid reaches the terminal cursor exactly at
    // the boundary. Later valid candidates must not change the output.
    stream[127 * 3..128 * 3].fill(0);
    let expected = reference(&stream).expect("256 accepted values suffice");
    assert_eq!(expected, [0; ML_KEM768_N]);
    assert!(check(&stream, Some(expected)));
    stream[128 * 3..129 * 3].copy_from_slice(&[0x00, 0x0d, 0xd0]);
    assert_eq!(reference(&stream), Some(expected));
    assert!(check(&stream, Some(expected)));
}

#[test]
fn selector_topology_does_not_depend_on_the_stream() {
    let build = |stream: &[u8; ML_KEM768_SAMPLE_NTT_PREFIX_BYTES]| {
        let mut context = Context::<QM31>::new(N_RESERVED);
        let input = private_stream(&mut context, stream);
        let _ = constrain_mlkem768_sample_ntt(&mut context, &input);
        let zero = context.zero();
        context.set_outputs(&[zero; N_RESERVED]);
        context.finalize(false)
    };
    let mut other = fixture();
    other[..300].iter_mut().for_each(|byte| *byte ^= 0x35);
    let (first, second) = (build(&fixture()), build(&other));
    assert!(
        first.circuit() == second.circuit(),
        "the circuit depends on the stream"
    );
}
