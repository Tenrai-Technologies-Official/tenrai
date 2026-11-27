use super::*;
use crate::cost_trace::GateCounts;
use crate::hash::sha384::{Byte, private_bytes};
use circuit_common::N_RESERVED;
use circuits::ivalue::NoValue;
use stwo::core::fields::qm31::QM31;

fn compressed_bits_match(value: u16, claimed_10: u16, claimed_4: u16) -> bool {
    let mut context = Context::<QM31>::new(N_RESERVED);
    let coefficient = ScalarCoefficient::constant(&mut context, value);
    let coefficient = Residue::of(coefficient);
    let bits = |context: &mut Context<QM31>, claimed: u16, index: usize| {
        guess(context, QM31::from(u32::from((claimed >> index) & 1)))
    };
    let wide: [Bit; 10] = std::array::from_fn(|i| bits(&mut context, claimed_10, i));
    let narrow: [Bit; 4] = std::array::from_fn(|i| bits(&mut context, claimed_4, i));
    constrain_mlkem768_compressed_bits(&mut context, coefficient, &wide);
    constrain_mlkem768_compressed_bits(&mut context, coefficient, &narrow);
    let zero = context.zero();
    context.set_outputs(&[zero; N_RESERVED]);
    context.finalize(false).is_circuit_valid()
}

#[test]
fn compressed_bits_accept_exactly_the_fips_values() {
    let boundaries = [
        0, 1, 2, 1, 416, 832, 1664, 1665, 2081, 2497, 3120, 3123, 3124, 3327, 3328,
    ];
    let samples = (0..3329).step_by(61).map(|value| value as u16);
    for value in boundaries.into_iter().chain(samples) {
        let (wide, narrow) = (reference(value, 10), reference(value, 4));
        assert!(compressed_bits_match(value, wide, narrow), "value {value}");
        assert!(
            !compressed_bits_match(value, wide ^ 1, narrow),
            "wide bit, value {value}"
        );
        assert!(
            !compressed_bits_match(value, wide ^ 512, narrow),
            "top wide bit, value {value}"
        );
        assert!(
            !compressed_bits_match(value, wide, narrow ^ 8),
            "narrow bit, value {value}"
        );
    }
}

/// A representative outside `0..q` compresses like the canonical one, and the bits must still
/// be exact.
#[test]
fn every_representative_of_a_class_compresses_alike() {
    let q = i64::from(ML_KEM768_Q);
    let accepts = |value: i64, claimed: u16| {
        let mut context = Context::<QM31>::new(N_RESERVED);
        let residue = Residue::constant(&mut context, value);
        let wide: [Bit; 10] =
            std::array::from_fn(|i| guess(&mut context, QM31::from(u32::from((claimed >> i) & 1))));
        constrain_mlkem768_compressed_bits(&mut context, residue, &wide);
        let zero = context.zero();
        context.set_outputs(&[zero; N_RESERVED]);
        context.finalize(false).is_circuit_valid()
    };
    for canonical in [0, 1, 1664, 1665, 3122, 3123, 3327, 3328] {
        let want = reference(canonical as u16, 10);
        for multiple in [-5, -1, 0, 1, 7] {
            let value = canonical + multiple * q;
            assert!(accepts(value, want), "value {value}");
            assert!(!accepts(value, want ^ 1), "low bit, value {value}");
            assert!(!accepts(value, want ^ 512), "top bit, value {value}");
        }
    }
}

// This uses quotient and remainder directly rather than the circuit's
// bit-by-bit restoring division.
fn reference(value: u16, bits: usize) -> u16 {
    let scaled = u32::from(value) << bits;
    let q = u32::from(ML_KEM768_Q);
    let rounded = scaled / q + u32::from(scaled % q > q / 2);
    (rounded % (1 << bits)) as u16
}

fn private_coefficient<V: IValue>(context: &mut Context<V>, value: u16) -> Coefficient {
    let bytes: [Byte; 2] = private_bytes(context, &value.to_le_bytes())
        .try_into()
        .expect("fixed coefficient bytes");
    std::array::from_fn(|i| bytes[i / 8][7 - i % 8])
}

fn bind<V: IValue, const D: usize>(context: &mut Context<V>, actual: [Bit; D], expected: u16) {
    let one = context.one();
    let zero = context.zero();
    for (i, &bit) in actual.iter().enumerate() {
        let expected_bit = if (expected >> i) & 1 == 1 { one } else { zero };
        eq(context, bit, expected_bit);
    }
}

fn valid(mut context: Context<QM31>) -> bool {
    let zero = context.zero();
    context.set_outputs(&[zero; N_RESERVED]);
    context.finalize(false).is_circuit_valid()
}

#[test]
fn reference_has_expected_fips_boundaries() {
    assert_eq!(reference(0, 4), 0);
    assert_eq!(reference(104, 4), 0);
    assert_eq!(reference(105, 4), 1);
    assert_eq!(reference(1664, 4), 8);
    assert_eq!(reference(3328, 4), 0);
    assert_eq!(reference(0, 10), 0);
    assert_eq!(reference(1, 10), 0);
    assert_eq!(reference(2, 10), 1);
    assert_eq!(reference(3328, 10), 0);
    for bits in [4, 10] {
        for value in 0..ML_KEM768_Q {
            let direct = (((u32::from(value) << bits) + u32::from(ML_KEM768_Q) / 2)
                / u32::from(ML_KEM768_Q))
                % (1 << bits);
            assert_eq!(u32::from(reference(value, bits)), direct);
        }
    }
}

#[test]
fn circuit_matches_independent_reference_at_rounding_and_wrap_boundaries() {
    let mut context = Context::<QM31>::new(N_RESERVED);
    for value in [0, 1, 2, 104, 105, 1664, 1665, 3328] {
        let coefficient = private_coefficient(&mut context, value);
        let u = constrain_mlkem768_compress::<_, 10>(&mut context, coefficient);
        let v = constrain_mlkem768_compress::<_, 4>(&mut context, coefficient);
        bind(&mut context, u, reference(value, 10));
        bind(&mut context, v, reference(value, 4));
    }
    assert!(valid(context));
}

#[test]
fn circuit_matches_reference_for_every_canonical_coefficient() {
    for value in 0..ML_KEM768_Q {
        let mut context = Context::<QM31>::new(N_RESERVED);
        let coefficient = private_coefficient(&mut context, value);
        let u = constrain_mlkem768_compress::<_, 10>(&mut context, coefficient);
        let v = constrain_mlkem768_compress::<_, 4>(&mut context, coefficient);
        bind(&mut context, u, reference(value, 10));
        bind(&mut context, v, reference(value, 4));
        assert!(valid(context), "coefficient {value}");
    }
}

#[test]
fn bounded_compression_matches_restoring_division() {
    let mut context = Context::<QM31>::new(N_RESERVED);
    for value in [0, 1, 2, 104, 105, 1664, 1665, 3328] {
        let coefficient = private_coefficient(&mut context, value);
        let u = constrain_mlkem768_compress::<_, 10>(&mut context, coefficient);
        let v = constrain_mlkem768_compress::<_, 4>(&mut context, coefficient);
        let old_u = compress_restoring_division::<_, 10>(&mut context, coefficient);
        let old_v = compress_restoring_division::<_, 4>(&mut context, coefficient);
        for (actual, expected) in u.into_iter().zip(old_u) {
            eq(&mut context, actual, expected);
        }
        for (actual, expected) in v.into_iter().zip(old_v) {
            eq(&mut context, actual, expected);
        }
    }
    assert!(valid(context));
}

fn manual_witness_is_valid<const D: usize>(value: u16, quotient: u32, remainder: u32) -> bool {
    let mut context = Context::<QM31>::new(N_RESERVED);
    let coefficient = private_coefficient(&mut context, value);
    let coefficient = constrain_mlkem768_canonical_coefficient(&mut context, coefficient);
    let packed = pack_bits(&mut context, &coefficient);
    let scale = *M31Wrapper::const_m31(&mut context, M31::from(1_u32 << D)).raw();
    let rounding = *M31Wrapper::const_m31(&mut context, M31::from(1664_u32)).raw();
    let numerator = eval!(&mut context, ((packed) * (scale)) + (rounding));
    let _ = constrain_compression_witness::<_, D>(&mut context, numerator, quotient, remainder);
    valid(context)
}

#[test]
fn rejects_forged_quotients_remainders_and_quotient_overflow() {
    let value = 3328_u16;
    let numerator4 = (u32::from(value) << 4) + 1664;
    let quotient4 = numerator4 / 3329;
    let remainder4 = numerator4 % 3329;
    assert_eq!(quotient4, 1 << 4);
    assert!(manual_witness_is_valid::<4>(value, quotient4, remainder4));
    assert!(!manual_witness_is_valid::<4>(
        value,
        quotient4 - 1,
        remainder4
    ));
    assert!(!manual_witness_is_valid::<4>(
        value,
        quotient4,
        remainder4 ^ 1
    ));
    assert!(!manual_witness_is_valid::<4>(value, 31, remainder4));
    assert!(!manual_witness_is_valid::<4>(
        value,
        quotient4 - 1,
        remainder4 + 3329
    ));
    // Same integer equation, but a noncanonical remainder.
    assert!(!manual_witness_is_valid::<4>(105, 0, 3344));

    let numerator10 = (u32::from(value) << 10) + 1664;
    let quotient10 = numerator10 / 3329;
    let remainder10 = numerator10 % 3329;
    assert_eq!(quotient10, 1 << 10);
    assert!(manual_witness_is_valid::<10>(
        value,
        quotient10,
        remainder10
    ));
    assert!(!manual_witness_is_valid::<10>(
        value,
        quotient10 - 1,
        remainder10
    ));
    assert!(!manual_witness_is_valid::<10>(
        value,
        quotient10,
        remainder10 ^ 1
    ));
    assert!(!manual_witness_is_valid::<10>(value, 2047, remainder10));
    assert!(!manual_witness_is_valid::<10>(
        value,
        quotient10 - 1,
        remainder10 + 3329
    ));
}

#[test]
fn rejects_nonboolean_input_and_changed_internal_witnesses() {
    let mut context = Context::<QM31>::new(N_RESERVED);
    let mut coefficient = private_coefficient(&mut context, 0);
    coefficient[0] = guess(&mut context, QM31::from(2_u32));
    let _ = constrain_mlkem768_compress::<_, 10>(&mut context, coefficient);
    assert!(!valid(context));

    let mut context = Context::<QM31>::new(N_RESERVED);
    let coefficient = private_coefficient(&mut context, 3328);
    let coefficient = constrain_mlkem768_canonical_coefficient(&mut context, coefficient);
    let packed = pack_bits(&mut context, &coefficient);
    let scale = *M31Wrapper::const_m31(&mut context, M31::from(1024_u32)).raw();
    let rounding = *M31Wrapper::const_m31(&mut context, M31::from(1664_u32)).raw();
    let numerator = eval!(&mut context, ((packed) * (scale)) + (rounding));
    let integer_numerator = (3328_u32 << 10) + 1664;
    let (quotient, remainder) = constrain_compression_witness::<_, 10>(
        &mut context,
        numerator,
        integer_numerator / 3329,
        integer_numerator % 3329,
    );
    let zero = context.zero();
    context.set_outputs(&[zero; N_RESERVED]);
    let finalized = context.finalize(false);
    assert!(finalized.is_circuit_valid());
    for wire in [quotient[0], quotient[10], remainder[0], remainder[11]] {
        let mut changed = finalized.values().clone();
        changed[wire.idx] = QM31::from(2_u32);
        assert!(finalized.circuit().check(&changed).is_err());
    }
    let mut changed_wrap = finalized.values().clone();
    changed_wrap[quotient[10].idx] = QM31::from(0_u32);
    assert!(finalized.circuit().check(&changed_wrap).is_err());
}

fn topology<V: IValue>(value: u16) -> circuits::context::FinalizedContext<V> {
    let mut context = Context::<V>::new(N_RESERVED);
    let coefficient = private_coefficient(&mut context, value);
    let _ = constrain_mlkem768_compress::<_, 10>(&mut context, coefficient);
    let _ = constrain_mlkem768_compress::<_, 4>(&mut context, coefficient);
    let zero = context.zero();
    context.set_outputs(&[zero; N_RESERVED]);
    context.finalize(false)
}

#[test]
fn topology_is_independent_of_rounding_wrap_and_no_value_mode() {
    let expected = topology::<NoValue>(0);
    for value in [0, 1, 104, 105, 1664, 1665, 3328] {
        let actual = topology::<QM31>(value);
        assert!(actual.is_circuit_valid());
        assert_eq!(expected.circuit(), actual.circuit());
    }
}

fn compare_cost<const D: usize>() {
    let measure = |old| {
        let mut context = Context::<NoValue>::new(N_RESERVED);
        let coefficient = private_coefficient(&mut context, 0);
        if old {
            let _ = compress_restoring_division::<_, D>(&mut context, coefficient);
        } else {
            let _ = constrain_mlkem768_compress::<_, D>(&mut context, coefficient);
        }
        GateCounts::capture(&context)
    };
    let old = measure(true);
    let current = measure(false);
    eprintln!(
        "TSP2_MLKEM_COMPRESS D={D} previous_gates={} current_gates={} previous_rows={} current_rows={}",
        old.gate_total, current.gate_total, old.qm31_ops_rows, current.qm31_ops_rows,
    );
    assert!(current.gate_total * 4 < old.gate_total);
    assert!(current.qm31_ops_rows * 4 < old.qm31_ops_rows);
}

#[test]
fn bounded_compression_removes_restoring_division_cost() {
    compare_cost::<4>();
    compare_cost::<10>();
}

#[test]
fn circuit_rejects_altered_compressed_value() {
    let mut context = Context::<QM31>::new(N_RESERVED);
    let coefficient = private_coefficient(&mut context, 105);
    let actual = constrain_mlkem768_compress::<_, 4>(&mut context, coefficient);
    bind(&mut context, actual, reference(105, 4) ^ 1);
    assert!(!valid(context));
}

#[test]
fn circuit_rejects_noncanonical_q_coefficient() {
    let mut context = Context::<QM31>::new(N_RESERVED);
    let coefficient = private_coefficient(&mut context, ML_KEM768_Q);
    let _ = constrain_mlkem768_compress::<_, 10>(&mut context, coefficient);
    assert!(!valid(context));
}
