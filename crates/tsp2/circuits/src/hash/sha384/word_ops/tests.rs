use super::*;
use circuits::{context::FinalizedContext, ivalue::NoValue};

fn private_word<Value: IValue>(context: &mut Context<Value>, value: u64) -> Word64 {
    Word64::from_limbs(std::array::from_fn(|limb| {
        let value = ((value >> ((3 - limb) * 16)) & 0xffff) as u32;
        private_limb(context, Value::from_qm31(QM31::from(value)))
    }))
}

fn decode(context: &FinalizedContext<QM31>, word: Word64) -> u64 {
    word.limbs.iter().fold(0u64, |value, &limb| {
        let [low, high, third, fourth] = context
            .get(limb)
            .to_m31_array()
            .map(|coordinate| coordinate.0);
        assert_eq!([high, third, fourth], [0; 3]);
        assert!(low <= 0xffff);
        (value << 16) | low as u64
    })
}

#[test]
fn word_ops_match_native_for_all_rotation_and_shift_boundaries() {
    let mut context = Context::<QM31>::new(0);
    let cases = [
        0,
        1,
        u64::MAX,
        1 << 63,
        0xffff_0000_ffff_0000,
        0x0001_ffff_8000_7fff,
        0x0123_4567_89ab_cdef,
        0xfedc_ba98_7654_3210,
    ];
    let mut expected = Vec::new();
    for (index, value) in cases.iter().copied().enumerate() {
        let x = private_word(&mut context, value);
        let other_value = cases[(index + 3) % cases.len()];
        let third_value = cases[(index + 5) % cases.len()];
        let y = private_word(&mut context, other_value);
        let z = private_word(&mut context, third_value);
        expected.push((
            xor3(&mut context, [x, y, z]),
            value ^ other_value ^ third_value,
        ));
        expected.push((
            choose(&mut context, x, y, z),
            (value & other_value) ^ (!value & third_value),
        ));
        expected.push((
            majority(&mut context, x, y, z),
            (value & other_value) ^ (value & third_value) ^ (other_value & third_value),
        ));
        for n in 0..=65 {
            expected.push((rotate_right(&mut context, x, n), value.rotate_right(n)));
            expected.push((
                shift_right(&mut context, x, n),
                if n >= 64 { 0 } else { value >> n },
            ));
        }
    }
    let finalized = context.finalize(false);
    assert!(finalized.is_circuit_valid());
    finalized.circuit().check_yields();
    assert!(finalized.stats().triple_xor > 0);
    for (word, expected) in expected {
        assert_eq!(decode(&finalized, word), expected);
    }
}

#[test]
fn boolean_word_identities_need_no_additional_range_bridges() {
    let mut random = 0x1234_5678_9abc_def0u64;
    for pattern in 0..40 {
        let [x, y, z] = if pattern < 8 {
            std::array::from_fn(|bit| {
                if pattern & (1 << bit) == 0 {
                    0
                } else {
                    u64::MAX
                }
            })
        } else {
            std::array::from_fn(|_| {
                random ^= random << 13;
                random ^= random >> 7;
                random ^= random << 17;
                random
            })
        };
        let mut context = Context::<QM31>::new(0);
        let a = private_word(&mut context, x);
        let b = private_word(&mut context, y);
        let c = private_word(&mut context, z);
        let input_guesses = context.stats.guess;
        let input_equalities = context.stats.equals;
        let parity = xor3(&mut context, [a, b, c]);
        let selected = choose(&mut context, a, b, c);
        let major = majority(&mut context, a, b, c);
        assert_eq!(context.stats.guess, input_guesses);
        assert_eq!(context.stats.equals, input_equalities);
        let finalized = context.finalize(false);
        assert!(finalized.is_circuit_valid());
        finalized.circuit().check_yields();
        assert_eq!(finalized.stats().m31_to_u32, 12);
        assert_eq!(finalized.stats().triple_xor, 8);
        assert_eq!(decode(&finalized, parity), x ^ y ^ z);
        assert_eq!(decode(&finalized, selected), (x & y) ^ (!x & z));
        assert_eq!(decode(&finalized, major), (x & y) ^ (x & z) ^ (y & z));
    }
}

#[test]
fn word_sums_match_modular_u64_for_two_through_seven_operands() {
    let fixtures = [
        0,
        u64::MAX,
        0xffff,
        0x0000_ffff_ffff_ffff,
        0x8000_0000_0000_0001,
        0x0123_4567_89ab_cdef,
        0xfedc_ba98_7654_3210,
    ];
    let mut context = Context::<QM31>::new(0);
    let mut expected = Vec::new();
    for length in 2..=7 {
        for offset in 0..fixtures.len() {
            let values = (0..length)
                .map(|index| fixtures[(index + offset) % fixtures.len()])
                .collect::<Vec<_>>();
            let words = values
                .iter()
                .map(|&value| private_word(&mut context, value))
                .collect::<Vec<_>>();
            expected.push((
                sum(&mut context, &words),
                values.into_iter().fold(0u64, u64::wrapping_add),
            ));
        }
        let words = vec![private_word(&mut context, u64::MAX); length];
        expected.push((
            sum(&mut context, &words),
            (0..length).fold(0u64, |value, _| value.wrapping_add(u64::MAX)),
        ));
    }
    let finalized = context.finalize(false);
    assert!(finalized.is_circuit_valid());
    finalized.circuit().check_yields();
    for (word, expected) in expected {
        assert_eq!(decode(&finalized, word), expected);
    }
}

#[test]
fn word_ops_reject_output_input_and_extension_coordinate_tampering() {
    let mut context = Context::<QM31>::new(0);
    let x = private_word(&mut context, 0x0123_4567_89ab_cdef);
    let y = private_word(&mut context, 0xfedc_ba98_7654_3210);
    let z = private_word(&mut context, 0x6a09_e667_f3bc_c908);
    let witness = sum_witness(&mut context, &[x, y, z]);
    constrain_sum(&mut context, &[x, y, z], &witness);
    let outputs = [
        witness.output,
        xor3(&mut context, [x, y, z]),
        choose(&mut context, x, y, z),
        majority(&mut context, x, y, z),
        rotate_right(&mut context, x, 19),
        shift_right(&mut context, y, 7),
    ];
    let finalized = context.finalize(false);
    assert!(finalized.is_circuit_valid());
    finalized.circuit().check_yields();
    for wire in x
        .limbs
        .into_iter()
        .chain(y.limbs)
        .chain(z.limbs)
        .chain(outputs.into_iter().flat_map(|word| word.limbs))
        .chain(witness.carries)
    {
        for extension_coordinate in [false, true] {
            let mut altered = finalized.values().clone();
            altered[wire.idx] = if extension_coordinate {
                let value = altered[wire.idx].to_m31_array()[0].0;
                qm31_from_u32s(value, 1, 0, 0)
            } else {
                altered[wire.idx] + QM31::from(1u32)
            };
            assert!(finalized.circuit().check(&altered).is_err());
        }
    }
}

#[test]
fn limb_splits_reject_loose_ranges_and_the_m31_wrap_alias() {
    for bits in 1..16 {
        let value = 0xb39du32;
        let mask = (1 << bits) - 1;
        let mut valid = Context::<QM31>::new(0);
        let input = scalar_constant(&mut valid, value);
        let low = private_limb(&mut valid, QM31::from(value & mask));
        let high = private_limb(&mut valid, QM31::from(value >> bits));
        constrain_split(&mut valid, input, low, high, bits);
        assert!(valid.finalize(false).is_circuit_valid());

        // Preserve low + 2^bits * high exactly, while making low too large.
        let mut forged = Context::<QM31>::new(0);
        let input = scalar_constant(&mut forged, value);
        let low = private_limb(&mut forged, QM31::from((value & mask) + (1 << bits)));
        let high = private_limb(&mut forged, QM31::from((value >> bits) - 1));
        constrain_split(&mut forged, input, low, high, bits);
        assert!(!forged.finalize(false).is_circuit_valid());
    }
    // 32767 + 32768*65535 == M31::P == 0 in the field. Both raw limbs fit
    // u16, so only the proved narrower split ranges rule this alias out.
    let mut forged = Context::<QM31>::new(0);
    let input = forged.zero();
    let low = private_limb(&mut forged, QM31::from(32767u32));
    let high = private_limb(&mut forged, QM31::from(65535u32));
    constrain_split(&mut forged, input, low, high, 15);
    assert!(!forged.finalize(false).is_circuit_valid());
}

#[test]
fn carries_outside_each_exact_sum_range_are_rejected() {
    for maximum in 1..=6 {
        let mut context = Context::<QM31>::new(0);
        let _ = private_carry(&mut context, maximum + 1, maximum);
        assert!(!context.finalize(false).is_circuit_valid());
    }
}

#[test]
fn native_carry_bounds_match_the_original_polynomial_and_reject_wrap_aliases() {
    for maximum in 1..=6 {
        for value in (0..=maximum + 1).chain([
            LIMB_MASK,
            stwo::core::fields::m31::P - 1,
            stwo::core::fields::m31::P - (LIMB_MASK - maximum) + 1,
        ]) {
            let mut native = Context::<QM31>::new(0);
            let carry = private_carry(&mut native, value, maximum);
            let native = native.finalize(false);
            let mut original = Context::<QM31>::new(0);
            private_carry_polynomial(&mut original, value, maximum);
            let original = original.finalize(false);
            assert_eq!(native.is_circuit_valid(), value <= maximum);
            assert_eq!(native.is_circuit_valid(), original.is_circuit_valid());
            if value <= maximum {
                let mut altered = native.values().clone();
                altered[carry.idx] = qm31_from_u32s(value, 1, 0, 0);
                assert!(native.circuit().check(&altered).is_err());
            }
        }
    }
}

#[test]
fn native_carry_checks_reduce_qm31_rows_with_the_same_allowed_integer_values() {
    use crate::cost_trace::GateCounts;
    fn measured(native: bool) -> GateCounts {
        let mut context = Context::<QM31>::new(0);
        for maximum in 1..=6 {
            for value in 0..=maximum {
                if native {
                    private_carry(&mut context, value, maximum);
                } else {
                    private_carry_polynomial(&mut context, value, maximum);
                }
            }
        }
        let finalized = context.finalize(false);
        assert!(finalized.is_circuit_valid());
        finalized.circuit().check_yields();
        GateCounts::capture(&finalized.context)
    }
    let old = measured(false);
    let new = measured(true);
    eprintln!(
        "TSP2_SHA_CARRY_COST_JSON {}",
        serde_json::json!({
            "polynomial": old,
            "native_bounded": new,
        })
    );
    // Complete counts include the same reserved constant rows in both cases.
    assert!(new.qm31_ops_rows * 3 < old.qm31_ops_rows * 2);
}

#[test]
fn word_ops_topology_does_not_depend_on_private_values() {
    fn topology<Value: IValue>(salt: u64) -> FinalizedContext<Value> {
        let mut context = Context::<Value>::new(0);
        let a = private_word(&mut context, salt.wrapping_mul(0x0123_4567_89ab_cdef));
        let b = private_word(&mut context, salt.wrapping_add(0xfedc_ba98_7654_3210));
        let c = private_word(&mut context, !salt);
        let r = rotate_right(&mut context, a, 19);
        let s = shift_right(&mut context, b, 7);
        let x = xor3(&mut context, [r, s, c]);
        let ch = choose(&mut context, x, a, b);
        let maj = majority(&mut context, r, b, c);
        let _ = sum(&mut context, &[a, b, c, r, s, ch, maj]);
        context.finalize(false)
    }
    let none = topology::<NoValue>(0);
    let first = topology::<QM31>(0x1234);
    let second = topology::<QM31>(0x9876);
    assert!(first.is_circuit_valid());
    assert!(second.is_circuit_valid());
    assert_eq!(none.circuit(), first.circuit());
    assert_eq!(none.circuit(), second.circuit());
}
