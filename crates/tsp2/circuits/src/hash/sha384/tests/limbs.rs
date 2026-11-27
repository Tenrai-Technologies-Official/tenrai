use super::*;

fn candidate_sum_expected(values: &[u64]) -> u64 {
    values
        .iter()
        .fold(0_u64, |total, value| total.wrapping_add(*value))
}

#[test]
fn sha512_boolean_square_xor_preserves_boundary_checks_and_reduces_rows() {
    fn xor_cost(legacy: bool) -> GateCounts {
        let mut context = Context::<QM31>::new(0);
        let left = private_bit(&mut context, true);
        let right = private_bit(&mut context, false);
        let before = GateCounts::capture(&context);
        let result = if legacy {
            let product = eval!(&mut context, (left) * (right));
            let two = *M31Wrapper::const_m31(&mut context, M31::from(2)).raw();
            let twice_product = eval!(&mut context, (two) * (product));
            eval!(&mut context, ((left) + (right)) - (twice_product))
        } else {
            bit_xor(&mut context, left, right)
        };
        let cost = GateCounts::capture(&context).checked_delta_from(before);
        let finalized = context.finalize(false);
        assert!(finalized.is_circuit_valid());
        assert!(decode_bit(&finalized, result));
        let mut altered = finalized.values().clone();
        altered[left.idx] = QM31::from(2_u32);
        assert!(finalized.circuit().check(&altered).is_err());
        cost
    }

    let legacy = xor_cost(true);
    let square = xor_cost(false);
    assert_eq!(legacy.qm31_ops_rows, 4);
    assert_eq!(square.qm31_ops_rows, 2);
    eprintln!(
        "sha512 Boolean xor: legacy_qm31_rows={}, square_qm31_rows={}",
        legacy.qm31_ops_rows, square.qm31_ops_rows,
    );
}

fn assert_candidate_sum(values: &[u64]) {
    let mut context = Context::<QM31>::new(0);
    let words: Vec<_> = values
        .iter()
        .map(|value| candidate_word(&mut context, *value))
        .collect();
    let sum = packed_word_sum(&mut context, &words);
    let expected = candidate_sum_expected(values);
    let finalized = context.finalize(false);
    assert!(
        finalized.is_circuit_valid(),
        "candidate limb sum must satisfy its constraints"
    );
    assert_eq!(
        decode_word(&finalized, sum.bits),
        expected,
        "values={values:?}"
    );
}

fn decode_bit(context: &FinalizedContext<QM31>, bit: Bit) -> bool {
    let limbs = context.get(bit).to_m31_array();
    assert_eq!(limbs[1], M31::from(0));
    assert_eq!(limbs[2], M31::from(0));
    assert_eq!(limbs[3], M31::from(0));
    assert!(limbs[0] == M31::from(0) || limbs[0] == M31::from(1));
    limbs[0] == M31::from(1)
}

fn decode_candidate_limb(context: &FinalizedContext<QM31>, limb: Var) -> u32 {
    let limbs = context.get(limb).to_m31_array();
    assert_eq!(limbs[1], M31::from(0));
    assert_eq!(limbs[2], M31::from(0));
    assert_eq!(limbs[3], M31::from(0));
    limbs[0].0
}

#[test]
fn sha512_xor_product_matches_the_boolean_truth_table() {
    for left_value in [false, true] {
        for right_value in [false, true] {
            let mut context = Context::<QM31>::new(0);
            let left = private_bit(&mut context, left_value);
            let right = private_bit(&mut context, right_value);
            let (xor, product) = bit_xor_with_product(&mut context, left, right);
            let finalized = context.finalize(false);
            finalized.validate_circuit();
            assert_eq!(decode_bit(&finalized, xor), left_value ^ right_value);
            assert_eq!(decode_bit(&finalized, product), left_value & right_value);
        }
    }
}

#[test]
fn sha512_choose_and_majority_match_boolean_truth_tables_and_validate_constraints() {
    for a_value in [false, true] {
        for b_value in [false, true] {
            for c_value in [false, true] {
                let mut context = Context::<QM31>::new(0);
                let a = private_bit(&mut context, a_value);
                let b = private_bit(&mut context, b_value);
                let c = private_bit(&mut context, c_value);
                let selected = bit_choose(&mut context, a, b, c);
                let majority = bit_majority(&mut context, a, b, c);
                let finalized = context.finalize(false);
                finalized.validate_circuit();

                assert_eq!(
                    decode_bit(&finalized, selected),
                    if a_value { b_value } else { c_value }
                );
                assert_eq!(
                    decode_bit(&finalized, majority),
                    (a_value & b_value) | (a_value & c_value) | (b_value & c_value)
                );
            }
        }
    }
}

#[test]
fn sha512_word_add_matches_wrapping_u64_addition_and_validates_constraints() {
    let mut cases = vec![
        (0_u64, 0_u64),
        (0, 1),
        (1, 1),
        (u64::MAX, 1),
        (u64::MAX, u64::MAX),
        (0x0123_4567_89ab_cdef, 0xfedc_ba98_7654_3210),
        (0xaaaa_aaaa_aaaa_aaaa, 0x5555_5555_5555_5555),
        (0x7fff_ffff_ffff_ffff, 1),
        (0x8000_0000_0000_0000, 0x8000_0000_0000_0000),
        (0xffff_ffff_0000_0000, 0x0000_0001_ffff_ffff),
    ];
    // Fixed pseudo-random pairs broaden the carry-pattern coverage while
    // remaining deterministic and independent of host randomness.
    let mut state = 0x6a09_e667_f3bc_c909_u64;
    for _ in 0..64 {
        state = state
            .wrapping_mul(0xd134_2543_de82_ef95)
            .wrapping_add(0x9e37_79b9_7f4a_7c15);
        let left = state;
        state = state
            .wrapping_mul(0xd134_2543_de82_ef95)
            .wrapping_add(0x9e37_79b9_7f4a_7c15);
        cases.push((left, state));
    }
    for (left_value, right_value) in cases {
        let mut context = Context::<QM31>::new(0);
        let left = word_from_bytes(&private_bytes(&mut context, &left_value.to_be_bytes()));
        let right = word_from_bytes(&private_bytes(&mut context, &right_value.to_be_bytes()));
        let sum = word_add(&mut context, left, right);
        let finalized = context.finalize(false);
        finalized.validate_circuit();
        assert_eq!(
            decode_word(&finalized, sum),
            left_value.wrapping_add(right_value),
            "left={left_value:#018x}, right={right_value:#018x}"
        );
    }
}

#[test]
fn sha512_shared_carry_word_sum_matches_two_to_five_addends() {
    // Cover every supported SHA-512 sum arity,
    // including long carries and nonuniform inputs.
    // Four- and five-term forms exercise carry encodings
    // that binary addition cannot reach.
    let vectors = [
        [0, 0, 0, 0, 0],
        [u64::MAX, 1, 0, 0, 0],
        [u64::MAX, u64::MAX, 1, 0, 0],
        // The five-input form reaches its maximum internal carry of four on this vector, exercising
        // the 0..=4 range relation.
        [u64::MAX, u64::MAX, u64::MAX, u64::MAX, u64::MAX],
        [0x0123_4567_89ab_cdef, 0xfedc_ba98_7654_3210, 7, 0, 0],
        [
            0xaaaa_aaaa_aaaa_aaaa,
            0x5555_5555_5555_5555,
            0x1111_1111_1111_1111,
            0x2222_2222_2222_2222,
            0x3333_3333_3333_3333,
        ],
    ];
    for addends in 2..=5 {
        for values in vectors {
            let mut context = Context::<QM31>::new(0);
            let words: Vec<_> = values[..addends]
                .iter()
                .map(|value| word_from_bytes(&private_bytes(&mut context, &value.to_be_bytes())))
                .collect();
            let sum = word_sum(&mut context, &words);
            let expected = values[..addends]
                .iter()
                .fold(0_u64, |total, value| total.wrapping_add(*value));
            let finalized = context.finalize(false);
            finalized.validate_circuit();
            assert_eq!(
                decode_word(&finalized, sum),
                expected,
                "arity={addends}, values={:?}",
                &values[..addends]
            );
        }
    }
}

#[test]
fn sha512_limb_matches_two_to_seven_addends() {
    let vectors = [
        [0, 0, 0, 0, 0, 0, 0],
        [u64::MAX, 1, 0, 0, 0, 0, 0],
        [u64::MAX, u64::MAX, 1, 0, 0, 0, 0],
        [u64::MAX; 7],
        [0x0123_4567_89ab_cdef, 0xfedc_ba98_7654_3210, 7, 0, 0, 0, 0],
        [
            0xaaaa_aaaa_aaaa_aaaa,
            0x5555_5555_5555_5555,
            0x1111_1111_1111_1111,
            0x2222_2222_2222_2222,
            0x3333_3333_3333_3333,
            0x4444_4444_4444_4444,
            0x5555_5555_5555_5555,
        ],
    ];
    for addends in 2..=7 {
        for values in vectors {
            assert_candidate_sum(&values[..addends]);
        }
    }

    // Deterministic samples broaden the limb/carry coverage without
    // relying on host randomness or turning this focused test into a
    // costly full SHA relation build.
    let mut state = 0x6a09_e667_f3bc_c909_u64;
    for _ in 0..32 {
        let mut values = [0_u64; 7];
        for value in &mut values {
            state = state
                .wrapping_mul(0xd134_2543_de82_ef95)
                .wrapping_add(0x9e37_79b9_7f4a_7c15);
            *value = state;
        }
        for addends in 2..=7 {
            assert_candidate_sum(&values[..addends]);
        }
    }
}

#[test]
fn sha512_limb_weighted_packing_is_not_a_cheaper_linear_operation() {
    let bits = [
        true, false, true, true, false, false, true, false, true, false, false, true, true, false,
        true, false,
    ];
    let expected = bits
        .iter()
        .fold(0_u32, |value, bit| (value << 1) | u32::from(*bit));

    let mut horner_context = Context::<QM31>::new(0);
    let horner_bits = bits.map(|bit| private_bit(&mut horner_context, bit));
    let horner_before = GateCounts::capture(&horner_context);
    let horner_limb = pack_packed_limb_be(&mut horner_context, &horner_bits);
    let horner_cost = GateCounts::capture(&horner_context).checked_delta_from(horner_before);
    let horner_finalized = horner_context.finalize(false);
    assert!(horner_finalized.is_circuit_valid());
    assert_eq!(
        decode_candidate_limb(&horner_finalized, horner_limb),
        expected
    );

    let mut weighted_context = Context::<QM31>::new(0);
    let weighted_bits = bits.map(|bit| private_bit(&mut weighted_context, bit));
    let weighted_before = GateCounts::capture(&weighted_context);
    let weighted_limb = pack_candidate_limb_be_weighted(&mut weighted_context, &weighted_bits);
    let weighted_cost = GateCounts::capture(&weighted_context).checked_delta_from(weighted_before);
    let weighted_finalized = weighted_context.finalize(false);
    assert!(weighted_finalized.is_circuit_valid());
    assert_eq!(
        decode_candidate_limb(&weighted_finalized, weighted_limb),
        expected
    );

    let horner_final_rows = horner_finalized.circuit().n_qm31_ops_rows();
    let weighted_final_rows = weighted_finalized.circuit().n_qm31_ops_rows();
    eprintln!(
        "sha512 candidate limb pack: horner_qm31_rows={}, weighted_qm31_rows={}, horner_final_rows={}, weighted_final_rows={}, horner_gates={}, weighted_gates={}",
        horner_cost.qm31_ops_rows,
        weighted_cost.qm31_ops_rows,
        horner_final_rows,
        weighted_final_rows,
        horner_cost.gate_total,
        weighted_cost.gate_total,
    );
    assert!(
        weighted_final_rows >= horner_final_rows,
        "a weighted pack unexpectedly beats Horner packing and needs a full-compression comparison"
    );
}

#[test]
fn sha512_limb_rejects_tampered_result_and_carry() {
    // 1 + 1 has bit 62 set in the big-endian 64-bit word. Replacing that
    // bit after deriving the witness must violate the packed limb identity.
    let mut result_context = Context::<QM31>::new(0);
    let result_words = [
        candidate_word(&mut result_context, 1),
        candidate_word(&mut result_context, 1),
    ];
    let mut result_witness = packed_word_sum_witness(&mut result_context, &result_words);
    result_witness.output.bits[62] = private_bit(&mut result_context, false);
    result_witness.output = packed_word_from_bits(&mut result_context, result_witness.output.bits);
    constrain_packed_limb_sum(&mut result_context, &result_words, &result_witness);
    assert!(
        !result_context.finalize(false).is_circuit_valid(),
        "a tampered candidate result must be rejected"
    );

    // The low limb of 0xffff + 1 carries one into the preceding limb.
    // Replacing that carry with another in-range value must still fail.
    let mut carry_context = Context::<QM31>::new(0);
    let carry_words = [
        candidate_word(&mut carry_context, 0x0000_0000_0000_ffff),
        candidate_word(&mut carry_context, 1),
    ];
    let mut carry_witness = packed_word_sum_witness(&mut carry_context, &carry_words);
    carry_witness.carries[3] = private_packed_limb_carry(&mut carry_context, 0, 1);
    constrain_packed_limb_sum(&mut carry_context, &carry_words, &carry_witness);
    assert!(
        !carry_context.finalize(false).is_circuit_valid(),
        "a tampered candidate carry must be rejected"
    );
}

#[test]
fn sha512_limb_carry_range_accepts_exactly_the_allowed_values() {
    for maximum in 1..=6 {
        for value in 0..=maximum {
            let mut context = Context::<QM31>::new(0);
            let coordinate = private_packed_limb_carry(&mut context, value, maximum);
            let carries = from_partial_evals(&mut context, [coordinate; SHA512_WORD_LIMBS]);
            constrain_packed_limb_carries(&mut context, carries, maximum);
            assert!(
                context.finalize(false).is_circuit_valid(),
                "range {maximum} must accept carry {value}"
            );
        }

        let mut context = Context::<QM31>::new(0);
        let invalid = *M31Wrapper::<QM31>::from_m31(M31::from(maximum + 1))
            .guess(&mut context)
            .raw();
        let carries = from_partial_evals(&mut context, [invalid; SHA512_WORD_LIMBS]);
        constrain_packed_limb_carries(&mut context, carries, maximum);
        assert!(
            !context.finalize(false).is_circuit_valid(),
            "range {maximum} must reject carry {}",
            maximum + 1
        );
    }

    let mut valid_context = Context::<QM31>::new(0);
    let nonuniform_valid = circuits::ivalue::qm31_from_u32s(0, 1, 2, 3).guess(&mut valid_context);
    constrain_packed_limb_carries(&mut valid_context, nonuniform_valid, 3);
    assert!(
        valid_context.finalize(false).is_circuit_valid(),
        "the coordinatewise carry range must accept independent in-range limbs"
    );

    let mut invalid_context = Context::<QM31>::new(0);
    let nonuniform_invalid =
        circuits::ivalue::qm31_from_u32s(0, 1, 4, 3).guess(&mut invalid_context);
    constrain_packed_limb_carries(&mut invalid_context, nonuniform_invalid, 3);
    assert!(
        !invalid_context.finalize(false).is_circuit_valid(),
        "the coordinatewise carry range must reject an out-of-range limb"
    );
}

#[test]
fn sha512_fused_round_sums_reject_nonboolean_results_and_forged_carries() {
    for addends in [6, 7] {
        let mut context = Context::<QM31>::new(0);
        let words: Vec<_> = (0..addends)
            .map(|_| candidate_word(&mut context, u64::MAX))
            .collect();
        let witness = packed_word_sum_witness(&mut context, &words);
        constrain_packed_limb_sum(&mut context, &words, &witness);
        let output_bit = witness.output.bits[63];
        let carry = witness.carries[3];
        let finalized = context.finalize(false);
        assert!(finalized.is_circuit_valid());
        assert_eq!(
            finalized.values()[carry.idx],
            QM31::from((addends - 1) as u32),
        );

        for (wire, replacement) in [
            (output_bit, 2_u32),
            (carry, (addends - 2) as u32),
            (carry, addends as u32),
        ] {
            let mut altered = finalized.values().clone();
            altered[wire.idx] = QM31::from(replacement);
            assert!(finalized.circuit().check(&altered).is_err());
        }
    }
}

#[test]
fn sha512_fused_round_sum_topology_is_independent_of_witness_values() {
    fn topology<Value: IValue>(value: u64) -> FinalizedContext<Value> {
        let mut context = Context::<Value>::new(0);
        let words: Vec<_> = (0..7)
            .map(|_| {
                let bits = word_from_bytes(&private_bytes(&mut context, &value.to_be_bytes()));
                packed_word_from_bits(&mut context, bits)
            })
            .collect();
        let _ = packed_word_sum(&mut context, &words);
        context.finalize(false)
    }
    let no_value = topology::<circuits::ivalue::NoValue>(0);
    let zero = topology::<QM31>(0);
    let maximum = topology::<QM31>(u64::MAX);
    assert!(zero.is_circuit_valid());
    assert!(maximum.is_circuit_valid());
    assert_eq!(no_value.circuit(), zero.circuit());
    assert_eq!(no_value.circuit(), maximum.circuit());
}

#[test]
fn sha512_limb_reduces_warm_word_sum_rows() {
    // The warm run reuses packed limbs.
    // The cold run measures their construction too.
    // Compare the costs separately.
    let values: [u64; 5] = [
        0xffff_ffff_ffff_ffff,
        0x0123_4567_89ab_cdef,
        0xfedc_ba98_7654_3210,
        0x1111_1111_1111_1111,
        0x2222_2222_2222_2222,
    ];

    for addends in 2..=5 {
        let mut legacy_context = Context::<QM31>::new(0);
        let legacy_words: Vec<_> = values[..addends]
            .iter()
            .map(|value| word_from_bytes(&private_bytes(&mut legacy_context, &value.to_be_bytes())))
            .collect();
        let legacy_before = GateCounts::capture(&legacy_context);
        let legacy_sum = word_sum(&mut legacy_context, &legacy_words);
        let legacy_cost = GateCounts::capture(&legacy_context).checked_delta_from(legacy_before);
        let legacy_finalized = legacy_context.finalize(false);
        assert!(legacy_finalized.is_circuit_valid());
        let legacy_final_rows = legacy_finalized.circuit().n_qm31_ops_rows();
        assert_eq!(
            decode_word(&legacy_finalized, legacy_sum),
            candidate_sum_expected(&values[..addends])
        );

        let mut warm_context = Context::<QM31>::new(0);
        let warm_words: Vec<_> = values[..addends]
            .iter()
            .map(|value| candidate_word(&mut warm_context, *value))
            .collect();
        let warm_before = GateCounts::capture(&warm_context);
        let warm_sum = packed_word_sum(&mut warm_context, &warm_words);
        let warm_cost = GateCounts::capture(&warm_context).checked_delta_from(warm_before);
        let warm_finalized = warm_context.finalize(false);
        assert!(warm_finalized.is_circuit_valid());
        let warm_final_rows = warm_finalized.circuit().n_qm31_ops_rows();
        assert_eq!(
            decode_word(&warm_finalized, warm_sum.bits),
            candidate_sum_expected(&values[..addends])
        );

        let mut cold_context = Context::<QM31>::new(0);
        let cold_before = GateCounts::capture(&cold_context);
        let cold_words: Vec<_> = values[..addends]
            .iter()
            .map(|value| candidate_word(&mut cold_context, *value))
            .collect();
        let cold_sum = packed_word_sum(&mut cold_context, &cold_words);
        let cold_cost = GateCounts::capture(&cold_context).checked_delta_from(cold_before);
        let cold_finalized = cold_context.finalize(false);
        assert!(cold_finalized.is_circuit_valid());
        let cold_final_rows = cold_finalized.circuit().n_qm31_ops_rows();
        assert_eq!(
            decode_word(&cold_finalized, cold_sum.bits),
            candidate_sum_expected(&values[..addends])
        );

        eprintln!(
            "sha512 candidate limb sum arity={addends}: legacy_qm31_rows={}, warm_qm31_rows={}, cold_qm31_rows={}, legacy_final_rows={}, warm_final_rows={}, cold_final_rows={}, legacy_gates={}, warm_gates={}, cold_gates={}",
            legacy_cost.qm31_ops_rows,
            warm_cost.qm31_ops_rows,
            cold_cost.qm31_ops_rows,
            legacy_final_rows,
            warm_final_rows,
            cold_final_rows,
            legacy_cost.gate_total,
            warm_cost.gate_total,
            cold_cost.gate_total,
        );
        assert!(
            warm_cost.qm31_ops_rows < legacy_cost.qm31_ops_rows,
            "cached candidate must reduce qm31 rows: arity={addends}, legacy={}, warm={}",
            legacy_cost.qm31_ops_rows,
            warm_cost.qm31_ops_rows
        );
    }
}

#[test]
fn sha512_limb_measures_one_full_compression() {
    let block = std::array::from_fn(|index| {
        (index as u8)
            .wrapping_mul(0x3d)
            .wrapping_add(0xa7)
            .rotate_left((index & 7) as u32)
    });
    let expected = sha512_compress_native(SHA384_INITIAL_STATE, &block);

    let mut legacy_context = Context::<QM31>::new(0);
    let legacy_before = GateCounts::capture(&legacy_context);
    let legacy_block = private_bytes(&mut legacy_context, &block);
    let legacy_state = SHA384_INITIAL_STATE.map(|word| constant_word(&mut legacy_context, word));
    let legacy_output =
        bitwise_sha512_compress_block(&mut legacy_context, legacy_state, &legacy_block);
    let legacy_cost = GateCounts::capture(&legacy_context).checked_delta_from(legacy_before);
    let legacy_finalized = legacy_context.finalize(false);
    assert!(legacy_finalized.is_circuit_valid());
    let legacy_words = legacy_output.map(|word| decode_word(&legacy_finalized, word));
    assert_eq!(legacy_words, expected);

    let mut candidate_context = Context::<QM31>::new(0);
    let candidate_before = GateCounts::capture(&candidate_context);
    let candidate_block = private_bytes(&mut candidate_context, &block);
    let candidate_state =
        SHA384_INITIAL_STATE.map(|word| packed_constant_word(&mut candidate_context, word));
    let candidate_output =
        packed_sha512_compress_block(&mut candidate_context, candidate_state, &candidate_block);
    let candidate_cost =
        GateCounts::capture(&candidate_context).checked_delta_from(candidate_before);
    let candidate_finalized = candidate_context.finalize(false);
    assert!(candidate_finalized.is_circuit_valid());
    let candidate_words = candidate_output.map(|word| decode_word(&candidate_finalized, word.bits));
    assert_eq!(candidate_words, expected);

    eprintln!(
        "sha512 candidate full compression: legacy_qm31_rows={}, candidate_qm31_rows={}, legacy_final_rows={}, candidate_final_rows={}, legacy_gates={}, candidate_gates={}, legacy_vars={}, candidate_vars={}",
        legacy_cost.qm31_ops_rows,
        candidate_cost.qm31_ops_rows,
        legacy_finalized.circuit().n_qm31_ops_rows(),
        candidate_finalized.circuit().n_qm31_ops_rows(),
        legacy_cost.gate_total,
        candidate_cost.gate_total,
        legacy_cost.n_vars,
        candidate_cost.n_vars,
    );
}
