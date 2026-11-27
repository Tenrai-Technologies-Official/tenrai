use itertools::Itertools;
use stwo::core::fields::m31::M31;

use crate::blake;
use crate::circuit::Circuit;
use crate::context::{
    ChunkedValues, CompactGuessVar, Context, GUESSED_VARS_PER_CHUNK, GuessVar, GuessVars,
    TraceContext, U_VAR_IDX, VALUES_PER_CHUNK, ValuesOnlyContext, ValuesView, Var,
};
use crate::ivalue::{IValue, NoValue, qm31_from_u32s};
use crate::ops::{add, eq, guess, mul, permute, pointwise_mul, sub};
use crate::wrappers::{M31Wrapper, U32Wrapper};

#[test]
fn test_constants() {
    let x = qm31_from_u32s(1, 2, 3, 4);
    let mut context = TraceContext::default();
    let a = context.constant(x);
    let _b = context.constant(x + x);
    // The second time `x` is requested, the same variable is returned.
    let c = context.constant(x);
    assert_eq!(a.idx, c.idx);

    let u = qm31_from_u32s(0, 0, 1, 0);
    assert_eq!(
        context.values().iter().copied().collect::<Vec<_>>(),
        vec![0.into(), 1.into(), u, x, x + x]
    );

    let context = context.finalize(false);
    context.validate_circuit();
}

#[test]
fn repeated_scalar_boolean_checks_emit_the_original_constraint_once() {
    fn build(memoized: bool) -> TraceContext {
        let mut context = TraceContext::new(0);
        let bit = guess(&mut context, qm31_from_u32s(1, 0, 0, 0));
        for _ in 0..32 {
            if memoized {
                context.require_boolean_once(bit);
            } else {
                let one = context.one();
                let zero = context.zero();
                let difference = sub(&mut context, bit, one);
                let polynomial = mul(&mut context, bit, difference);
                eq(&mut context, polynomial, zero);
            }
        }
        context
    }
    let legacy = build(false);
    let memoized = build(true);
    let old = legacy.layout();
    let new = memoized.layout();
    eprintln!(
        "scalar Boolean checks (32 calls): legacy sub={}, mul={}, eq={}, nvars={}; memoized \
         sub={}, mul={}, eq={}, nvars={}",
        old.sub_rows,
        old.mul_rows,
        old.eq_rows,
        old.n_vars,
        new.sub_rows,
        new.mul_rows,
        new.eq_rows,
        new.n_vars,
    );
    assert_eq!((old.sub_rows, old.mul_rows, old.eq_rows), (32, 32, 32));
    assert_eq!((new.sub_rows, new.mul_rows, new.eq_rows), (1, 1, 1));
    assert_eq!(old.n_vars - new.n_vars, 2 * 31);
    let legacy = legacy.finalize(false);
    let memoized = memoized.finalize(false);
    legacy.validate_circuit();
    memoized.validate_circuit();
    assert!(memoized.context.proven_scalar_booleans.is_empty());
    assert_eq!(memoized.context.proven_scalar_booleans.capacity(), 0);
}

#[test]
fn scalar_boolean_memo_rejects_nonbits_and_nonscalar_values() {
    for value in [
        qm31_from_u32s(0, 0, 0, 0),
        qm31_from_u32s(1, 0, 0, 0),
        qm31_from_u32s(2, 0, 0, 0),
        qm31_from_u32s(0, 1, 0, 0),
        qm31_from_u32s(1, 1, 1, 1),
    ] {
        let mut context = TraceContext::new(0);
        let bit = guess(&mut context, value);
        for _ in 0..32 {
            context.require_boolean_once(bit);
        }
        assert_eq!(context.layout().eq_rows, 1);
        let context = context.finalize(false);
        assert_eq!(
            context.is_circuit_valid(),
            value == qm31_from_u32s(0, 0, 0, 0) || value == qm31_from_u32s(1, 0, 0, 0)
        );
    }
    let mut context = TraceContext::new(0);
    let bit = guess(&mut context, qm31_from_u32s(1, 0, 0, 0));
    context.require_boolean_once(bit);
    context.require_boolean_once(bit);
    let context = context.finalize(false);
    for invalid in [qm31_from_u32s(2, 0, 0, 0), qm31_from_u32s(1, 1, 0, 0)] {
        let mut altered = context.values().clone();
        altered[bit.idx] = invalid;
        assert!(context.circuit().check(&altered).is_err());
    }
}

#[test]
fn scalar_boolean_memo_only_skips_the_typed_zero_and_one_wires() {
    let mut context = TraceContext::new(0);
    let zero = context.zero();
    let one = context.one();
    let before = context.layout();
    context.require_boolean_once(zero);
    context.require_boolean_once(one);
    assert_eq!(context.layout(), before);
    assert!(context.proven_scalar_booleans.is_empty());

    let private_zero = guess(&mut context, qm31_from_u32s(0, 0, 0, 0));
    let private_one = guess(&mut context, qm31_from_u32s(1, 0, 0, 0));
    context.require_boolean_once(private_zero);
    context.require_boolean_once(private_one);
    assert_eq!(context.layout().eq_rows, 2);
    context.finalize(false).validate_circuit();

    let mut context = TraceContext::new(0);
    let nonboolean_constant = context.constant(qm31_from_u32s(2, 0, 0, 0));
    context.require_boolean_once(nonboolean_constant);
    assert!(!context.finalize(false).is_circuit_valid());
}

fn build_scalar_boolean_memo_fixture<Value: IValue>(context: &mut Context<Value>, flip: bool) {
    let bits = (0..130)
        .map(|index| {
            guess(
                context,
                Value::from_qm31(qm31_from_u32s(u32::from((index & 1 != 0) ^ flip), 0, 0, 0)),
            )
        })
        .collect_vec();
    for _ in 0..3 {
        for &bit in &bits {
            context.require_boolean_once(bit);
        }
    }
    let one = context.one();
    context.require_boolean_once(one);
    assert_eq!(context.layout().sub_rows, bits.len());
    assert_eq!(context.layout().mul_rows, bits.len());
    assert_eq!(context.layout().eq_rows, bits.len());
    assert_eq!(
        context.proven_scalar_booleans.iter().map(|word| word.count_ones() as usize).sum::<usize>(),
        bits.len()
    );
}

#[test]
fn scalar_boolean_memo_is_witness_independent_and_matches_values_only_emission() {
    let mut template = Context::<NoValue>::new(0);
    build_scalar_boolean_memo_fixture(&mut template, false);
    let template = template.finalize(false);
    for flip in [false, true] {
        let mut retained = TraceContext::new(0);
        build_scalar_boolean_memo_fixture(&mut retained, flip);
        let retained = retained.finalize(false);
        retained.validate_circuit();
        assert_eq!(template.circuit(), retained.circuit());

        let mut values_only = ValuesOnlyContext::new(0);
        values_only.build(|context| build_scalar_boolean_memo_fixture(context, flip));
        assert!(values_only.context.circuit.sub.is_empty());
        assert!(values_only.context.circuit.mul.is_empty());
        assert!(values_only.context.circuit.eq.is_empty());
        let finalizing = values_only.finalize_for_cached_topology();
        assert!(finalizing.context.proven_scalar_booleans.is_empty());
        let values_only = finalizing.finish();
        assert_eq!(*values_only.layout(), retained.circuit().layout());
        assert_eq!(values_only.values(), retained.values());
        assert_eq!(values_only.stats(), retained.stats());
    }
}

#[test]
fn scalar_boolean_memo_checks_bounds_and_marks_only_after_successful_emission() {
    let mut context = TraceContext::new(0);
    let before = context.layout();
    let invalid = Var { idx: context.values().len() };
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            context.require_boolean_once(invalid);
        }))
        .is_err()
    );
    assert_eq!(context.layout(), before);
    assert!(context.proven_scalar_booleans.is_empty());

    let bit = guess(&mut context, qm31_from_u32s(2, 0, 0, 0));
    context.assert_eq_on_eval = true;
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            context.require_boolean_once(bit);
        }))
        .is_err()
    );
    assert_eq!(context.layout().eq_rows, 0);
    assert!(context.proven_scalar_booleans.is_empty());
    context.assert_eq_on_eval = false;
    context.require_boolean_once(bit);
    let after_retry = context.layout();
    assert_eq!(after_retry.eq_rows, 1);
    context.require_boolean_once(bit);
    assert_eq!(context.layout(), after_retry);
    assert!(!context.finalize(false).is_circuit_valid());
}

fn build_values_only_parity_fixture(context: &mut Context<stwo::core::fields::qm31::QM31>) {
    let a = context.new_var(qm31_from_u32s(7, 2, 0, 0));
    let b = context.new_var(qm31_from_u32s(3, 1, 0, 0));
    let sum = add(context, a, b);
    let difference = sub(context, sum, b);
    let product = mul(context, difference, context.one());
    let _pointwise = pointwise_mul(context, product, context.one());
    eq(context, difference, a);
    let _permuted = permute(context, &[a, b], |values| vec![values[1], values[0]]);
    let word_a = U32Wrapper::const_u32(context, 0x1122_3344);
    let word_b = U32Wrapper::const_u32(context, 0x5566_7788);
    let _xor = blake::triple_xor(context, word_a, word_b, word_a);
    let base = M31Wrapper::const_m31(context, M31(123));
    let _as_u32 = blake::m31_to_u32(context, base);
    let _g = blake::blake_g_gate(context, word_a, word_b, word_a, word_b, word_a, word_b);
    let _guessed = guess(context, qm31_from_u32s(9, 8, 7, 6));
    let reserved = context.reserve();
    context.set_outputs(&[product]);
    assert_eq!(context.get(reserved), context.get(product));
}

#[test]
fn values_only_assignment_matches_retained_values_and_layout() {
    let mut retained = TraceContext::new(0);
    build_values_only_parity_fixture(&mut retained);
    let retained = retained.finalize(false);
    retained.validate_circuit();

    let mut values_only = ValuesOnlyContext::new(0);
    values_only.build(build_values_only_parity_fixture);
    let finalizing = values_only.finalize_for_cached_topology();
    assert_eq!(finalizing.layout(), retained.circuit().layout());
    let values_only = finalizing.finish();

    assert_eq!(
        values_only.values().iter().copied().collect::<Vec<_>>(),
        retained.values().iter().copied().collect::<Vec<_>>()
    );
    assert_eq!(*values_only.layout(), retained.circuit().layout());
    assert_eq!(values_only.validate_circuit(), Err(crate::context::DiscardedTopologyError));
    assert_eq!(values_only.check_vars_used(), Err(crate::context::DiscardedTopologyError));
}

#[test]
fn values_only_assignment_does_not_retain_emitted_gate_vectors() {
    let mut values_only = ValuesOnlyContext::new(0);
    values_only.build(|context| {
        let left = context.new_var(qm31_from_u32s(1, 2, 3, 4));
        let right = context.new_var(qm31_from_u32s(5, 6, 7, 8));
        for _ in 0..10_000 {
            let _ = pointwise_mul(context, left, right);
        }
        assert!(context.circuit.pointwise_mul.is_empty());
        assert_eq!(context.layout().pointwise_mul_rows, 10_000);
        assert!(context.circuit.add.is_empty());
        assert!(context.circuit.eq.is_empty());
    });
}

#[test]
fn discarded_topology_cannot_be_finalized_or_visited_as_a_circuit() {
    let values_only = ValuesOnlyContext::new(0);
    assert!(std::panic::catch_unwind(|| values_only.context.finalize(false)).is_err());

    let discarded = Circuit::discarded_topology();
    assert!(discarded.check(&[] as &[stwo::core::fields::qm31::QM31]).is_err());
    assert!(std::panic::catch_unwind(|| discarded.visit_all_gates(|_| {})).is_err());
    assert!(std::panic::catch_unwind(|| discarded.check_yields()).is_err());
}

#[test]
fn chunked_witness_keeps_values_and_variable_indices() {
    let mut context = TraceContext::default();
    let original = qm31_from_u32s(7, 0, 0, 0);
    while context.values().len() < VALUES_PER_CHUNK {
        context.new_var(original);
    }
    let next = qm31_from_u32s(9, 2, 3, 4);
    let inserted = context.new_var(next);
    assert_eq!(inserted.idx, VALUES_PER_CHUNK);
    assert_eq!(context.values().len(), VALUES_PER_CHUNK + 1);
    assert_eq!(context.get(Var { idx: 3 }), original);
    assert_eq!(context.get(Var { idx: VALUES_PER_CHUNK - 1 }), original);
    assert_eq!(context.get(inserted), next);
}

#[test]
fn chunked_values_preserve_order_mutation_and_bounds() {
    let mut values = ChunkedValues::default();
    assert!(values.is_empty());
    assert_eq!(values.capacity(), 0);
    let count = 2 * VALUES_PER_CHUNK + 3;
    for i in 0..count {
        values.push(i);
    }
    assert_eq!(values.len(), count);
    assert!(values.capacity() >= count);
    assert!(values.capacity() < count + VALUES_PER_CHUNK);
    assert!(values.iter().copied().eq(0..count));
    for idx in [0, VALUES_PER_CHUNK - 1, VALUES_PER_CHUNK, 2 * VALUES_PER_CHUNK - 1, count - 1] {
        assert_eq!(values[idx], idx);
        values[idx] += 1;
        assert_eq!(values[idx], idx + 1);
    }
    assert!(std::panic::catch_unwind(|| values[count]).is_err());
    assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| values[count] = 0)).is_err());
}

#[test]
fn views_match_contiguous_and_chunked_values() {
    let contiguous =
        (0..VALUES_PER_CHUNK + 2).map(|i| qm31_from_u32s(i as u32, 1, 2, 3)).collect::<Vec<_>>();
    let mut chunked = ChunkedValues::default();
    for value in contiguous.iter().copied() {
        chunked.push(value);
    }
    let from_slice = ValuesView::from(contiguous.as_slice());
    let from_vec = ValuesView::from(&contiguous);
    let from_chunks = ValuesView::from(&chunked);
    assert_eq!(from_slice.len(), from_chunks.len());
    assert!(!from_chunks.is_empty());
    for i in 0..contiguous.len() {
        assert_eq!(from_slice[i], from_chunks[i]);
        assert_eq!(from_vec[i], from_chunks[i]);
    }
    let empty: [stwo::core::fields::qm31::QM31; 0] = [];
    assert!(ValuesView::from(&empty).is_empty());
    assert!(std::panic::catch_unwind(|| from_slice[contiguous.len()]).is_err());
    assert!(std::panic::catch_unwind(|| from_chunks[contiguous.len()]).is_err());
}

#[test]
fn no_value_and_reserved_outputs_work_across_witness_chunks() {
    let mut context = Context::<NoValue>::default();
    while context.values().len() < VALUES_PER_CHUNK - 1 {
        context.new_var(NoValue);
    }
    let before = context.reserve();
    let after = context.reserve();
    let source = context.new_var(NoValue);
    assert_eq!(before.idx, VALUES_PER_CHUNK - 1);
    assert_eq!(after.idx, VALUES_PER_CHUNK);
    context.set_outputs(&[source, source]);
    assert_eq!(context.get(before), NoValue);
    assert_eq!(context.get(after), NoValue);
    context.finalize(false);
}

#[test]
fn test_set_outputs() {
    let mut context = TraceContext::default();

    let a = context.constant(qm31_from_u32s(3, 0, 0, 0));

    let reserved0 = context.reserve();
    let reserved1 = context.reserve();
    context.set_outputs(&[a, a]);
    assert_eq!(context.get(reserved0), qm31_from_u32s(3, 0, 0, 0));
    assert_eq!(context.get(reserved1), qm31_from_u32s(3, 0, 0, 0));

    for (actual, expected) in
        context.circuit.output.iter().zip_eq([U_VAR_IDX, reserved0.idx, reserved1.idx])
    {
        assert_eq!(actual.in0, expected);
    }
    let context = context.finalize(false);
    context.circuit().check_yields();

    context.validate_circuit();
}

#[test]
#[should_panic(expected = "were never assigned")]
fn test_unfulfilled_reservation_panics_at_finalize() {
    let mut context = TraceContext::default();
    context.reserve();
    context.finalize(false);
}

#[test]
#[cfg(debug_assertions)]
#[should_panic(expected = "read of reserved variable")]
fn test_read_before_fulfill_panics_in_debug() {
    let mut context = TraceContext::default();
    let r = context.reserve();
    context.get(r);
}

#[test]
fn compact_guesses_preserve_kind_index_and_order_across_chunks() {
    assert_eq!(std::mem::size_of::<CompactGuessVar>(), 8);
    let mut guesses = GuessVars::default();
    let make_guess = |i| match i % 3 {
        0 => GuessVar::M31(Var { idx: i }),
        1 => GuessVar::QM31(Var { idx: i }),
        _ => GuessVar::U16(Var { idx: i }),
    };
    let count = 2 * GUESSED_VARS_PER_CHUNK + 3;
    for i in 0..count {
        guesses.push(make_guess(i));
    }
    assert!(guesses.into_iter().eq((0..count).map(make_guess)));

    let max = usize::try_from(u32::MAX).unwrap();
    for make in [GuessVar::M31 as fn(Var) -> GuessVar, GuessVar::QM31, GuessVar::U16] {
        let var = Var { idx: max };
        assert!(CompactGuessVar::from_guess(make(var)).into_guess() == make(var));
    }
}

#[cfg(target_pointer_width = "64")]
#[test]
fn compact_guesses_reject_an_unrepresentable_address_for_every_kind() {
    let too_large = usize::try_from(u32::MAX).unwrap() + 1;
    for make in [GuessVar::M31 as fn(Var) -> GuessVar, GuessVar::QM31, GuessVar::U16] {
        assert!(
            std::panic::catch_unwind(|| {
                let mut guesses = GuessVars::default();
                guesses.push(make(Var { idx: too_large }));
            })
            .is_err()
        );
    }
}

#[test]
fn mixed_guesses_across_chunks_keep_their_finalization_constraints() {
    let mut context = TraceContext::default();
    let mut expected_m31 = Vec::new();
    let mut expected_qm31 = Vec::new();
    let mut expected_u16 = Vec::new();
    for i in 0..GUESSED_VARS_PER_CHUNK + 3 {
        let value =
            if i % 3 == 1 { qm31_from_u32s(1, 2, 3, 4) } else { qm31_from_u32s(42, 0, 0, 0) };
        let var = context.new_var(value);
        let guess = match i % 3 {
            0 => {
                expected_m31.push((var.idx, 1, var.idx));
                GuessVar::M31(var)
            }
            1 => {
                expected_qm31.push((var.idx, 0, var.idx));
                GuessVar::QM31(var)
            }
            _ => {
                expected_u16.push((var.idx, var.idx));
                GuessVar::U16(var)
            }
        };
        context.guessed_vars.as_mut().unwrap().push(guess);
    }
    context.finalize_guessed_vars();
    assert!(context.guessed_vars.is_none());
    assert_eq!(
        context.circuit.pointwise_mul.iter().map(|g| (g.in0, g.in1, g.out)).collect_vec(),
        expected_m31,
    );
    assert_eq!(
        context
            .circuit
            .add
            .iter()
            .map(|g| {
                let [in0, in1, out] = g.addresses();
                (in0, in1, out)
            })
            .collect_vec(),
        expected_qm31,
    );
    assert_eq!(
        context.circuit.m31_to_u32.iter().map(|g| (g.input, g.out)).collect_vec(),
        expected_u16,
    );
    assert!(context.is_circuit_valid());
}

#[test]
fn compact_m31_guess_still_rejects_non_base_field_values() {
    let mut context = TraceContext::default();
    let var = context.new_var(qm31_from_u32s(1, 2, 0, 0));
    context.guessed_vars.as_mut().unwrap().push(GuessVar::M31(var));
    context.finalize_guessed_vars();
    assert!(!context.is_circuit_valid());
}

/// Builds a circuit with a single `U16` guess holding `value`, finalizes the guessed
/// variables, and returns the result of checking the resulting constraints.
fn check_u16_guess(value: u32) -> Result<(), String> {
    let mut context = TraceContext::default();
    let var = context.new_var(qm31_from_u32s(value, 0, 0, 0));
    context.guessed_vars.as_mut().unwrap().push(GuessVar::U16(var));
    context.finalize_guessed_vars();
    context.circuit.check(context.values())
}

#[test]
fn test_u16_guess_accepts_16_bit_values() {
    // Zero, a generic value, and the largest 16-bit value all satisfy the constraint.
    for value in [0, 12345, 0xFFFF] {
        assert!(check_u16_guess(value).is_ok(), "value {value} should be accepted");
    }
}

#[test]
fn test_u16_guess_rejects_out_of_range_values() {
    // Anything that does not fit in 16 bits has a non-zero high limb after `m31_to_u32`,
    // so the `x == m31_to_u32(x)` constraint fails.
    for value in [0x1_0000, 70_000] {
        assert!(check_u16_guess(value).is_err(), "value {value} should be rejected");
    }
}

#[test]
fn test_zero_and_one() {
    let mut context = TraceContext::default();

    let zero = context.constant(0.into());
    let one = context.constant(1.into());

    assert_eq!(context.zero().idx, zero.idx);
    assert_eq!(context.one().idx, one.idx);
}
