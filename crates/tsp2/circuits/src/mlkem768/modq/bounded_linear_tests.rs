use super::*;
use crate::cost_trace::GateCounts;
use crate::hash::sha384::{Byte, private_bytes};
use circuit_common::N_RESERVED;
use circuits::ivalue::NoValue;

fn coefficient<V: IValue>(q: &mut Context<V>, value: u16) -> B {
    let bytes: [Byte; 2] = private_bytes(q, &value.to_le_bytes()).try_into().unwrap();
    std::array::from_fn(|index| bytes[index / 8][7 - index % 8])
}

fn finish<V: IValue>(mut q: Context<V>) -> circuits::context::FinalizedContext<V> {
    let zero = q.zero();
    q.set_outputs(&[zero; N_RESERVED]);
    q.finalize(false)
}

fn old_add<V: IValue>(q: &mut Context<V>, left: B, right: B) -> B {
    let left = extend(q, left);
    let right = extend(q, right);
    let sum = add(q, left, right);
    red_known_boolean(q, sum)
}

fn old_sub<V: IValue>(q: &mut Context<V>, left: B, right: B) -> B {
    let modulus = qbits(q);
    let left = extend(q, left);
    let right = extend(q, right);
    let sum = add(q, modulus, left);
    let (difference, borrow) = subw(q, sum, right);
    let zero = c(q, false);
    eq(q, borrow, zero);
    red_known_boolean(q, difference)
}

fn require_coefficient<V: IValue>(q: &mut Context<V>, actual: B, expected: u16) {
    let expected = coefficient(q, expected);
    for index in 0..ML_KEM768_POLYNOMIAL_COEFFICIENT_BITS {
        eq(q, actual[index], expected[index]);
    }
}

#[test]
fn add_sub_match_integer_reference_at_boundaries_and_random_samples() {
    let mut q = Context::<QM31>::new(N_RESERVED);
    let mut samples = vec![
        (0, 0),
        (0, 3328),
        (3328, 0),
        (3328, 3328),
        (1, 3328),
        (1664, 1665),
        (1664, 1664),
        (1, 2),
        (2, 1),
    ];
    let mut state = 0x38a2_981b_u32;
    for _ in 0..256 {
        state = state.wrapping_mul(1664525).wrapping_add(1013904223);
        let left = (state % 3329) as u16;
        state = state.wrapping_mul(1664525).wrapping_add(1013904223);
        samples.push((left, (state % 3329) as u16));
    }
    for (left_value, right_value) in samples {
        let left = coefficient(&mut q, left_value);
        let right = coefficient(&mut q, right_value);
        let sum = constrain_mlkem768_add_mod_q(&mut q, left, right);
        let difference = constrain_mlkem768_sub_mod_q(&mut q, left, right);
        require_coefficient(&mut q, sum, (left_value + right_value) % 3329);
        require_coefficient(&mut q, difference, (left_value + 3329 - right_value) % 3329);
    }
    assert!(finish(q).is_circuit_valid());
}

#[test]
fn add_sub_agree_with_previous_bitwise_relation() {
    let mut q = Context::<QM31>::new(N_RESERVED);
    for (left_value, right_value) in [(0, 0), (0, 3328), (3328, 0), (3328, 3328), (1664, 1665)] {
        let left = coefficient(&mut q, left_value);
        let right = coefficient(&mut q, right_value);
        let left = in_(&mut q, left);
        let right = in_(&mut q, right);
        let sum = constrain_mlkem768_add_mod_q_known_canonical(&mut q, left, right);
        let difference = constrain_mlkem768_sub_mod_q_known_canonical(&mut q, left, right);
        let old_sum = old_add(&mut q, left, right);
        let old_difference = old_sub(&mut q, left, right);
        for index in 0..ML_KEM768_POLYNOMIAL_COEFFICIENT_BITS {
            eq(&mut q, sum[index], old_sum[index]);
            eq(&mut q, difference[index], old_difference[index]);
        }
    }
    assert!(finish(q).is_circuit_valid());
}

fn manual_sum_is_valid(left_value: u16, right_value: u16, carry: u32, remainder: u32) -> bool {
    let mut q = Context::<QM31>::new(N_RESERVED);
    let left = coefficient(&mut q, left_value);
    let right = coefficient(&mut q, right_value);
    let left = in_(&mut q, left);
    let right = in_(&mut q, right);
    let left = pack_coefficient(&mut q, left);
    let right = pack_coefficient(&mut q, right);
    let sum = eval!(&mut q, (left) + (right));
    let _ = constrain_sum_witness(&mut q, sum, carry, remainder);
    finish(q).is_circuit_valid()
}

fn manual_difference_is_valid(
    left_value: u16,
    right_value: u16,
    borrow: u32,
    remainder: u32,
) -> bool {
    let mut q = Context::<QM31>::new(N_RESERVED);
    let left = coefficient(&mut q, left_value);
    let right = coefficient(&mut q, right_value);
    let left = in_(&mut q, left);
    let right = in_(&mut q, right);
    let left = pack_coefficient(&mut q, left);
    let right = pack_coefficient(&mut q, right);
    let _ = constrain_difference_witness(&mut q, left, right, borrow, remainder);
    finish(q).is_circuit_valid()
}

#[test]
fn rejects_forged_carry_borrow_and_noncanonical_remainders() {
    assert!(manual_sum_is_valid(3328, 3328, 1, 3327));
    assert!(!manual_sum_is_valid(3328, 3328, 0, 3327));
    assert!(!manual_sum_is_valid(3328, 3328, 1, 3326));
    assert!(!manual_sum_is_valid(3328, 3328, 2, 3327));
    assert!(!manual_sum_is_valid(1664, 1665, 0, 3329));
    let inverse_modulus = M31::from(u32::from(ML_KEM768_Q)).inverse().0;
    // These satisfy the product equation in M31 and are rejected only
    // because the carry/borrow is not Boolean.
    assert!(!manual_sum_is_valid(1, 0, inverse_modulus, 0));
    assert!(manual_difference_is_valid(1, 2, 1, 3328));
    assert!(!manual_difference_is_valid(1, 2, 0, 3328));
    assert!(!manual_difference_is_valid(1, 2, 1, 3327));
    assert!(!manual_difference_is_valid(1, 2, 2, 3328));
    assert!(!manual_difference_is_valid(1, 1, 1, 3329));
    assert!(!manual_difference_is_valid(0, 1, inverse_modulus, 0));
}

#[test]
fn rejects_nonboolean_and_changed_internal_witnesses() {
    for subtract in [false, true] {
        let mut q = Context::<QM31>::new(N_RESERVED);
        let left = coefficient(&mut q, 1);
        let right = coefficient(&mut q, 2);
        let left = in_(&mut q, left);
        let right = in_(&mut q, right);
        let left = pack_coefficient(&mut q, left);
        let right = pack_coefficient(&mut q, right);
        let (carry, remainder) = if subtract {
            constrain_difference_witness(&mut q, left, right, 1, 3328)
        } else {
            let sum = eval!(&mut q, (left) + (right));
            constrain_sum_witness(&mut q, sum, 0, 3)
        };
        let finalized = finish(q);
        assert!(finalized.is_circuit_valid());
        for wire in [carry, remainder[0], remainder[11]] {
            let mut changed = finalized.values().clone();
            changed[wire.idx] = QM31::from(2_u32);
            assert!(finalized.circuit().check(&changed).is_err());
        }
    }
}

#[test]
fn checked_add_sub_reject_noncanonical_operands() {
    for subtract in [false, true] {
        let mut q = Context::<QM31>::new(N_RESERVED);
        let left = coefficient(&mut q, 3329);
        let right = coefficient(&mut q, 1);
        if subtract {
            let _ = constrain_mlkem768_sub_mod_q(&mut q, left, right);
        } else {
            let _ = constrain_mlkem768_add_mod_q(&mut q, left, right);
        }
        assert!(!finish(q).is_circuit_valid());
    }
}

fn topology<V: IValue>(
    left_value: u16,
    right_value: u16,
) -> circuits::context::FinalizedContext<V> {
    let mut q = Context::<V>::new(N_RESERVED);
    let left = coefficient(&mut q, left_value);
    let right = coefficient(&mut q, right_value);
    let _ = constrain_mlkem768_add_mod_q(&mut q, left, right);
    let _ = constrain_mlkem768_sub_mod_q(&mut q, left, right);
    finish(q)
}

#[test]
fn topology_is_identical_across_carry_borrow_and_no_value_mode() {
    let reference = topology::<NoValue>(0, 0);
    for (left, right) in [(0, 0), (3328, 3328), (1, 2), (2, 1)] {
        let assignment = topology::<QM31>(left, right);
        assert!(assignment.is_circuit_valid());
        assert_eq!(reference.circuit(), assignment.circuit());
    }
}

#[test]
fn bounded_add_sub_remove_repeated_bitwise_reduction_cost() {
    for subtract in [false, true] {
        let measure = |previous| {
            let mut q = Context::<NoValue>::new(N_RESERVED);
            let left = coefficient(&mut q, 3328);
            let right = coefficient(&mut q, 1);
            let left = in_(&mut q, left);
            let right = in_(&mut q, right);
            match (subtract, previous) {
                (false, false) => {
                    constrain_mlkem768_add_mod_q_known_canonical(&mut q, left, right);
                }
                (true, false) => {
                    constrain_mlkem768_sub_mod_q_known_canonical(&mut q, left, right);
                }
                (false, true) => {
                    old_add(&mut q, left, right);
                }
                (true, true) => {
                    old_sub(&mut q, left, right);
                }
            }
            GateCounts::capture(&q)
        };
        let current = measure(false);
        let previous = measure(true);
        eprintln!(
            "TSP2_MODQ_LINEAR subtract={subtract} previous_gates={} current_gates={} previous_rows={} current_rows={}",
            previous.gate_total, current.gate_total, previous.qm31_ops_rows, current.qm31_ops_rows,
        );
        assert!(current.gate_total * 4 < previous.gate_total);
        assert!(current.qm31_ops_rows * 4 < previous.qm31_ops_rows);
    }
}
