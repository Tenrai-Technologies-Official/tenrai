use super::*;
use crate::cost_trace::GateCounts;
use crate::hash::sha384::{Byte, private_bytes};
use circuit_common::N_RESERVED;
use circuits::ivalue::NoValue;

// Original bitwise multiplier, retained only as an independent
// regression reference for the bounded product relation.
fn mulbits<V: IValue>(q: &mut Context<V>, l: B, r: B) -> [Bit; 24] {
    let zero = c(q, false);
    let mut product = [zero; 24];
    for i in 0..12 {
        for j in 0..12 {
            let term = a(q, l[i], r[j]);
            let shifted = std::array::from_fn(|bit| if bit == i + j { term } else { zero });
            product = add(q, product, shifted);
        }
    }
    product
}

fn coefficient<V: IValue>(q: &mut Context<V>, value: u16) -> B {
    let bytes: [Byte; 2] = private_bytes(q, &value.to_le_bytes()).try_into().unwrap();
    std::array::from_fn(|index| bytes[index / 8][7 - index % 8])
}

fn finish<V: IValue>(mut q: Context<V>) -> circuits::context::FinalizedContext<V> {
    let zero = q.zero();
    q.set_outputs(&[zero; N_RESERVED]);
    q.finalize(false)
}

#[test]
fn bounded_product_matches_integer_reference_at_boundaries_and_samples() {
    let mut q = Context::<QM31>::new(N_RESERVED);
    let mut samples = vec![
        (0, 0),
        (0, 3328),
        (1, 3328),
        (2, 3328),
        (3328, 3328),
        (1664, 1665),
    ];
    samples.extend((0_u16..64).map(|i| ((i * 313 + 19) % 3329, (i * 271 + 7) % 3329)));
    for (a, b) in samples {
        let left = coefficient(&mut q, a);
        let right = coefficient(&mut q, b);
        let result = constrain_mlkem768_mul_mod_q(&mut q, left, right);
        let expected = coefficient(&mut q, ((u32::from(a) * u32::from(b)) % 3329) as u16);
        for index in 0..ML_KEM768_POLYNOMIAL_COEFFICIENT_BITS {
            eq(&mut q, result[index], expected[index]);
        }
    }
    assert!(finish(q).is_circuit_valid());
}

#[test]
fn bounded_product_agrees_with_previous_bitwise_relation() {
    let mut q = Context::<QM31>::new(N_RESERVED);
    for (a, b) in [(0, 3328), (1, 1), (2047, 3071), (3328, 3328)] {
        let left = coefficient(&mut q, a);
        let right = coefficient(&mut q, b);
        let packed = constrain_mlkem768_mul_mod_q(&mut q, left, right);
        let left = in_(&mut q, left);
        let right = in_(&mut q, right);
        let bits = mulbits(&mut q, left, right);
        let previous = red(&mut q, bits);
        for index in 0..ML_KEM768_POLYNOMIAL_COEFFICIENT_BITS {
            eq(&mut q, packed[index], previous[index]);
        }
    }
    assert!(finish(q).is_circuit_valid());
}

#[test]
fn trusted_product_matches_the_checked_boundary_relation() {
    let mut q = Context::<QM31>::new(N_RESERVED);
    for (a, b) in [(0, 0), (1, 3328), (1664, 1665), (3328, 3328)] {
        let left = coefficient(&mut q, a);
        let right = coefficient(&mut q, b);
        let checked_left = in_(&mut q, left);
        let checked_right = in_(&mut q, right);
        let trusted =
            constrain_mlkem768_mul_mod_q_known_canonical(&mut q, checked_left, checked_right);
        let public = constrain_mlkem768_mul_mod_q(&mut q, left, right);
        for index in 0..ML_KEM768_POLYNOMIAL_COEFFICIENT_BITS {
            eq(&mut q, trusted[index], public[index]);
        }
    }
    assert!(finish(q).is_circuit_valid());
}

#[test]
fn rejects_noncanonical_inputs_and_nonboolean_wires() {
    let mut q = Context::<QM31>::new(N_RESERVED);
    let left = coefficient(&mut q, 3329);
    let right = coefficient(&mut q, 1);
    let _ = constrain_mlkem768_mul_mod_q(&mut q, left, right);
    assert!(!finish(q).is_circuit_valid());

    let mut q = Context::<QM31>::new(N_RESERVED);
    let mut left = coefficient(&mut q, 0);
    left[0] = guess(&mut q, QM31::from(2_u32));
    let right = coefficient(&mut q, 1);
    let _ = constrain_mlkem768_mul_mod_q(&mut q, left, right);
    assert!(!finish(q).is_circuit_valid());
}

fn manual_witness_is_valid(quotient: u32, remainder: u32) -> bool {
    let mut q = Context::<QM31>::new(N_RESERVED);
    let left = coefficient(&mut q, 3328);
    let right = coefficient(&mut q, 3328);
    let product = canonical_product(&mut q, left, right);
    let _ = constrain_product_witness(&mut q, product, quotient, remainder);
    finish(q).is_circuit_valid()
}

fn constrain_product_witness_with_canonical_quotient<V: IValue>(
    q: &mut Context<V>,
    product: Var,
    quotient_value: u32,
    remainder_value: u32,
) -> (B, B) {
    let quotient = witness_canonical_coefficient(q, quotient_value);
    let remainder = witness_canonical_coefficient(q, remainder_value);
    let quotient_packed = pack_coefficient(q, quotient);
    let remainder_packed = pack_coefficient(q, remainder);
    let modulus = *M31Wrapper::const_m31(q, M31::from(u32::from(ML_KEM768_Q))).raw();
    let computed = eval!(q, ((quotient_packed) * (modulus)) + (remainder_packed));
    eq(q, product, computed);
    (quotient, remainder)
}

fn product_witness_cost(canonical_quotient: bool) -> GateCounts {
    let mut q = Context::<NoValue>::new(N_RESERVED);
    let left = coefficient(&mut q, 3328);
    let right = coefficient(&mut q, 3328);
    let product = canonical_product(&mut q, left, right);
    if canonical_quotient {
        let _ = constrain_product_witness_with_canonical_quotient(&mut q, product, 3327, 1);
    } else {
        let _ = constrain_product_witness(&mut q, product, 3327, 1);
    }
    GateCounts::capture(&q)
}

#[test]
fn rejects_forged_quotient_and_remainder_even_with_consistent_intermediates() {
    assert!(manual_witness_is_valid(3327, 1));
    assert!(!manual_witness_is_valid(3328, 1));
    assert!(!manual_witness_is_valid(3327, 2));
    // Same integer sum as the valid witness, but the remainder is not
    // canonical. This must not be accepted as an alternate opening.
    assert!(!manual_witness_is_valid(3326, 3330));
    assert!(!manual_witness_is_valid(4095, 1));
}

#[test]
fn implied_quotient_bound_removes_only_the_redundant_comparator() {
    let candidate = product_witness_cost(false);
    let canonical_quotient = product_witness_cost(true);
    eprintln!(
        "TSP2_KPKE_QUOTIENT_BOUND candidate_gates={} canonical_quotient_gates={} candidate_rows={} canonical_quotient_rows={}",
        candidate.gate_total,
        canonical_quotient.gate_total,
        candidate.qm31_ops_rows,
        canonical_quotient.qm31_ops_rows,
    );
    assert!(candidate.gate_total < canonical_quotient.gate_total);
    assert!(candidate.n_vars < canonical_quotient.n_vars);
    assert!(candidate.qm31_ops_rows < canonical_quotient.qm31_ops_rows);
}

#[test]
fn changed_internal_quotient_or_remainder_wire_is_rejected() {
    let mut q = Context::<QM31>::new(N_RESERVED);
    let left = coefficient(&mut q, 3328);
    let right = coefficient(&mut q, 3328);
    let product = canonical_product(&mut q, left, right);
    let (quotient, remainder) = constrain_product_witness(&mut q, product, 3327, 1);
    let q = finish(q);
    assert!(q.is_circuit_valid());
    for wire in [quotient[0], remainder[0]] {
        let mut changed = q.values().clone();
        changed[wire.idx] = QM31::from(2_u32);
        assert!(q.circuit().check(&changed).is_err());
    }
}

fn topology<V: IValue>(left: u16, right: u16) -> circuits::context::FinalizedContext<V> {
    let mut q = Context::<V>::new(N_RESERVED);
    let left = coefficient(&mut q, left);
    let right = coefficient(&mut q, right);
    let _ = constrain_mlkem768_mul_mod_q(&mut q, left, right);
    finish(q)
}

#[test]
fn topology_is_independent_of_witness_values_and_no_value_mode() {
    let reference = topology::<NoValue>(0, 0);
    let zero = topology::<QM31>(0, 0);
    let maximum = topology::<QM31>(3328, 3328);
    assert!(zero.is_circuit_valid());
    assert!(maximum.is_circuit_valid());
    assert_eq!(reference.circuit(), zero.circuit());
    assert_eq!(reference.circuit(), maximum.circuit());
}
