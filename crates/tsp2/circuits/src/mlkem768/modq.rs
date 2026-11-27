use crate::{
    hash::sha384::Bit,
    mlkem768::public_key::{ML_KEM768_POLYNOMIAL_COEFFICIENT_BITS, ML_KEM768_Q},
};
use circuits::{
    context::{Context, Var},
    eval,
    ivalue::IValue,
    ops::{eq, guess},
    wrappers::M31Wrapper,
};
use stwo::core::fields::{
    m31::{M31, P as M31_MODULUS},
    qm31::QM31,
};
type B = [Bit; ML_KEM768_POLYNOMIAL_COEFFICIENT_BITS];
type R = [Bit; 13];

fn subw<V: IValue, const N: usize>(
    q: &mut Context<V>,
    l: [Bit; N],
    r: [Bit; N],
) -> ([Bit; N], Bit) {
    let mut k = c(q, false);
    let z = std::array::from_fn(|i| {
        let d = x(q, l[i], r[i]);
        let v = x(q, d, k);
        let rb = o(q, r[i], k);
        let not_l = n(q, l[i]);
        let u = a(q, not_l, rb);
        let w = a(q, r[i], k);
        k = o(q, u, w);
        v
    });
    (z, k)
}
pub(crate) fn constrain_mlkem768_sub_mod_q<V: IValue>(q: &mut Context<V>, l: B, r: B) -> B {
    let l = in_(q, l);
    let r = in_(q, r);
    constrain_mlkem768_sub_mod_q_known_canonical(q, l, r)
}

/// Subtracts two values which have already been proved Boolean and canonical.
/// See [`constrain_mlkem768_add_mod_q_known_canonical`] for the boundary
/// discipline: this is an internal optimization, not an unchecked API.
pub(crate) fn constrain_mlkem768_sub_mod_q_known_canonical<V: IValue>(
    q: &mut Context<V>,
    l: B,
    r: B,
) -> B {
    let left = pack_coefficient(q, l);
    let right = pack_coefficient(q, r);
    let left_value = q.get(left).m31_to_u32().unpack_u32();
    let right_value = q.get(right).m31_to_u32().unpack_u32();
    let borrow_value = u32::from(left_value < right_value);
    let remainder_value =
        (i64::from(left_value) - i64::from(right_value)).rem_euclid(i64::from(ML_KEM768_Q)) as u32;
    constrain_difference_witness(q, left, right, borrow_value, remainder_value).1
}

fn c<V: IValue>(x: &mut Context<V>, v: bool) -> Bit {
    M31Wrapper::const_m31(x, M31::from(u32::from(v)))
        .raw()
        .to_owned()
}
fn n<V: IValue>(x: &mut Context<V>, v: Bit) -> Bit {
    let o = x.one();
    eval!(x, (o) - (v))
}
fn a<V: IValue>(x: &mut Context<V>, l: Bit, r: Bit) -> Bit {
    eval!(x, (l) * (r))
}
fn o<V: IValue>(x: &mut Context<V>, l: Bit, r: Bit) -> Bit {
    let p = a(x, l, r);
    eval!(x, ((l) + (r)) - (p))
}
fn x<V: IValue>(q: &mut Context<V>, l: Bit, r: Bit) -> Bit {
    crate::hash::sha384::bit_xor(q, l, r)
}

fn s<V: IValue>(q: &mut Context<V>, b: Bit, t: Bit, f: Bit) -> Bit {
    let u = a(q, b, t);
    let nb = n(q, b);
    let v = a(q, nb, f);
    eval!(q, (u) + (v))
}
fn booleans<V: IValue>(q: &mut Context<V>, v: &[Bit]) {
    for b in v {
        q.require_boolean_once(*b);
    }
}
fn qbits<V: IValue>(x: &mut Context<V>) -> R {
    std::array::from_fn(|i| c(x, ((ML_KEM768_Q >> i) & 1) != 0))
}
fn extend<V: IValue>(x: &mut Context<V>, v: B) -> R {
    let z = c(x, false);
    std::array::from_fn(|i| if i < 12 { v[i] } else { z })
}

fn in_<V: IValue>(q: &mut Context<V>, b: B) -> B {
    booleans(q, &b);
    let l = less(q, b);
    let o = c(q, true);
    eq(q, l, o);
    b
}
pub(crate) fn constrain_mlkem768_canonical_coefficient<V: IValue>(q: &mut Context<V>, b: B) -> B {
    in_(q, b)
}
pub(crate) fn constrain_mlkem768_add_mod_q<V: IValue>(q: &mut Context<V>, l: B, r: B) -> B {
    let l = in_(q, l);
    let r = in_(q, r);
    constrain_mlkem768_add_mod_q_known_canonical(q, l, r)
}

/// Adds two values which have already been proved Boolean and canonical.
///
/// Callers establish the operand range before entering this function. The
/// fresh remainder is checked independently and the carry is Boolean.
pub(crate) fn constrain_mlkem768_add_mod_q_known_canonical<V: IValue>(
    q: &mut Context<V>,
    l: B,
    r: B,
) -> B {
    let left = pack_coefficient(q, l);
    let right = pack_coefficient(q, r);
    let sum = eval!(q, (left) + (right));
    let value = q.get(sum).m31_to_u32().unpack_u32();
    constrain_sum_witness(
        q,
        sum,
        value / u32::from(ML_KEM768_Q),
        value % u32::from(ML_KEM768_Q),
    )
    .1
}
#[cfg(test)]
#[test]
fn host_modq_vectors() {
    let q = 3329u32;
    assert_eq!((3328 + 1) % q, 0);
    assert_eq!((1 + q - 2) % q, q - 1);
    assert_eq!((3328 * 3328) % q, 1);
}

fn add<V: IValue, const N: usize>(q: &mut Context<V>, l: [Bit; N], r: [Bit; N]) -> [Bit; N] {
    let z = c(q, false);
    let mut k = z;
    let out = std::array::from_fn(|i| {
        let d = x(q, l[i], r[i]);
        let v = x(q, d, k);
        let u = a(q, l[i], r[i]);
        let w = a(q, k, d);
        k = o(q, u, w);
        v
    });
    eq(q, k, z);
    out
}
fn red<V: IValue, const N: usize>(q: &mut Context<V>, v: [Bit; N]) -> B {
    booleans(q, &v);
    red_known_boolean(q, v)
}

/// Reduce handles already constrained to Boolean values. Use `red` for
/// new witness handles.
fn red_known_boolean<V: IValue, const N: usize>(q: &mut Context<V>, v: [Bit; N]) -> B {
    let z = c(q, false);
    let mut r = [z; 13];
    for j in (0..N).rev() {
        let w: R = std::array::from_fn(|i| if i == 0 { v[j] } else { r[i - 1] });
        r = once(q, w)
    }
    eq(q, r[12], z);
    r[..12].try_into().expect("fixed")
}

fn less<V: IValue, const N: usize>(q: &mut Context<V>, v: [Bit; N]) -> Bit {
    let mut e = c(q, true);
    let mut l = c(q, false);
    for i in (0..N).rev() {
        let qb = i < 12 && ((ML_KEM768_Q >> i) & 1) != 0;
        let nv = n(q, v[i]);
        if qb {
            let h = a(q, e, nv);
            l = o(q, l, h)
        }
        let m = if qb { v[i] } else { nv };
        e = a(q, e, m)
    }
    l
}
fn once<V: IValue>(q: &mut Context<V>, v: R) -> R {
    let l = less(q, v);
    let g = n(q, l);
    let m = qbits(q);
    let (d, b) = subw(q, v, m);
    eq(q, b, l);
    let z: R = std::array::from_fn(|i| s(q, g, d[i], v[i]));
    let z0 = c(q, false);
    eq(q, z[12], z0);
    let zl = less(q, z);
    let z1 = c(q, true);
    eq(q, zl, z1);
    z
}

pub(crate) fn constrain_mlkem768_mul_mod_q<V: IValue>(q: &mut Context<V>, l: B, r: B) -> B {
    let l = in_(q, l);
    let r = in_(q, r);
    constrain_mlkem768_mul_mod_q_known_canonical(q, l, r)
}

/// Multiplies two values which have already been proved Boolean and
/// canonical. This skips only duplicate operand checks. The fresh quotient is
/// Boolean; the fresh remainder is Boolean and canonical.
pub(crate) fn constrain_mlkem768_mul_mod_q_known_canonical<V: IValue>(
    q: &mut Context<V>,
    l: B,
    r: B,
) -> B {
    let product = canonical_product_known_canonical(q, l, r);
    // This calculation supplies witness values.
    // Boolean and range checks and the product equation enforce the relation.
    // The topology is independent of those values.
    let value = q.get(product).m31_to_u32().unpack_u32();
    let (_, remainder) = constrain_product_witness(
        q,
        product,
        value / u32::from(ML_KEM768_Q),
        value % u32::from(ML_KEM768_Q),
    );
    remainder
}

/// Packs little-endian boolean wires into one base-field value.
fn pack_coefficient<V: IValue>(q: &mut Context<V>, bits: B) -> Var {
    let mut value = q.zero();
    for (index, bit) in bits.into_iter().enumerate() {
        let weight = *M31Wrapper::const_m31(q, M31::from(1_u32 << index)).raw();
        let term = eval!(q, (bit) * (weight));
        value = eval!(q, (value) + (term));
    }
    value
}

/// Both operands are constrained before their shared wires enter the product.
fn canonical_product<V: IValue>(q: &mut Context<V>, l: B, r: B) -> Var {
    let l = in_(q, l);
    let r = in_(q, r);
    canonical_product_known_canonical(q, l, r)
}

/// Packs already checked canonical operands into their integer product.
fn canonical_product_known_canonical<V: IValue>(q: &mut Context<V>, l: B, r: B) -> Var {
    let left = pack_coefficient(q, l);
    let right = pack_coefficient(q, r);
    eval!(q, (left) * (right))
}

/// Guess 12 Boolean witness bits.
fn witness_boolean_coefficient<V: IValue>(q: &mut Context<V>, value: u32) -> B {
    let bits = std::array::from_fn(|index| {
        let bit = (value >> index) & 1;
        guess(q, V::from_qm31(QM31::from(bit)))
    });
    booleans(q, &bits);
    bits
}

/// Guess 12 bits, then constrain them to be strictly less than q.
fn witness_canonical_coefficient<V: IValue>(q: &mut Context<V>, value: u32) -> B {
    let bits = witness_boolean_coefficient(q, value);
    let less_than_modulus = less(q, bits);
    let one = c(q, true);
    eq(q, less_than_modulus, one);
    bits
}

fn witness_boolean_carry<V: IValue>(q: &mut Context<V>, value: u32) -> Var {
    let carry = guess(q, V::from_qm31(QM31::from(value)));
    booleans(q, &[carry]);
    carry
}

/// For canonical operands, all integer terms are at most `2*q - 1 < M31`.
/// A Boolean carry and canonical remainder therefore give the unique modular sum.
fn constrain_sum_witness<V: IValue>(
    q: &mut Context<V>,
    sum: Var,
    carry_value: u32,
    remainder_value: u32,
) -> (Var, B) {
    const _: () = assert!(2 * (ML_KEM768_Q as u32) - 1 < M31_MODULUS);
    let carry = witness_boolean_carry(q, carry_value);
    let remainder = witness_canonical_coefficient(q, remainder_value);
    let remainder_packed = pack_coefficient(q, remainder);
    let modulus = *M31Wrapper::const_m31(q, M31::from(u32::from(ML_KEM768_Q))).raw();
    let computed = eval!(q, ((carry) * (modulus)) + (remainder_packed));
    eq(q, sum, computed);
    (carry, remainder)
}

/// `left + borrow*q = right + remainder` is an integer equality: every
/// term is nonnegative and each side is below M31 for canonical operands.
fn constrain_difference_witness<V: IValue>(
    q: &mut Context<V>,
    left: Var,
    right: Var,
    borrow_value: u32,
    remainder_value: u32,
) -> (Var, B) {
    const _: () = assert!(2 * (ML_KEM768_Q as u32) - 1 < M31_MODULUS);
    let borrow = witness_boolean_carry(q, borrow_value);
    let remainder = witness_canonical_coefficient(q, remainder_value);
    let remainder_packed = pack_coefficient(q, remainder);
    let modulus = *M31Wrapper::const_m31(q, M31::from(u32::from(ML_KEM768_Q))).raw();
    let lhs = eval!(q, (left) + ((borrow) * (modulus)));
    let rhs = eval!(q, (right) + (remainder_packed));
    eq(q, lhs, rhs);
    (borrow, remainder)
}

/// Check `product = quotient * 3329 + remainder`.
/// Boolean limbs and the 12-bit ranges bound both sides below M31.
fn constrain_product_witness<V: IValue>(
    q: &mut Context<V>,
    product: Var,
    quotient_value: u32,
    remainder_value: u32,
) -> (B, B) {
    const MAX_12: u32 = (1 << ML_KEM768_POLYNOMIAL_COEFFICIENT_BITS) - 1;
    const _: () = assert!((ML_KEM768_Q as u32) * MAX_12 + MAX_12 < M31_MODULUS);
    // The equation plus canonical operands and remainder imply quotient < q:
    // a 12-bit quotient >= q makes the integer RHS exceed (q - 1)^2.
    let quotient = witness_boolean_coefficient(q, quotient_value);
    let remainder = witness_canonical_coefficient(q, remainder_value);
    let quotient_packed = pack_coefficient(q, quotient);
    let remainder_packed = pack_coefficient(q, remainder);
    let modulus = *M31Wrapper::const_m31(q, M31::from(u32::from(ML_KEM768_Q))).raw();
    let computed = eval!(q, ((quotient_packed) * (modulus)) + (remainder_packed));
    eq(q, product, computed);
    (quotient, remainder)
}

#[cfg(test)]
mod bounded_linear_tests;

#[cfg(test)]
mod circuit_tests;

#[cfg(test)]
mod bounded_product_tests;
