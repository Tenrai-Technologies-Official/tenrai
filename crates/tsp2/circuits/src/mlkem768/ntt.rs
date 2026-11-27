//! Represent residues modulo `q` by field handles with known integer bounds.
//! Reduce before arithmetic can reach the M31 modulus. Compress only canonical
//! representatives.
use crate::hash::sha384::{Bit, word_ops::private_limb};
use crate::mlkem768::public_key::{
    ML_KEM768_K, ML_KEM768_N, ML_KEM768_POLYNOMIAL_COEFFICIENT_BITS, ML_KEM768_Q,
};
use circuits::{
    context::{Context, Var},
    eval,
    ivalue::IValue,
    ops::eq,
};
use stwo::core::fields::{m31::M31, qm31::QM31};

mod scalar;
pub(crate) use scalar::Coefficient;
pub(crate) type C = [Bit; ML_KEM768_POLYNOMIAL_COEFFICIENT_BITS];
pub(crate) type ScalarPolynomial = [Coefficient; ML_KEM768_N];
pub(crate) type Polynomial = [Residue; ML_KEM768_N];
const Q: u32 = 3329;
const FIELD_SIZE: i64 = stwo::core::fields::m31::P as i64;
const SHIFT: u32 = 15;
const RADIX: i64 = 1 << SHIFT;
const LIMB_MAX: i64 = (1 << 16) - 1;
/// A constant multiple this small is cheaper as it is than reduced.
const PLAIN_LIMIT: i64 = 1 << 16;
const _: () = assert!(ML_KEM768_N == 256);
const _: () = assert!(ML_KEM768_POLYNOMIAL_COEFFICIENT_BITS == 12);
const _: () = assert!(ML_KEM768_Q as u32 == Q);
// The right side of a reduction cannot reach the field size for any 16-bit quotient.
const _: () = assert!(RADIX * LIMB_MAX < FIELD_SIZE);
const INVERSE_Q: i64 = {
    let mut inverse = 1_i64;
    let mut step = 0;
    while step < 5 {
        inverse = (inverse * (2 - Q as i64 * inverse)).rem_euclid(RADIX);
        step += 1;
    }
    inverse
};
const _: () = assert!(Q as i64 * INVERSE_Q % RADIX == 1);

const fn br(mut x: usize) -> usize {
    let mut r = 0;
    let mut n = 0;
    while n < 7 {
        r = (r << 1) | (x & 1);
        x >>= 1;
        n += 1;
    }
    r
}
const fn pw(mut a: u32, mut n: usize) -> u16 {
    let mut r = 1;
    while n > 0 {
        if n & 1 == 1 {
            r = r * a % Q
        }
        a = a * a % Q;
        n >>= 1;
    }
    r as u16
}
const fn z(i: usize) -> u16 {
    pw(17, br(i))
}
const fn g(i: usize) -> u16 {
    pw(17, 2 * br(i) + 1)
}
const INVERSE_128: u16 = 3303;

/// The representative of a class with the smallest magnitude.
fn centered(value: i64) -> i64 {
    let value = value.rem_euclid(i64::from(Q));
    if value > i64::from(Q) / 2 {
        value - i64::from(Q)
    } else {
        value
    }
}

/// A wire whose value as a field element is an integer in `low..=high`, standing for that integer's
/// class modulo `q`.
#[derive(Clone, Copy)]
pub(crate) struct Residue {
    value: Var,
    low: i64,
    high: i64,
}

fn checked(value: Var, low: i64, high: i64) -> Residue {
    assert!(
        low <= high && high - low < FIELD_SIZE,
        "a residue left the field"
    );
    Residue { value, low, high }
}

fn field_constant<V: IValue>(context: &mut Context<V>, value: i64) -> Var {
    context.constant(QM31::from(M31::from(value.rem_euclid(FIELD_SIZE) as u32)))
}

impl Residue {
    /// `value` must be proven to be an integer in the interval.
    pub(crate) fn new(value: Var, low: i64, high: i64) -> Self {
        checked(value, low, high)
    }

    pub(crate) fn of(coefficient: Coefficient) -> Self {
        Self {
            value: coefficient.value(),
            low: 0,
            high: i64::from(Q) - 1,
        }
    }

    pub(crate) fn constant<V: IValue>(context: &mut Context<V>, value: i64) -> Self {
        Self {
            value: field_constant(context, value),
            low: value,
            high: value,
        }
    }

    pub(crate) fn value(self) -> Var {
        self.value
    }

    pub(crate) fn bounds(self) -> (i64, i64) {
        (self.low, self.high)
    }

    /// The integer behind the wire, for witness hints only. It is total for any field value.
    pub(crate) fn integer<V: IValue>(self, context: &Context<V>) -> i64 {
        let value = i64::from(context.get(self.value).m31_to_u32().unpack_u32());
        if value > self.high && value - FIELD_SIZE >= self.low {
            value - FIELD_SIZE
        } else {
            value
        }
    }
}

pub(crate) fn add<V: IValue>(context: &mut Context<V>, left: Residue, right: Residue) -> Residue {
    let value = eval!(context, (left.value) + (right.value));
    checked(value, left.low + right.low, left.high + right.high)
}

fn subtract<V: IValue>(context: &mut Context<V>, left: Residue, right: Residue) -> Residue {
    let value = eval!(context, (left.value) - (right.value));
    checked(value, left.low - right.high, left.high - right.low)
}

fn scale<V: IValue>(context: &mut Context<V>, residue: Residue, factor: i64) -> Residue {
    let constant = field_constant(context, factor);
    let value = eval!(context, (residue.value) * (constant));
    let (a, b) = (residue.low * factor, residue.high * factor);
    checked(value, a.min(b), a.max(b))
}

fn product<V: IValue>(context: &mut Context<V>, left: Coefficient, right: Residue) -> Residue {
    let value = eval!(context, (left.value()) * (right.value));
    let largest = i64::from(Q) - 1;
    checked(
        value,
        (largest * right.low).min(0),
        (largest * right.high).max(0),
    )
}

/// Constrain `t = x / 2^15` modulo `q`. Choose a multiple `K` of `q` and
/// 16-bit `m` and `t` so `x + K + q m = 2^15 t` holds below M31.
pub(crate) fn reduce<V: IValue>(context: &mut Context<V>, x: Residue) -> Residue {
    let q = i64::from(Q);
    let lift = if x.low < 0 {
        (q - 1 - x.low) / q * q
    } else {
        0
    };
    let largest = x.high + lift + q * LIMB_MAX;
    assert!(largest < FIELD_SIZE, "a reduction would leave the field");
    let (low, high) = ((x.low + lift + RADIX - 1) / RADIX, largest / RADIX);

    let lifted = x.integer(context) + lift;
    let multiple_hint = (-lifted * INVERSE_Q).rem_euclid(RADIX);
    let quotient_hint = ((lifted + q * multiple_hint) >> SHIFT) & LIMB_MAX;
    let multiple = private_limb(context, V::from_qm31(QM31::from(multiple_hint as u32)));
    let quotient = private_limb(context, V::from_qm31(QM31::from(quotient_hint as u32)));
    let modulus = field_constant(context, q);
    let weight = field_constant(context, RADIX);
    let lift = field_constant(context, lift);
    let left = eval!(context, ((x.value) + (lift)) + ((multiple) * (modulus)));
    let right = eval!(context, (quotient) * (weight));
    eq(context, left, right);

    let center = ((low + high) / 2 + q / 2) / q * q;
    let shift = field_constant(context, center);
    let value = eval!(context, (quotient) - (shift));
    checked(value, low - center, high - center)
}

/// `x * factor` modulo `q`.
fn times<V: IValue>(context: &mut Context<V>, x: Residue, factor: u16) -> Residue {
    let plain = centered(i64::from(factor));
    let magnitude = x.low.abs().max(x.high.abs()) * plain.abs();
    if magnitude < PLAIN_LIMIT {
        return scale(context, x, plain);
    }
    let scaled = scale(context, x, centered(i64::from(factor) * RADIX));
    reduce(context, scaled)
}

/// A representative of `x` with the magnitude of a reduced value and no factor left over.
fn settled<V: IValue>(context: &mut Context<V>, x: Residue) -> Residue {
    let once = reduce(context, x);
    let scaled = scale(context, once, centered(RADIX * RADIX));
    reduce(context, scaled)
}

/// FIPS 203 Algorithm 9.
pub(crate) fn forward<V: IValue>(context: &mut Context<V>, mut f: Polynomial) -> Polynomial {
    let mut index = 1;
    for length in [128, 64, 32, 16, 8, 4, 2] {
        for start in (0..ML_KEM768_N).step_by(2 * length) {
            let zeta = z(index);
            index += 1;
            for j in start..start + length {
                let t = times(context, f[j + length], zeta);
                f[j + length] = subtract(context, f[j], t);
                f[j] = add(context, f[j], t);
            }
        }
    }
    debug_assert_eq!(index, 128);
    f
}

/// FIPS 203 Algorithm 10.
pub(crate) fn inverse<V: IValue>(context: &mut Context<V>, mut f: Polynomial) -> Polynomial {
    let mut index = 127;
    for length in [2, 4, 8, 16, 32, 64, 128] {
        for start in (0..ML_KEM768_N).step_by(2 * length) {
            let zeta = z(index);
            index -= 1;
            for j in start..start + length {
                let (a, b) = (f[j], f[j + length]);
                f[j] = add(context, a, b);
                let difference = subtract(context, b, a);
                f[j + length] = times(context, difference, zeta);
            }
        }
    }
    debug_assert_eq!(index, 0);
    f.map(|coefficient| times(context, coefficient, INVERSE_128))
}

/// `sum_j row[j] o vector[j]`, FIPS 203 Algorithms 11 and 12. The products of one coefficient are
/// summed before their one reduction.
pub(crate) fn dot_product<V: IValue>(
    context: &mut Context<V>,
    row: &[ScalarPolynomial; ML_KEM768_K],
    vector: &[Polynomial; ML_KEM768_K],
) -> Polynomial {
    let zero = Residue::constant(context, 0);
    let mut output = [zero; ML_KEM768_N];
    for pair in 0..ML_KEM768_N / 2 {
        let gamma = centered(i64::from(g(pair)) * RADIX);
        let (mut first, mut second) = (None, None);
        for (a, b) in row.iter().zip(vector) {
            let (a0, a1) = (a[2 * pair], a[2 * pair + 1]);
            let (b0, b1) = (b[2 * pair], b[2 * pair + 1]);
            let high = product(context, a1, b1);
            let high = reduce(context, high);
            let high = scale(context, high, gamma);
            let low = product(context, a0, b0);
            let term_first = add(context, low, high);
            let cross_left = product(context, a0, b1);
            let cross_right = product(context, a1, b0);
            let term_second = add(context, cross_left, cross_right);
            first = Some(first.map_or(term_first, |sum| add(context, sum, term_first)));
            second = Some(second.map_or(term_second, |sum| add(context, sum, term_second)));
        }
        output[2 * pair] = settled(context, first.expect("a row has entries"));
        output[2 * pair + 1] = settled(context, second.expect("a row has entries"));
    }
    output
}

pub(crate) fn add_polynomials<V: IValue>(
    context: &mut Context<V>,
    a: Polynomial,
    b: Polynomial,
) -> Polynomial {
    std::array::from_fn(|i| add(context, a[i], b[i]))
}

#[cfg(test)]
mod transform_tests;
