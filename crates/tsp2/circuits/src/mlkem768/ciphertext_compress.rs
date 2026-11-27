//! FIPS 203 `Compress_4` and `Compress_10`: every compressed bit follows from a constrained
//! canonical coefficient.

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

use crate::{
    hash::sha384::{
        Bit,
        word_ops::{private_limb, require_u16},
    },
    mlkem768::modq::constrain_mlkem768_canonical_coefficient,
    mlkem768::ntt::{Coefficient as ScalarCoefficient, Residue},
    mlkem768::public_key::{ML_KEM768_POLYNOMIAL_COEFFICIENT_BITS, ML_KEM768_Q},
};

type Coefficient = [Bit; ML_KEM768_POLYNOMIAL_COEFFICIENT_BITS];
#[cfg(test)]
const NUMERATOR_BITS: usize = 22;
#[cfg(test)]
const REMAINDER_BITS: usize = 13;
const _: () = assert!(ML_KEM768_Q == 3329);
const _: () = assert!(ML_KEM768_POLYNOMIAL_COEFFICIENT_BITS == 12);
const _: () = assert!(3329 * ((1 << 11) - 1) + 3328 < M31_MODULUS);

fn require_boolean<V: IValue>(context: &mut Context<V>, bits: &[Bit]) {
    let one = context.one();
    let zero = context.zero();
    for &bit in bits {
        let product = eval!(context, (bit) * ((bit) - (one)));
        eq(context, product, zero);
    }
}

fn pack_bits<V: IValue>(context: &mut Context<V>, bits: &[Bit]) -> Var {
    let mut value = context.zero();
    for (i, &bit) in bits.iter().enumerate() {
        let weight = *M31Wrapper::const_m31(context, M31::from(1_u32 << i)).raw();
        let term = eval!(context, (bit) * (weight));
        value = eval!(context, (value) + (term));
    }
    value
}

/// Boolean quotient bits and a canonical remainder bound the RHS below M31.
/// Thus the equality fixes the integer quotient before its wrap bit is dropped.
fn constrain_compression_witness<V: IValue, const D: usize>(
    context: &mut Context<V>,
    numerator: Var,
    quotient_value: u32,
    remainder_value: u32,
) -> (Vec<Bit>, Coefficient) {
    assert!(D == 4 || D == 10, "ML-KEM-768 ciphertext width");
    let quotient: Vec<Bit> = (0..=D)
        .map(|i| guess(context, V::from_qm31(QM31::from((quotient_value >> i) & 1))))
        .collect();
    require_boolean(context, &quotient);
    let remainder = std::array::from_fn(|i| {
        guess(
            context,
            V::from_qm31(QM31::from((remainder_value >> i) & 1)),
        )
    });
    let remainder = constrain_mlkem768_canonical_coefficient(context, remainder);
    let quotient_packed = pack_bits(context, &quotient);
    let remainder_packed = pack_bits(context, &remainder);
    let modulus = *M31Wrapper::const_m31(context, M31::from(u32::from(ML_KEM768_Q))).raw();
    let computed = eval!(
        context,
        ((modulus) * (quotient_packed)) + (remainder_packed)
    );
    eq(context, numerator, computed);
    (quotient, remainder)
}

#[cfg(test)]
fn not<V: IValue>(context: &mut Context<V>, x: Bit) -> Bit {
    let one = context.one();
    eval!(context, (one) - (x))
}

#[cfg(test)]
fn and<V: IValue>(context: &mut Context<V>, x: Bit, y: Bit) -> Bit {
    eval!(context, (x) * (y))
}

#[cfg(test)]
fn xor<V: IValue>(context: &mut Context<V>, x: Bit, y: Bit) -> Bit {
    let both = and(context, x, y);
    eval!(context, ((x) + (y)) - ((both) + (both)))
}

#[cfg(test)]
fn or<V: IValue>(context: &mut Context<V>, x: Bit, y: Bit) -> Bit {
    let both = and(context, x, y);
    eval!(context, ((x) + (y)) - (both))
}

#[cfg(test)]
fn add<V: IValue, const N: usize>(context: &mut Context<V>, x: [Bit; N], y: [Bit; N]) -> [Bit; N] {
    let zero = context.zero();
    let mut carry = zero;
    let output = std::array::from_fn(|i| {
        let pair = xor(context, x[i], y[i]);
        let bit = xor(context, pair, carry);
        let generate = and(context, x[i], y[i]);
        let propagate = and(context, pair, carry);
        carry = or(context, generate, propagate);
        bit
    });
    eq(context, carry, zero);
    output
}

/// Binary subtraction produces the final borrow without a guessed witness.
#[cfg(test)]
fn subtract_q<V: IValue>(
    context: &mut Context<V>,
    x: [Bit; REMAINDER_BITS],
) -> ([Bit; REMAINDER_BITS], Bit) {
    let zero = context.zero();
    let one = context.one();
    let mut borrow = zero;
    let difference = std::array::from_fn(|i| {
        let q_bit = if (ML_KEM768_Q >> i) & 1 == 1 {
            one
        } else {
            zero
        };
        let pair = xor(context, x[i], q_bit);
        let bit = xor(context, pair, borrow);
        let q_or_borrow = or(context, q_bit, borrow);
        let not_x = not(context, x[i]);
        let first = and(context, not_x, q_or_borrow);
        let second = and(context, q_bit, borrow);
        borrow = or(context, first, second);
        bit
    });
    (difference, borrow)
}

#[cfg(test)]
fn divide_by_q<V: IValue>(
    context: &mut Context<V>,
    numerator: [Bit; NUMERATOR_BITS],
) -> [Bit; NUMERATOR_BITS] {
    let zero = context.zero();
    let mut remainder = [zero; REMAINDER_BITS];
    let mut quotient = [zero; NUMERATOR_BITS];
    for i in (0..NUMERATOR_BITS).rev() {
        let shifted = std::array::from_fn(|j| {
            if j == 0 {
                numerator[i]
            } else {
                remainder[j - 1]
            }
        });
        let (difference, borrow) = subtract_q(context, shifted);
        let use_difference = not(context, borrow);
        quotient[i] = use_difference;
        remainder = std::array::from_fn(|j| {
            let reduced = and(context, use_difference, difference[j]);
            let unchanged = and(context, borrow, shifted[j]);
            eval!(context, (reduced) + (unchanged))
        });
        // The restoring-division invariant bounds the remainder below q.
        eq(context, remainder[REMAINDER_BITS - 1], zero);
    }
    quotient
}

/// Constrain the FIPS 203 rounded quotient over a bounded representative.
/// With `x + k q >= 0`, check `2^D (x + k q) + floor(q/2) =
/// q (compressed + 2^D wrap) + remainder` below M31. The output is the
/// low `D` quotient bits.
pub(crate) fn constrain_mlkem768_compressed_bits<V: IValue, const D: usize>(
    context: &mut Context<V>,
    coefficient: Residue,
    compressed: &[Bit; D],
) {
    assert!(D == 4 || D == 10, "ML-KEM-768 ciphertext width");
    for &bit in compressed {
        context.require_boolean_once(bit);
    }
    let q = i64::from(ML_KEM768_Q);
    let (low, high) = coefficient.bounds();
    let lift = if low < 0 { (q - 1 - low) / q * q } else { 0 };
    let rounding = q / 2;
    let largest = ((high + lift) << D) + rounding;
    assert!(
        largest / q < 1 << 16,
        "the quotient of a compression stays a 16-bit value"
    );

    let numerator_hint = ((coefficient.integer(context) + lift) << D) + rounding;
    let remainder = ScalarCoefficient::witness(context, numerator_hint.rem_euclid(q) as u32);
    let wrap_hint = (numerator_hint.div_euclid(q) >> D) & 0xffff;
    let wrap = private_limb(context, V::from_qm31(QM31::from(wrap_hint as u32)));
    let low_bits = pack_bits(context, compressed);
    let top = *M31Wrapper::const_m31(context, M31::from(1_u32 << D)).raw();
    let rounding = *M31Wrapper::const_m31(context, M31::from(rounding as u32)).raw();
    let modulus = *M31Wrapper::const_m31(context, M31::from(q as u32)).raw();
    let lift = *M31Wrapper::const_m31(context, M31::from(lift as u32)).raw();
    let quotient = eval!(context, (low_bits) + ((wrap) * (top)));
    require_u16(context, quotient);
    let value = coefficient.value();
    let remainder = remainder.value();
    let numerator = eval!(context, (((value) + (lift)) * (top)) + (rounding));
    let computed = eval!(context, ((quotient) * (modulus)) + (remainder));
    eq(context, numerator, computed);
}

/// Return the low `D` bits of the FIPS 203 rounded quotient. Input bits encode
/// `0 <= x < q` in little-endian order. Supported widths are 4 and 10.
pub(crate) fn constrain_mlkem768_compress<V: IValue, const D: usize>(
    context: &mut Context<V>,
    coefficient: Coefficient,
) -> [Bit; D] {
    assert!(D == 4 || D == 10, "ML-KEM-768 ciphertext width");
    let coefficient = constrain_mlkem768_canonical_coefficient(context, coefficient);
    let packed = pack_bits(context, &coefficient);
    let scale = *M31Wrapper::const_m31(context, M31::from(1_u32 << D)).raw();
    let rounding = *M31Wrapper::const_m31(context, M31::from(u32::from(ML_KEM768_Q) / 2)).raw();
    let numerator = eval!(context, ((packed) * (scale)) + (rounding));
    let value = context.get(numerator).m31_to_u32().unpack_u32();
    let (quotient, _) = constrain_compression_witness::<_, D>(
        context,
        numerator,
        value / u32::from(ML_KEM768_Q),
        value % u32::from(ML_KEM768_Q),
    );
    std::array::from_fn(|i| quotient[i])
}

#[cfg(test)]
fn compress_restoring_division<V: IValue, const D: usize>(
    context: &mut Context<V>,
    coefficient: Coefficient,
) -> [Bit; D] {
    assert!(D == 4 || D == 10, "ML-KEM-768 ciphertext width");
    let coefficient = constrain_mlkem768_canonical_coefficient(context, coefficient);
    let zero = context.zero();
    let one = context.one();
    let shifted = std::array::from_fn(|i| {
        if i >= D && i - D < ML_KEM768_POLYNOMIAL_COEFFICIENT_BITS {
            coefficient[i - D]
        } else {
            zero
        }
    });
    let rounding = std::array::from_fn(|i| {
        if ((u32::from(ML_KEM768_Q) / 2) >> i) & 1 == 1 {
            one
        } else {
            zero
        }
    });
    let numerator = add(context, shifted, rounding);
    let quotient = divide_by_q(context, numerator);
    for &high in &quotient[D + 1..] {
        eq(context, high, zero);
    }
    std::array::from_fn(|i| quotient[i])
}

#[cfg(test)]
mod tests;
