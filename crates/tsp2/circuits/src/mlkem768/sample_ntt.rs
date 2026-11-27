use crate::hash::sha384::word_ops::{private_limb, require_u16};
use crate::mlkem768::ntt::{Coefficient, ScalarPolynomial};
use crate::mlkem768::public_key::{
    ML_KEM768_N, ML_KEM768_POLYNOMIAL_COEFFICIENT_BITS, ML_KEM768_Q,
};
use circuits::{
    circuit::Permutation,
    context::{Context, Var},
    eval,
    ivalue::IValue,
    ops::{eq, guess},
};
use stwo::core::fields::qm31::QM31;

pub(crate) const ML_KEM768_SAMPLE_NTT_PREFIX_BYTES: usize = 840;
/// Each limb holds two consecutive bytes of the stream, the first in its low half.
pub(crate) const ML_KEM768_SAMPLE_NTT_PREFIX_LIMBS: usize = ML_KEM768_SAMPLE_NTT_PREFIX_BYTES / 2;
const RATE: usize = 168;
const BLOCKS: usize = 5;
const LIMB_GROUPS: usize = ML_KEM768_SAMPLE_NTT_PREFIX_LIMBS / 3;
const CANDIDATES_PER_GROUP: usize = 4;
const CANDIDATES: usize = LIMB_GROUPS * CANDIDATES_PER_GROUP;
const COEFFICIENT_RADIX: u32 = 1 << ML_KEM768_POLYNOMIAL_COEFFICIENT_BITS;
const _: () = assert!(RATE * BLOCKS == ML_KEM768_SAMPLE_NTT_PREFIX_BYTES);
const _: () = assert!(LIMB_GROUPS == 140 && CANDIDATES == 560);
const _: () = assert!(ML_KEM768_N == 256);
const _: () = assert!((CANDIDATES as u32 + 1) * COEFFICIENT_RADIX < 2_147_483_647);
const _: () = assert!(
    ML_KEM768_SAMPLE_NTT_PREFIX_BYTES
        == crate::mlkem768::shake128_stream::ML_KEM768_MATRIX_XOF_PREFIX_BYTES
);

fn constant<V: IValue>(context: &mut Context<V>, value: u32) -> Var {
    context.constant(QM31::from(value))
}

fn hint<V: IValue>(context: &Context<V>, value: Var) -> u32 {
    context.get(value).m31_to_u32().unpack_u32()
}

/// Splits a limb in `0..2^16` into `low + 2^bits * high` with `low < 2^bits`, for `4 <= bits <=
/// 12`.
///
/// `low` and its multiple by `2^(16 - bits)` are both 16-bit values, and that product stays far
/// below the field size, so that `low < 2^bits`. `high` is a 16-bit value, so the sum cannot wrap
/// either: as integers `2^bits * high <= limb < 2^16`, which bounds `high` as well.
fn split_limb<V: IValue>(context: &mut Context<V>, limb: Var, bits: u32) -> (Var, Var) {
    debug_assert!((4..=12).contains(&bits));
    let value = hint(context, limb) & 0xffff;
    let low = private_limb(context, V::from_qm31(QM31::from(value & ((1 << bits) - 1))));
    let room = constant(context, 1 << (16 - bits));
    let shifted = eval!(context, (low) * (room));
    require_u16(context, shifted);
    let high = private_limb(context, V::from_qm31(QM31::from(value >> bits)));
    let weight = constant(context, 1 << bits);
    let rebuilt = eval!(context, (low) + ((high) * (weight)));
    eq(context, rebuilt, limb);
    (low, high)
}

/// The four 12-bit candidates of three limbs, in FIPS order. With limbs `b0 b1`, `b2 b3`, `b4 b5`:
/// `b0 + 256 (b1 % 16)`, `(b1 >> 4) + 16 b2`, `b3 + 256 (b4 % 16)`, `(b4 >> 4) + 16 b5`.
fn candidates_of_limbs<V: IValue>(
    context: &mut Context<V>,
    limbs: [Var; 3],
) -> [Var; CANDIDATES_PER_GROUP] {
    let (first, first_rest) = split_limb(context, limbs[0], 12);
    let (middle_low, middle_high) = split_limb(context, limbs[1], 8);
    let (last_rest, last) = split_limb(context, limbs[2], 4);
    let sixteen = constant(context, 16);
    let byte = constant(context, 256);
    let second = eval!(context, (first_rest) + ((middle_low) * (sixteen)));
    let third = eval!(context, (middle_high) + ((last_rest) * (byte)));
    [first, second, third, last]
}

/// One when a 12-bit candidate is below `q`, zero otherwise.
///
/// A false claim makes the checked difference negative, at most `q` below zero, which as a field
/// element lies far above `2^16`.
fn below_q<V: IValue>(context: &mut Context<V>, candidate: Var) -> Var {
    let valid_value = u32::from(hint(context, candidate) < u32::from(ML_KEM768_Q));
    let valid = guess(context, V::from_qm31(QM31::from(valid_value)));
    context.require_boolean_once(valid);
    let modulus = constant(context, u32::from(ML_KEM768_Q));
    let largest = constant(context, u32::from(ML_KEM768_Q) - 1);
    let above = eval!(context, (candidate) - (modulus));
    let below = eval!(context, (largest) - (candidate));
    let selected = eval!(context, (above) + ((valid) * ((below) - (above))));
    require_u16(context, selected);
    valid
}

/// Witness-only compaction: the first 256 valid candidates, and the records of all other candidates.
/// The circuit below independently binds every returned coefficient to the stream, its rank and the
/// validity predicate. `NoValue` deterministically produces zeros and leaves the topology
/// witness-independent.
fn compact_reference<V: IValue>(
    context: &Context<V>,
    candidates: &[Var],
) -> ([u32; ML_KEM768_N], Vec<u32>) {
    let mut output = [0; ML_KEM768_N];
    let mut others = Vec::with_capacity(CANDIDATES - ML_KEM768_N);
    let (mut rank, mut count) = (0_u32, 0);
    for &candidate in candidates {
        let value = hint(context, candidate);
        let valid = value < u32::from(ML_KEM768_Q);
        if valid && count < ML_KEM768_N {
            output[count] = value;
            count += 1;
        } else {
            others.push(rank.wrapping_mul(COEFFICIENT_RADIX).wrapping_add(value));
        }
        rank += u32::from(valid);
    }
    others.resize(CANDIDATES - ML_KEM768_N, 0);
    (output, others)
}

/// Selects the first 256 FIPS SampleNTT coefficients from this fixed prefix.
/// The relation is unsatisfiable if fewer than 256 candidates are accepted;
/// callers must never interpret that condition as a different distribution.
///
/// The limbs must be 16-bit values, as the outputs of the native permutation are.
pub(crate) fn constrain_mlkem768_sample_ntt<V: IValue>(
    context: &mut Context<V>,
    stream: &[Var; ML_KEM768_SAMPLE_NTT_PREFIX_LIMBS],
) -> ScalarPolynomial {
    let mut candidates = Vec::with_capacity(CANDIDATES);
    for limbs in stream.chunks_exact(3) {
        candidates.extend(candidates_of_limbs(context, [limbs[0], limbs[1], limbs[2]]));
    }
    let (witness, others) = compact_reference(context, &candidates);
    let radix = constant(context, COEFFICIENT_RADIX);
    // Each record stores a candidate's rank and value.
    // Rank counts earlier values below `q`, so each rank has at most one valid value.
    // Values below 4096 let the encoding recover both rank and value.
    // Records outside the accepted ranks or range use the free slots below.
    let mut rank = context.zero();
    let mut candidate_records = Vec::with_capacity(CANDIDATES);
    for &candidate in &candidates {
        let valid = below_q(context, candidate);
        candidate_records.push(eval!(context, ((rank) * (radix)) + (candidate)));
        rank = eval!(context, (rank) + (valid));
    }
    debug_assert_eq!(candidate_records.len(), CANDIDATES);

    let mut output_records = Vec::with_capacity(CANDIDATES);
    let output: ScalarPolynomial = std::array::from_fn(|index| {
        let coefficient = Coefficient::witness(context, witness[index]);
        let position = constant(context, index as u32);
        let value = coefficient.value();
        let expected = eval!(context, ((position) * (radix)) + (value));
        let output_record = context.new_var(context.get(expected));
        eq(context, output_record, expected);
        output_records.push(output_record);
        coefficient
    });
    for record in others {
        output_records.push(context.new_var(V::from_qm31(QM31::from(record))));
    }
    context.record_permutation_gate(Permutation {
        inputs: candidate_records.iter().map(|var| var.idx).collect(),
        outputs: output_records.iter().map(|var| var.idx).collect(),
    });
    output
}

#[cfg(test)]
mod tests;
