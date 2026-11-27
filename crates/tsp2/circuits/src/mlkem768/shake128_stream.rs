//! Five SHAKE128 output blocks for the matrix sampler, which must reject a prefix with fewer than
//! 256 accepted coefficients.
use crate::hash::sha384::{Byte, require_boolean_bytes};
use crate::mlkem768::hash_frontend::{
    Lane, absorb_single_rate_block, constant_byte, keccak_f1600, lane_byte, native_word_from_lane,
};
use crate::native::keccak::native_keccak_f1600;
use circuits::{
    context::{Context, Var},
    ivalue::IValue,
};
pub(crate) const ML_KEM768_MATRIX_XOF_INPUT_BYTES: usize = 34;
pub(crate) const ML_KEM768_MATRIX_XOF_BLOCKS: usize = 5;
const RATE: usize = 168;
const RATE_LANES: usize = RATE / 8;
const LIMBS_PER_LANE: usize = 4;
pub(crate) const ML_KEM768_MATRIX_XOF_PREFIX_BYTES: usize = RATE * ML_KEM768_MATRIX_XOF_BLOCKS;
pub(crate) const ML_KEM768_MATRIX_XOF_PREFIX_LIMBS: usize = ML_KEM768_MATRIX_XOF_PREFIX_BYTES / 2;
const _: () = assert!(ML_KEM768_MATRIX_XOF_INPUT_BYTES == 34);
const _: () = assert!(RATE == 168);
const _: () = assert!(ML_KEM768_MATRIX_XOF_PREFIX_BYTES == 840);
fn block<V: IValue>(
    c: &mut Context<V>,
    x: &[Byte; ML_KEM768_MATRIX_XOF_INPUT_BYTES],
) -> [Byte; RATE] {
    require_boolean_bytes(c, x);
    let z = constant_byte(c, 0);
    let mut b = [z; RATE];
    b[..ML_KEM768_MATRIX_XOF_INPUT_BYTES].copy_from_slice(x);
    b[ML_KEM768_MATRIX_XOF_INPUT_BYTES] = constant_byte(c, 0x1f);
    b[RATE - 1] = constant_byte(c, 0x80);
    b
}
fn take(s: &[Lane; 25]) -> [Byte; RATE] {
    std::array::from_fn(|i| lane_byte(s[i / 8], i % 8))
}
/// Fixed prefix only; a selector must fail closed if 256 coefficients do not fit.
pub(crate) fn constrain_mlkem768_shake128_prefix<V: IValue>(
    c: &mut Context<V>,
    x: &[Byte; ML_KEM768_MATRIX_XOF_INPUT_BYTES],
) -> [Byte; ML_KEM768_MATRIX_XOF_PREFIX_BYTES] {
    let b = block(c, x);
    let mut s = absorb_single_rate_block(c, &b);
    let z = constant_byte(c, 0);
    let mut o = [z; ML_KEM768_MATRIX_XOF_PREFIX_BYTES];
    for n in 0..ML_KEM768_MATRIX_XOF_BLOCKS {
        keccak_f1600(c, &mut s);
        let r = take(&s);
        o[n * RATE..(n + 1) * RATE].copy_from_slice(&r);
    }
    o
}

/// The same prefix as the limbs of the native permutation, which are 16-bit values. The state
/// passes from one permutation to the next as limbs, so that no bit of the stream is ever
/// decomposed. A limb holds two consecutive stream bytes, the first in its low half.
pub(crate) fn constrain_mlkem768_shake128_limbs<V: IValue>(
    c: &mut Context<V>,
    x: &[Byte; ML_KEM768_MATRIX_XOF_INPUT_BYTES],
) -> [Var; ML_KEM768_MATRIX_XOF_PREFIX_LIMBS] {
    let b = block(c, x);
    let mut words = absorb_single_rate_block(c, &b).map(|lane| native_word_from_lane(c, lane));
    let mut limbs = Vec::with_capacity(ML_KEM768_MATRIX_XOF_PREFIX_LIMBS);
    for _ in 0..ML_KEM768_MATRIX_XOF_BLOCKS {
        words = native_keccak_f1600(c, words);
        for word in &words[..RATE_LANES] {
            // Word limbs are big-endian, the stream reads a lane from its low end.
            limbs.extend((0..LIMBS_PER_LANE).rev().map(|limb| word.limbs[limb]));
        }
    }
    limbs.try_into().expect("five blocks of 21 lanes")
}

#[cfg(test)]
mod tests;
