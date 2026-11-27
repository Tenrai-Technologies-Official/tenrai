//! FIPS 203 `SamplePolyCBD_2` on existing PRF wires. ML-KEM-768 uses `eta_1 = eta_2 = 2`, so every
//! K-PKE.Encrypt noise polynomial is `SamplePolyCBD_2(PRF_2(r, N))` with 128 PRF bytes. The
//! returned coefficients come straight from the supplied `Byte` handles.

use circuits::{context::Context, eval, ivalue::IValue};

use crate::{
    hash::sha384::{Bit, Byte, require_boolean_bytes},
    mlkem768::ntt::{Polynomial, Residue},
    mlkem768::public_key::{ML_KEM768_N, ML_KEM768_POLYNOMIAL_COEFFICIENT_BITS, ML_KEM768_Q},
};

/// The ML-KEM-768 value of both `eta_1` and `eta_2`.
pub(crate) const ML_KEM768_CBD_ETA: usize = 2;
/// FIPS 203's `PRF_eta` output width in bytes for `eta = 2`.
pub(crate) const ML_KEM768_CBD2_PRF_BYTES: usize = 64 * ML_KEM768_CBD_ETA;
const ML_KEM768_CBD2_BITS_PER_COEFFICIENT: usize = 2 * ML_KEM768_CBD_ETA;

const _: () =
    assert!(ML_KEM768_CBD2_PRF_BYTES * 8 == ML_KEM768_N * ML_KEM768_CBD2_BITS_PER_COEFFICIENT);
const _: () = assert!(ML_KEM768_Q == 3_329);
const _: () = assert!(ML_KEM768_POLYNOMIAL_COEFFICIENT_BITS == 12);

/// One `SamplePolyCBD_2` result as residues. They are *derived*
/// from the supplied PRF output, rather than being a claimed polynomial that
/// a prover could substitute.
#[derive(Clone, Copy)]
pub(crate) struct ConstrainedMlKem768Cbd2Polynomial {
    pub(crate) coefficients: Polynomial,
}

/// Constrains FIPS 203 Algorithm 8 with `eta = 2` over one exact 128-byte `PRF_2` output.
///
/// `prf_output` is an already-allocated wire array.
pub(crate) fn constrain_mlkem768_cbd2_noise_from_prf_output<Value: IValue>(
    context: &mut Context<Value>,
    prf_output: &[Byte; ML_KEM768_CBD2_PRF_BYTES],
) -> ConstrainedMlKem768Cbd2Polynomial {
    require_boolean_bytes(context, prf_output);
    let coefficients = std::array::from_fn(|coefficient| {
        let start = coefficient * ML_KEM768_CBD2_BITS_PER_COEFFICIENT;
        // FIPS `BytesToBits` enumerates each input byte least-significant bit
        // first. `Byte` handles are most-significant-bit first, hence `7 -`.
        let source_bit = |offset: usize| {
            let bit = start + offset;
            prf_output[bit / 8][7 - (bit % 8)]
        };
        cbd2_coefficient(
            context,
            [source_bit(0), source_bit(1)],
            [source_bit(2), source_bit(3)],
        )
    });
    ConstrainedMlKem768Cbd2Polynomial { coefficients }
}

/// Returns `x - y` for two two-bit populations `x,y in {0,1,2}`, a residue in `-2..=2`.
fn cbd2_coefficient<Value: IValue>(
    context: &mut Context<Value>,
    positive_bits: [Bit; ML_KEM768_CBD_ETA],
    negative_bits: [Bit; ML_KEM768_CBD_ETA],
) -> Residue {
    let [a, b] = positive_bits;
    let [c, d] = negative_bits;
    let value = eval!(context, (((a) + (b)) - (c)) - (d));
    Residue::new(value, -2, 2)
}

#[cfg(test)]
fn sample_poly_cbd2_reference(prf_output: &[u8; ML_KEM768_CBD2_PRF_BYTES]) -> [u16; ML_KEM768_N] {
    std::array::from_fn(|coefficient| {
        let start = coefficient * ML_KEM768_CBD2_BITS_PER_COEFFICIENT;
        let bit = |offset| (prf_output[(start + offset) / 8] >> ((start + offset) % 8)) & 1;
        let positive = i16::from(bit(0)) + i16::from(bit(1));
        let negative = i16::from(bit(2)) + i16::from(bit(3));
        u16::try_from((positive - negative).rem_euclid(i16::try_from(ML_KEM768_Q).unwrap()))
            .expect("a reduced ML-KEM coefficient is nonnegative and fits u16")
    })
}

#[cfg(test)]
mod tests;
