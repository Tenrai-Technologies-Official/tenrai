//! Canonical FIPS 203 decoding of an ML-KEM-768 public key: a recipient registry carries only
//! canonical keys.

use circuits::{context::Context, ivalue::IValue};

#[cfg(test)]
use crate::hash::sha384::private_bytes;
use crate::{
    hash::sha384::{Bit, Byte, require_boolean_bytes},
    mlkem768::hash_frontend::ML_KEM768_PUBLIC_KEY_BYTES,
    mlkem768::ntt::{Coefficient, ScalarPolynomial},
};

/// ML-KEM-768 has three degree-255 polynomials in a public key.
pub(crate) const ML_KEM768_K: usize = 3;
pub(crate) const ML_KEM768_N: usize = 256;
pub(crate) const ML_KEM768_POLYNOMIAL_COEFFICIENT_BITS: usize = 12;
pub(crate) const ML_KEM768_Q: u16 = 3_329;
pub(crate) const ML_KEM768_PUBLIC_KEY_POLYNOMIAL_BYTES: usize =
    ML_KEM768_K * ML_KEM768_N * ML_KEM768_POLYNOMIAL_COEFFICIENT_BITS / 8;
pub(crate) const ML_KEM768_RHO_BYTES: usize = 32;

const _: () = assert!(ML_KEM768_PUBLIC_KEY_POLYNOMIAL_BYTES == 1_152);
const _: () = assert!(
    ML_KEM768_PUBLIC_KEY_POLYNOMIAL_BYTES + ML_KEM768_RHO_BYTES == ML_KEM768_PUBLIC_KEY_BYTES
);
const _: () = assert!(ML_KEM768_Q < (1 << ML_KEM768_POLYNOMIAL_COEFFICIENT_BITS));

/// The canonical decoded public key: its coefficients, packed from the raw byte handles and
/// checked against `q`, and the same `rho` handles.
#[derive(Clone, Copy)]
pub(crate) struct ConstrainedMlKem768PublicKey {
    pub(crate) coefficients: [ScalarPolynomial; ML_KEM768_K],
    pub(crate) rho: [Byte; ML_KEM768_RHO_BYTES],
}

/// Decode canonical 12-bit coefficients from the public-key handles used by K-PKE.
pub(crate) fn constrain_mlkem768_canonical_public_key<Value: IValue>(
    context: &mut Context<Value>,
    public_key: &[Byte; ML_KEM768_PUBLIC_KEY_BYTES],
) -> ConstrainedMlKem768PublicKey {
    require_boolean_bytes(context, public_key);
    let coefficients = std::array::from_fn(|polynomial| {
        std::array::from_fn(|coefficient| {
            let global_coefficient = polynomial * ML_KEM768_N + coefficient;
            let bits: [Bit; ML_KEM768_POLYNOMIAL_COEFFICIENT_BITS] = std::array::from_fn(|bit| {
                let packed_bit = global_coefficient * ML_KEM768_POLYNOMIAL_COEFFICIENT_BITS + bit;
                let byte_index = packed_bit / 8;
                let bit_in_byte = packed_bit % 8;
                // `Byte` is most-significant-bit first, whereas FIPS
                // ByteDecode takes the raw byte stream least-significant
                // bit first.
                public_key[byte_index][7 - bit_in_byte]
            });
            Coefficient::from_checked_bits(context, bits)
        })
    });
    let rho: [Byte; ML_KEM768_RHO_BYTES] = public_key
        [ML_KEM768_PUBLIC_KEY_POLYNOMIAL_BYTES..ML_KEM768_PUBLIC_KEY_BYTES]
        .try_into()
        .expect("the ML-KEM public key has a fixed rho tail");
    ConstrainedMlKem768PublicKey { coefficients, rho }
}

/// Host-side canonicality check for test fixtures.
#[cfg(test)]
fn public_key_is_canonical(public_key: &[u8; ML_KEM768_PUBLIC_KEY_BYTES]) -> bool {
    (0..ML_KEM768_K * ML_KEM768_N).all(|coefficient| {
        let bit_offset = coefficient * ML_KEM768_POLYNOMIAL_COEFFICIENT_BITS;
        let mut value = 0_u16;
        for bit in 0..ML_KEM768_POLYNOMIAL_COEFFICIENT_BITS {
            let absolute = bit_offset + bit;
            value |= u16::from((public_key[absolute / 8] >> (absolute % 8)) & 1) << bit;
        }
        value < ML_KEM768_Q
    })
}

#[cfg(test)]
mod tests;
