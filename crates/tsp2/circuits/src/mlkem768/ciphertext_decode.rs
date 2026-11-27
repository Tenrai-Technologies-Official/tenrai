//! FIPS 203 `ByteDecode` of the ML-KEM-768 ciphertext, over the 1,088 raw capsule bytes.
//!
//! ```text
//! c = ByteEncode_10(u[0]) || ByteEncode_10(u[1]) || ByteEncode_10(u[2]) || ByteEncode_4(v)
//! ```

use circuits::{context::Context, ivalue::IValue};

use crate::{
    capsule::witness::TSP2_CAPSULE_KEM_CIPHERTEXT_BYTES,
    hash::sha384::{Bit, Byte, require_boolean_bytes},
    mlkem768::public_key::{ML_KEM768_K, ML_KEM768_N},
};

/// FIPS 203 ML-KEM-768 compression width for each `u` coefficient.
pub(crate) const ML_KEM768_CIPHERTEXT_U_BITS: usize = 10;
/// FIPS 203 ML-KEM-768 compression width for each `v` coefficient.
pub(crate) const ML_KEM768_CIPHERTEXT_V_BITS: usize = 4;
/// Encoded width of one compressed degree-255 `u` polynomial.
pub(crate) const ML_KEM768_CIPHERTEXT_U_POLYNOMIAL_BYTES: usize =
    ML_KEM768_N * ML_KEM768_CIPHERTEXT_U_BITS / 8;
/// Encoded width of the compressed degree-255 `v` polynomial.
pub(crate) const ML_KEM768_CIPHERTEXT_V_BYTES: usize =
    ML_KEM768_N * ML_KEM768_CIPHERTEXT_V_BITS / 8;
/// Encoded width of the complete compressed `u` vector.
pub(crate) const ML_KEM768_CIPHERTEXT_U_BYTES: usize =
    ML_KEM768_K * ML_KEM768_CIPHERTEXT_U_POLYNOMIAL_BYTES;

const _: () = assert!(ML_KEM768_K == 3);
const _: () = assert!(ML_KEM768_N == 256);
const _: () = assert!(ML_KEM768_CIPHERTEXT_U_POLYNOMIAL_BYTES == 320);
const _: () = assert!(ML_KEM768_CIPHERTEXT_U_BYTES == 960);
const _: () = assert!(ML_KEM768_CIPHERTEXT_V_BYTES == 128);
const _: () = assert!(
    ML_KEM768_CIPHERTEXT_U_BYTES + ML_KEM768_CIPHERTEXT_V_BYTES
        == TSP2_CAPSULE_KEM_CIPHERTEXT_BYTES
);

/// The compressed coefficient handles decoded directly from one raw ML-KEM-768 ciphertext.
///
/// Each coefficient is least-significant-bit first, exactly as FIPS 203 `ByteDecode_d` enumerates
/// the input byte stream.
#[derive(Clone, Copy)]
pub(crate) struct ConstrainedMlKem768CiphertextByteDecode {
    pub(crate) u: [[[Bit; ML_KEM768_CIPHERTEXT_U_BITS]; ML_KEM768_N]; ML_KEM768_K],
    pub(crate) v: [[Bit; ML_KEM768_CIPHERTEXT_V_BITS]; ML_KEM768_N],
}

/// Use the raw capsule handles for FIPS `ByteDecode_10` and `ByteDecode_4`.
/// Read `ciphertext[i][7 - j]` because `Byte` stores bits most-significant first.
pub(crate) fn constrain_mlkem768_ciphertext_byte_decode<Value: IValue>(
    context: &mut Context<Value>,
    ciphertext: &[Byte; TSP2_CAPSULE_KEM_CIPHERTEXT_BYTES],
) -> ConstrainedMlKem768CiphertextByteDecode {
    require_boolean_bytes(context, ciphertext);

    let u = std::array::from_fn(|polynomial| {
        std::array::from_fn(|coefficient| {
            let coefficient_start =
                (polynomial * ML_KEM768_N + coefficient) * ML_KEM768_CIPHERTEXT_U_BITS;
            std::array::from_fn(|bit| fips_little_endian_bit(ciphertext, coefficient_start + bit))
        })
    });
    let v = std::array::from_fn(|coefficient| {
        let coefficient_start =
            ML_KEM768_CIPHERTEXT_U_BYTES * 8 + coefficient * ML_KEM768_CIPHERTEXT_V_BITS;
        std::array::from_fn(|bit| fips_little_endian_bit(ciphertext, coefficient_start + bit))
    });

    ConstrainedMlKem768CiphertextByteDecode { u, v }
}

/// Selects one FIPS `BytesToBits` bit from the raw ciphertext wire array.
///
/// The caller supplies an in-range fixed offset derived solely from the ML-KEM
/// parameter constants above; there is no witness-controlled indexing.
fn fips_little_endian_bit(
    ciphertext: &[Byte; TSP2_CAPSULE_KEM_CIPHERTEXT_BYTES],
    bit_offset: usize,
) -> Bit {
    ciphertext[bit_offset / 8][7 - (bit_offset % 8)]
}

#[cfg(test)]
fn byte_decode_reference<const WIDTH: usize, const COEFFICIENTS: usize>(
    bytes: &[u8],
) -> [u16; COEFFICIENTS] {
    assert_eq!(bytes.len() * 8, WIDTH * COEFFICIENTS);
    std::array::from_fn(|coefficient| {
        (0..WIDTH).fold(0_u16, |value, bit| {
            let offset = coefficient * WIDTH + bit;
            value | (u16::from((bytes[offset / 8] >> (offset % 8)) & 1) << bit)
        })
    })
}

#[cfg(test)]
mod tests;
