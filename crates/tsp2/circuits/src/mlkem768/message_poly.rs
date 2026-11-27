//! Constrain FIPS 203 `Decompress_1(ByteDecode_1(m))` for K-PKE.
//! Use the encapsulation message handles. Each bit selects 0 or 1665 in `v`.

use circuits::{context::Context, eval, ivalue::IValue, wrappers::M31Wrapper};
use stwo::core::fields::m31::M31;

use crate::{
    hash::sha384::{Byte, require_boolean_bytes},
    mlkem768::hash_frontend::ML_KEM768_ENCAPSULATION_SEED_BYTES,
    mlkem768::ntt::{Polynomial, Residue},
    mlkem768::public_key::{ML_KEM768_N, ML_KEM768_Q},
};

const ML_KEM768_MESSAGE_BITS: usize = ML_KEM768_ENCAPSULATION_SEED_BYTES * 8;
const ML_KEM768_DECOMPRESS_1_ONE: u16 = ML_KEM768_Q.div_ceil(2);

const _: () = assert!(ML_KEM768_MESSAGE_BITS == ML_KEM768_N);
const _: () = assert!(ML_KEM768_DECOMPRESS_1_ONE == 1_665);
const _: () = assert!(ML_KEM768_DECOMPRESS_1_ONE < ML_KEM768_Q);

/// The 256 `Z_q` coefficients that Algorithm 14 adds to `v`.
/// Each coefficient is little-endian to match FIPS polynomial encoding.
#[derive(Clone, Copy)]
pub(crate) struct ConstrainedMlKem768MessagePolynomial {
    pub(crate) coefficients: Polynomial,
}

/// Use `message[i][7 - j]` to decode least-significant bits first.
/// Multiply each Boolean bit by 1665.
pub(crate) fn constrain_mlkem768_message_polynomial<Value: IValue>(
    context: &mut Context<Value>,
    message: &[Byte; ML_KEM768_ENCAPSULATION_SEED_BYTES],
) -> ConstrainedMlKem768MessagePolynomial {
    require_boolean_bytes(context, message);
    let one =
        *M31Wrapper::const_m31(context, M31::from(u32::from(ML_KEM768_DECOMPRESS_1_ONE))).raw();
    let coefficients = std::array::from_fn(|coefficient| {
        let message_bit = message[coefficient / 8][7 - (coefficient % 8)];
        let value = eval!(context, (message_bit) * (one));
        Residue::new(value, 0, i64::from(ML_KEM768_DECOMPRESS_1_ONE))
    });
    ConstrainedMlKem768MessagePolynomial { coefficients }
}

#[cfg(test)]
fn message_polynomial_reference(
    message: &[u8; ML_KEM768_ENCAPSULATION_SEED_BYTES],
) -> [u16; ML_KEM768_N] {
    std::array::from_fn(|coefficient| {
        if ((message[coefficient / 8] >> (coefficient % 8)) & 1) != 0 {
            ML_KEM768_DECOMPRESS_1_ONE
        } else {
            0
        }
    })
}

#[cfg(test)]
mod tests;
