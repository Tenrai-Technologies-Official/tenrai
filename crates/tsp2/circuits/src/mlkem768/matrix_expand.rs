//! The transposed matrix from one `rho`. Each entry appends its FIPS transpose indices and feeds
//! the SHAKE128 limbs to the SampleNTT selector; a five-block prefix with fewer than 256 valid
//! values makes the circuit unsatisfiable.

use circuits::{context::Context, ivalue::IValue};

use crate::{
    hash::sha384::Byte,
    mlkem768::matrix_input::matrix_at_xof,
    mlkem768::ntt::ScalarPolynomial,
    mlkem768::public_key::{ML_KEM768_K, ML_KEM768_RHO_BYTES},
    mlkem768::sample_ntt::constrain_mlkem768_sample_ntt,
    mlkem768::shake128_stream::constrain_mlkem768_shake128_limbs,
};

pub(crate) type MlKem768MatrixTranspose = [[ScalarPolynomial; ML_KEM768_K]; ML_KEM768_K];
const _: () = assert!(ML_KEM768_K == 3);

/// `A^T[row,column]` uses the input `rho || row || column`. Indices are fixed by the caller's
/// circuit construction, never witnesses.
pub(crate) fn constrain_mlkem768_matrix_transpose_entry<V: IValue>(
    context: &mut Context<V>,
    rho: &[Byte; ML_KEM768_RHO_BYTES],
    row: usize,
    column: usize,
) -> ScalarPolynomial {
    assert!(row < ML_KEM768_K && column < ML_KEM768_K);
    let input = matrix_at_xof(context, rho, row as u8, column as u8);
    let stream = constrain_mlkem768_shake128_limbs(context, &input);
    constrain_mlkem768_sample_ntt(context, &stream)
}

/// Expands all nine entries from the same authenticated public-key rho wires.
pub(crate) fn constrain_mlkem768_matrix_transpose<V: IValue>(
    context: &mut Context<V>,
    rho: &[Byte; ML_KEM768_RHO_BYTES],
) -> MlKem768MatrixTranspose {
    std::array::from_fn(|row| {
        std::array::from_fn(|column| {
            constrain_mlkem768_matrix_transpose_entry(context, rho, row, column)
        })
    })
}

#[cfg(test)]
mod tests;
