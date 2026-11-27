use crate::hash::sha384::{Byte, require_boolean_bytes};
use crate::mlkem768::public_key::ML_KEM768_RHO_BYTES;
use circuits::{context::Context, ivalue::IValue, wrappers::M31Wrapper};
use stwo::core::fields::m31::M31;
const N: usize = ML_KEM768_RHO_BYTES + 2;
const _: () = assert!(ML_KEM768_RHO_BYTES == 32);
const _: () = assert!(N == 34);
type R = [Byte; ML_KEM768_RHO_BYTES];
fn b<V: IValue>(c: &mut Context<V>, x: u8) -> Byte {
    std::array::from_fn(|i| {
        M31Wrapper::const_m31(c, M31::from(((x >> (7 - i)) & 1) as u32))
            .raw()
            .to_owned()
    })
}
/// Final FIPS `A[row,column]`: exactly `rho || column || row`.
pub(crate) fn matrix_a_xof<V: IValue>(c: &mut Context<V>, r: &R, i: u8, j: u8) -> [Byte; N] {
    require_boolean_bytes(c, r);
    let mut o = [r[0]; N];
    o[..32].copy_from_slice(r);
    o[32] = b(c, j);
    o[33] = b(c, i);
    o
}
/// Physical `A^T[row,column]`, hence exactly `rho || row || column`.
pub(crate) fn matrix_at_xof<V: IValue>(c: &mut Context<V>, r: &R, i: u8, j: u8) -> [Byte; N] {
    matrix_a_xof(c, r, j, i)
}
#[cfg(test)]
mod tests;
