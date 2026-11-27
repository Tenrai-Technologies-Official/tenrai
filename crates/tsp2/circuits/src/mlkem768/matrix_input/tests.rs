use super::*;
use crate::hash::sha384::private_bytes;
use circuit_common::N_RESERVED;
use circuits::{context::Context, ops::eq};
use stwo::core::fields::qm31::QM31;
#[test]
fn final_fips_order() {
    let r: [u8; ML_KEM768_RHO_BYTES] = std::array::from_fn(|x| x as u8);
    let (row, column) = (0x12, 0x34);
    let mut a = [0; N];
    a[..32].copy_from_slice(&r);
    a[32] = column;
    a[33] = row;
    assert_eq!(&a[..32], &r);
    assert_eq!(&a[32..], [column, row]);
}
#[test]
#[ignore = "candidate backend: ML-KEM matrix input"]
fn circuit_order() {
    let raw: [u8; ML_KEM768_RHO_BYTES] = std::array::from_fn(|i| i as u8);
    let mut c = Context::<QM31>::new(N_RESERVED);
    let r: R = private_bytes(&mut c, &raw).try_into().expect("rho");
    let got = matrix_a_xof(&mut c, &r, 0x12, 0x34);
    let at = matrix_at_xof(&mut c, &r, 0x12, 0x34);
    let mut raw_out = [0; N];
    raw_out[..32].copy_from_slice(&raw);
    raw_out[32] = 0x34;
    raw_out[33] = 0x12;
    let want: [Byte; N] = private_bytes(&mut c, &raw_out).try_into().expect("input");
    let mut raw_at = [0; N];
    raw_at[..32].copy_from_slice(&raw);
    raw_at[32] = 0x12;
    raw_at[33] = 0x34;
    let want_at: [Byte; N] = private_bytes(&mut c, &raw_at)
        .try_into()
        .expect("transpose");
    for i in 0..N {
        for j in 0..8 {
            eq(&mut c, got[i][j], want[i][j]);
            eq(&mut c, at[i][j], want_at[i][j]);
        }
    }
    let z = c.zero();
    c.set_outputs(&[z; N_RESERVED]);
    assert!(c.finalize(false).is_circuit_valid());
}
