use super::*;
use crate::hash::sha384::{Byte, private_bytes};
use circuit_common::N_RESERVED;
use circuits::context::Context;
use stwo::core::fields::qm31::QM31;
fn b(c: &mut Context<QM31>, v: u16) -> B {
    let x: [Byte; 2] = private_bytes(c, &v.to_le_bytes()).try_into().unwrap();
    std::array::from_fn(|i| x[i / 8][7 - i % 8])
}
fn e(c: &mut Context<QM31>, a: B, n: u16) {
    let b = b(c, n);
    for i in 0..12 {
        eq(c, a[i], b[i])
    }
}
fn ok(mut c: Context<QM31>) -> bool {
    let z = c.zero();
    c.set_outputs(&[z; N_RESERVED]);
    c.finalize(false).is_circuit_valid()
}
#[test]
fn accepts_canonical_add_sub_and_mul() {
    let mut c = Context::<QM31>::new(N_RESERVED);
    let a = b(&mut c, 3328);
    let one = b(&mut c, 1);
    let two = b(&mut c, 2);
    let add = constrain_mlkem768_add_mod_q(&mut c, a, one);
    e(&mut c, add, 0);
    let sub = constrain_mlkem768_sub_mod_q(&mut c, one, two);
    e(&mut c, sub, 3328);
    let mul = constrain_mlkem768_mul_mod_q(&mut c, a, a);
    e(&mut c, mul, 1);
    let canonical = constrain_mlkem768_canonical_coefficient(&mut c, a);
    e(&mut c, canonical, 3328);
    assert!(ok(c));
}
#[test]
fn rejects_noncanonical() {
    let mut c = Context::<QM31>::new(N_RESERVED);
    let bad = b(&mut c, 3329);
    let _ = constrain_mlkem768_canonical_coefficient(&mut c, bad);
    assert!(!ok(c));
}
