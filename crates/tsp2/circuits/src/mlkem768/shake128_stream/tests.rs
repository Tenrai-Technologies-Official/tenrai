use super::*;
use crate::hash::sha384::private_bytes;
use circuit_common::N_RESERVED;
use circuits::{ivalue::NoValue, ops::eq};
use sha3::{
    Shake128,
    digest::{ExtendableOutput, Update, XofReader},
};
use stwo::core::fields::qm31::QM31;
fn host(x: &[u8; ML_KEM768_MATRIX_XOF_INPUT_BYTES]) -> [u8; ML_KEM768_MATRIX_XOF_PREFIX_BYTES] {
    let mut h = Shake128::default();
    h.update(x);
    let mut o = [0; ML_KEM768_MATRIX_XOF_PREFIX_BYTES];
    h.finalize_xof().read(&mut o);
    o
}

fn message(salt: u8) -> [u8; ML_KEM768_MATRIX_XOF_INPUT_BYTES] {
    std::array::from_fn(|index| {
        (index as u8)
            .wrapping_mul(37)
            .wrapping_add(salt)
            .rotate_left((index % 7) as u32)
    })
}

#[test]
fn host_prefix_is_five_shake128_blocks() {
    let o = host(&[0; ML_KEM768_MATRIX_XOF_INPUT_BYTES]);
    assert_eq!(o.len(), ML_KEM768_MATRIX_XOF_PREFIX_BYTES);
    assert_eq!(
        &o[..32],
        &[
            0x49, 0xdf, 0xd9, 0x80, 0x9b, 0xbc, 0x54, 0x01, 0x4a, 0xab, 0xcc, 0x6a, 0x9a, 0x19,
            0xf5, 0xed, 0x48, 0xad, 0x57, 0xd9, 0x19, 0x02, 0x91, 0x72, 0x01, 0xb6, 0x89, 0x78,
            0x2a, 0xc6, 0xc7, 0x5e
        ]
    );
    assert_ne!(&o[..RATE], &o[RATE..2 * RATE]);
}

#[test]
fn limbs_match_the_host_stream_with_a_fixed_topology() {
    let template = {
        let mut c = Context::<NoValue>::new(N_RESERVED);
        let input = private_bytes(&mut c, &message(0))
            .try_into()
            .expect("matrix input");
        let _ = constrain_mlkem768_shake128_limbs(&mut c, &input);
        let z = c.zero();
        c.set_outputs(&[z; N_RESERVED]);
        c.finalize(false)
    };
    for salt in [0x39, 0xa7] {
        let raw = message(salt);
        let expected = host(&raw);
        let mut c = Context::<QM31>::new(N_RESERVED);
        let input = private_bytes(&mut c, &raw)
            .try_into()
            .expect("matrix input");
        let limbs = constrain_mlkem768_shake128_limbs(&mut c, &input);
        for (index, limb) in limbs.iter().enumerate() {
            let want = u32::from(expected[2 * index]) | (u32::from(expected[2 * index + 1]) << 8);
            assert_eq!(c.get(*limb).to_m31_array()[0].0, want, "limb {index}");
        }
        let z = c.zero();
        c.set_outputs(&[z; N_RESERVED]);
        let finalized = c.finalize(false);
        assert!(finalized.is_circuit_valid());
        assert!(
            template.circuit() == finalized.circuit(),
            "the topology depends on the witness"
        );
    }
}

#[test]
fn a_limb_of_another_stream_is_rejected() {
    let raw = message(0x51);
    let mut expected = host(&raw);
    expected[100] ^= 1;
    let mut c = Context::<QM31>::new(N_RESERVED);
    let input = private_bytes(&mut c, &raw)
        .try_into()
        .expect("matrix input");
    let limbs = constrain_mlkem768_shake128_limbs(&mut c, &input);
    let want = u32::from(expected[100]) | (u32::from(expected[101]) << 8);
    let want = c.constant(QM31::from(want));
    eq(&mut c, limbs[50], want);
    let z = c.zero();
    c.set_outputs(&[z; N_RESERVED]);
    assert!(!c.finalize(false).is_circuit_valid());
}

#[test]
#[ignore = "candidate backend: five-block ML-KEM SHAKE128 circuit"]
fn circuit_matches_sha3_shake128_prefix() {
    let raw = std::array::from_fn(|i| (0x31_u8).wrapping_add((i as u8).wrapping_mul(17)));
    let expected = host(&raw);
    let mut c = Context::<QM31>::new(N_RESERVED);
    let input: [Byte; ML_KEM768_MATRIX_XOF_INPUT_BYTES] = private_bytes(&mut c, &raw)
        .try_into()
        .expect("matrix input");
    let got = constrain_mlkem768_shake128_prefix(&mut c, &input);
    let want: [Byte; ML_KEM768_MATRIX_XOF_PREFIX_BYTES] =
        private_bytes(&mut c, &expected).try_into().expect("prefix");
    for i in 0..ML_KEM768_MATRIX_XOF_PREFIX_BYTES {
        for b in 0..8 {
            eq(&mut c, got[i][b], want[i][b]);
        }
    }
    let z = c.zero();
    c.set_outputs(&[z; N_RESERVED]);
    assert!(c.finalize(false).is_circuit_valid());
}
