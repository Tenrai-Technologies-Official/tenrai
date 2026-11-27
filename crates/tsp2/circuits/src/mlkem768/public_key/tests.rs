use circuit_common::N_RESERVED;
use circuits::context::Context;
use stwo::core::fields::qm31::QM31;

use super::*;

fn canonical_fixture() -> [u8; ML_KEM768_PUBLIC_KEY_BYTES] {
    let mut public_key = [0_u8; ML_KEM768_PUBLIC_KEY_BYTES];
    for (index, byte) in public_key[ML_KEM768_PUBLIC_KEY_POLYNOMIAL_BYTES..]
        .iter_mut()
        .enumerate()
    {
        *byte = 0x39_u8.wrapping_add((index as u8).wrapping_mul(17));
    }
    public_key
}

#[test]
fn host_decoder_rejects_a_noncanonical_12_bit_coefficient() {
    let mut public_key = canonical_fixture();
    assert!(public_key_is_canonical(&public_key));
    // First FIPS little-endian 12-bit value: 0xFFF, above q.
    public_key[0] = 0xff;
    public_key[1] = 0x0f;
    assert!(!public_key_is_canonical(&public_key));
}

#[test]
#[ignore = "candidate-backend qualification: ML-KEM-768 canonical public-key circuit"]
fn canonical_public_key_circuit_accepts_exact_fips_encoding() {
    let public_key = canonical_fixture();
    let mut context = Context::<QM31>::new(N_RESERVED);
    let public_key: [Byte; ML_KEM768_PUBLIC_KEY_BYTES] = private_bytes(&mut context, &public_key)
        .try_into()
        .expect("the public key has its fixed byte width");
    let decoded = constrain_mlkem768_canonical_public_key(&mut context, &public_key);
    let expected_rho: [Byte; ML_KEM768_RHO_BYTES] = public_key
        [ML_KEM768_PUBLIC_KEY_POLYNOMIAL_BYTES..]
        .try_into()
        .expect("the public key has its fixed rho tail");
    assert_eq!(decoded.rho, expected_rho);
    let zero = context.zero();
    context.set_outputs(&[zero; N_RESERVED]);
    assert!(context.finalize(false).is_circuit_valid());
}

#[test]
#[ignore = "candidate-backend qualification: ML-KEM-768 canonical public-key circuit"]
fn canonical_public_key_circuit_rejects_noncanonical_coefficient() {
    let mut public_key = canonical_fixture();
    public_key[0] = 0xff;
    public_key[1] = 0x0f;
    let mut context = Context::<QM31>::new(N_RESERVED);
    let public_key: [Byte; ML_KEM768_PUBLIC_KEY_BYTES] = private_bytes(&mut context, &public_key)
        .try_into()
        .expect("the public key has its fixed byte width");
    let _decoded = constrain_mlkem768_canonical_public_key(&mut context, &public_key);
    let zero = context.zero();
    context.set_outputs(&[zero; N_RESERVED]);
    assert!(!context.finalize(false).is_circuit_valid());
}
