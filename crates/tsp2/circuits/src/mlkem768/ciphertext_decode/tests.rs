use circuit_common::N_RESERVED;
use circuits::context::Context;
use stwo::core::fields::qm31::QM31;

use super::*;
use crate::hash::sha384::private_bytes;

#[test]
fn host_byte_decode_uses_fips_little_endian_order_at_all_ciphertext_boundaries() {
    let mut ciphertext = [0_u8; TSP2_CAPSULE_KEM_CIPHERTEXT_BYTES];
    // Coefficient 0 of u[0] crosses bytes 0 and 1.
    ciphertext[0] = 0xa5;
    ciphertext[1] = 0x03;
    // The last coefficient of u[0] ends at the last bit of byte 319.
    ciphertext[ML_KEM768_CIPHERTEXT_U_POLYNOMIAL_BYTES - 1] = 0x80;
    // u[1] begins immediately at byte 320.
    ciphertext[ML_KEM768_CIPHERTEXT_U_POLYNOMIAL_BYTES] = 0x80;
    // V begins immediately after the third u polynomial and packs two four-bit values per byte in
    // low-nibble-first FIPS order.
    ciphertext[ML_KEM768_CIPHERTEXT_U_BYTES] = 0xa5;
    ciphertext[TSP2_CAPSULE_KEM_CIPHERTEXT_BYTES - 1] = 0xb4;

    let u0 = byte_decode_reference::<ML_KEM768_CIPHERTEXT_U_BITS, ML_KEM768_N>(
        &ciphertext[..ML_KEM768_CIPHERTEXT_U_POLYNOMIAL_BYTES],
    );
    let u1 = byte_decode_reference::<ML_KEM768_CIPHERTEXT_U_BITS, ML_KEM768_N>(
        &ciphertext
            [ML_KEM768_CIPHERTEXT_U_POLYNOMIAL_BYTES..2 * ML_KEM768_CIPHERTEXT_U_POLYNOMIAL_BYTES],
    );
    let v = byte_decode_reference::<ML_KEM768_CIPHERTEXT_V_BITS, ML_KEM768_N>(
        &ciphertext[ML_KEM768_CIPHERTEXT_U_BYTES..],
    );

    assert_eq!(u0[0], 0x3a5);
    assert_eq!(u0[ML_KEM768_N - 1], 1 << 9);
    assert_eq!(u1[0], 1 << 7);
    assert_eq!(v[0], 0x5);
    assert_eq!(v[1], 0xa);
    assert_eq!(v[ML_KEM768_N - 2], 0x4);
    assert_eq!(v[ML_KEM768_N - 1], 0xb);
}

#[test]
#[ignore = "candidate-backend qualification: ML-KEM-768 ciphertext ByteDecode circuit"]
fn ciphertext_byte_decode_circuit_reuses_exact_raw_byte_handles() {
    let mut raw = [0_u8; TSP2_CAPSULE_KEM_CIPHERTEXT_BYTES];
    raw[0] = 0x01;
    raw[ML_KEM768_CIPHERTEXT_U_BYTES] = 0x10;
    let mut context = Context::<QM31>::new(N_RESERVED);
    let ciphertext: [Byte; TSP2_CAPSULE_KEM_CIPHERTEXT_BYTES] = private_bytes(&mut context, &raw)
        .try_into()
        .expect("the ML-KEM-768 ciphertext has its fixed width");
    let decoded = constrain_mlkem768_ciphertext_byte_decode(&mut context, &ciphertext);

    assert_eq!(decoded.u[0][0][0], ciphertext[0][7]);
    assert_eq!(decoded.v[0][0], ciphertext[ML_KEM768_CIPHERTEXT_U_BYTES][7]);
    assert_eq!(decoded.v[0][3], ciphertext[ML_KEM768_CIPHERTEXT_U_BYTES][4]);
    let zero = context.zero();
    context.set_outputs(&[zero; N_RESERVED]);
    assert!(context.finalize(false).is_circuit_valid());
}
