use circuit_common::N_RESERVED;
use circuits::context::Context;
use stwo::core::fields::qm31::QM31;

use super::*;
use crate::hash::sha384::private_bytes;

#[test]
fn message_polynomial_uses_fips_little_endian_message_bits() {
    let mut message = [0_u8; ML_KEM768_ENCAPSULATION_SEED_BYTES];
    message[0] = 0b1000_0001;
    message[1] = 0b0000_0001;
    let polynomial = message_polynomial_reference(&message);
    assert_eq!(polynomial[0], ML_KEM768_DECOMPRESS_1_ONE);
    assert_eq!(polynomial[7], ML_KEM768_DECOMPRESS_1_ONE);
    assert_eq!(polynomial[8], ML_KEM768_DECOMPRESS_1_ONE);
    assert_eq!(polynomial[1], 0);
    assert_eq!(polynomial[9], 0);
}

#[test]
#[ignore = "candidate-backend qualification: ML-KEM-768 message polynomial circuit"]
fn message_polynomial_circuit_reuses_encapsulation_message_handles() {
    let mut message = [0_u8; ML_KEM768_ENCAPSULATION_SEED_BYTES];
    message[0] = 1;
    let mut context = Context::<QM31>::new(N_RESERVED);
    let message: [Byte; ML_KEM768_ENCAPSULATION_SEED_BYTES] = private_bytes(&mut context, &message)
        .try_into()
        .expect("the encapsulation message has the fixed ML-KEM-768 width");
    let polynomial = constrain_mlkem768_message_polynomial(&mut context, &message);
    let values = polynomial
        .coefficients
        .map(|coefficient| context.get(coefficient.value()).to_m31_array()[0].0);
    assert_eq!(values[0], u32::from(ML_KEM768_DECOMPRESS_1_ONE));
    assert!(values[1..].iter().all(|value| *value == 0));
    let zero = context.zero();
    context.set_outputs(&[zero; N_RESERVED]);
    assert!(context.finalize(false).is_circuit_valid());
}
