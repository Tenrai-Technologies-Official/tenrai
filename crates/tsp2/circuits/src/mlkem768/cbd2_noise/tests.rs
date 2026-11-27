use circuit_common::N_RESERVED;
use circuits::context::Context;
use stwo::core::fields::qm31::QM31;

use super::*;
use crate::hash::sha384::private_bytes;

#[test]
fn cbd2_reference_uses_fips_little_endian_input_bit_order() {
    let mut prf_output = [0_u8; ML_KEM768_CBD2_PRF_BYTES];
    // Input bits are [1, 0, 1, 1] in FIPS order: x = 1, y = 2.
    prf_output[0] = 0b0000_1101;
    let coefficients = sample_poly_cbd2_reference(&prf_output);
    assert_eq!(coefficients[0], ML_KEM768_Q - 1);
    assert!(
        coefficients[1..]
            .iter()
            .all(|coefficient| *coefficient == 0)
    );
}

#[test]
fn cbd2_reference_covers_all_five_canonical_outputs() {
    let mut prf_output = [0_u8; ML_KEM768_CBD2_PRF_BYTES];
    // Coefficients 0..4 respectively encode: 0, 1, 2, q-1, q-2.
    prf_output[0] = 0b0001_0000;
    prf_output[1] = 0b0100_0011;
    prf_output[2] = 0b0000_1100;
    let coefficients = sample_poly_cbd2_reference(&prf_output);
    assert_eq!(
        &coefficients[..5],
        &[0, 1, 2, ML_KEM768_Q - 1, ML_KEM768_Q - 2]
    );
}

#[test]
fn every_cbd2_input_gives_its_difference() {
    for input in 0..16_u32 {
        let mut context = Context::<QM31>::new(N_RESERVED);
        let bits: [Bit; 4] =
            std::array::from_fn(|bit| context.constant(QM31::from((input >> bit) & 1)));
        let value = cbd2_coefficient(&mut context, [bits[0], bits[1]], [bits[2], bits[3]]);
        let difference = (input & 1) as i64 + ((input >> 1) & 1) as i64
            - ((input >> 2) & 1) as i64
            - ((input >> 3) & 1) as i64;
        assert_eq!(value.integer(&context), difference, "input {input:04b}");
    }
}

#[test]
fn cbd2_noise_circuit_accepts_one_exact_prf_output() {
    let raw: [u8; ML_KEM768_CBD2_PRF_BYTES] =
        std::array::from_fn(|index| (index as u8).wrapping_mul(37));
    let prf_output = raw;
    let mut context = Context::<QM31>::new(N_RESERVED);
    let prf_output: [Byte; ML_KEM768_CBD2_PRF_BYTES] = private_bytes(&mut context, &prf_output)
        .try_into()
        .expect("the ML-KEM-768 CBD2 PRF output has a fixed width");
    let noise = constrain_mlkem768_cbd2_noise_from_prf_output(&mut context, &prf_output);
    for (coefficient, want) in noise
        .coefficients
        .iter()
        .zip(sample_poly_cbd2_reference(&raw))
    {
        assert_eq!(
            coefficient
                .integer(&context)
                .rem_euclid(i64::from(ML_KEM768_Q)),
            i64::from(want)
        );
    }
    let zero = context.zero();
    context.set_outputs(&[zero; N_RESERVED]);
    assert!(context.finalize(false).is_circuit_valid());
}
