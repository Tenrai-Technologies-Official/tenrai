use super::{I256, U256, U512};

#[test]
fn u256_big_endian_encoding_is_fixed_width() {
    let bytes = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
        0x1e, 0x1f,
    ];
    let value = U256::from_be_bytes(bytes);
    assert_eq!(value.to_be_bytes(), bytes);
    assert_eq!(
        value.limbs(),
        [
            0x1819_1a1b_1c1d_1e1f,
            0x1011_1213_1415_1617,
            0x0809_0a0b_0c0d_0e0f,
            0x0001_0203_0405_0607
        ]
    );
    assert_eq!(U256::from_be_slice(&bytes), Some(value));
    assert_eq!(U256::from_be_slice(&bytes[..31]), None);
}

#[test]
fn u256_checked_arithmetic_does_not_wrap() {
    assert_eq!(U256::MAX.checked_add(U256::ONE), None);
    assert_eq!(U256::ZERO.checked_sub(U256::ONE), None);
    assert_eq!(U256::MAX.saturating_add(U256::ONE), U256::MAX);
    assert_eq!(U256::ZERO.saturating_sub(U256::ONE), U256::ZERO);

    let value = U256::from_limbs([u64::MAX, u64::MAX, 7, 0]);
    assert_eq!(
        value.checked_add(U256::ONE),
        Some(U256::from_limbs([0, 0, 8, 0]))
    );
    assert_eq!(
        U256::from_limbs([0, 0, 8, 0]).checked_sub(U256::ONE),
        Some(value)
    );
}

#[test]
fn u256_bits_and_shifts_have_explicit_bounds() {
    assert_eq!(U256::ZERO.bit_len(), 0);
    assert_eq!(U256::ONE.bit_len(), 1);
    assert_eq!(U256::ONE.checked_shl(255).unwrap().bit_len(), 256);
    assert_eq!(U256::ONE.checked_shl(256), None);
    assert_eq!(U256::ONE.checked_shr(256), None);
    assert_eq!(U256::ONE.bit(256), None);

    let high = U256::ONE.checked_shl(255).unwrap();
    assert_eq!(high.checked_shl_exact(1), None);
    assert_eq!(U256::ONE.checked_shl_exact(255).unwrap(), high);
    assert_eq!(high.checked_shr(255), Some(U256::ONE));
}

#[test]
fn u256_products_preserve_all_512_bits() {
    let factor = 0xfedc_ba98_7654_3210_u64;
    let value = U256::from_limbs([0xffff_ffff_ffff_ffff, 0x0123_4567_89ab_cdef, 7, 0]);
    let product = value.mul_u64(factor);
    let (quotient, remainder) = product.div_rem_u64(factor).unwrap();
    assert_eq!(remainder, 0);
    assert_eq!(quotient.try_to_u256(), Some(value));

    let square = U256::MAX.mul_u256(U256::MAX);
    assert_eq!(
        square.limbs(),
        [1, 0, 0, 0, u64::MAX - 1, u64::MAX, u64::MAX, u64::MAX]
    );
    assert_eq!(square.bit_len(), 512);
}

#[test]
fn u512_conversion_and_bounds_are_explicit() {
    let value = U512::from_u256(U256::from_u64(42));
    assert_eq!(value.try_to_u256(), Some(U256::from_u64(42)));
    assert_eq!(value.checked_shl(512), None);
    assert_eq!(value.checked_shr(512), None);
    assert_eq!(U512::MAX.checked_shl_exact(1), None);
    assert_eq!(
        value.checked_shl_exact(7).unwrap().checked_shr(7),
        Some(value)
    );

    let high = U512::from_limbs([0, 0, 0, 0, 1, 0, 0, 0]);
    assert_eq!(high.try_to_u256(), None);
    assert_eq!(high.clamp_u256(), U256::MAX);
    assert_eq!(U512::MAX.checked_add(U512::from_u256(U256::ONE)), None);
}

#[test]
fn i256_signed_bounds_and_twos_complement_are_stable() {
    assert_eq!(I256::from_i64(-1).to_be_bytes(), [0xff; 32]);
    assert_eq!(I256::from_i64(-1).checked_add(I256::ONE), Some(I256::ZERO));
    assert_eq!(I256::MAX.checked_add(I256::ONE), None);
    assert_eq!(I256::MIN.checked_sub(I256::ONE), None);
    assert_eq!(I256::MIN.checked_sub(I256::MIN), Some(I256::ZERO));
    assert_eq!(I256::MIN.checked_neg(), None);
    assert!(I256::from_i64(-2) < I256::from_i64(-1));
    assert!(I256::from_i64(-1) < I256::ZERO);
}

#[test]
fn i256_floor_division_rounds_toward_negative_infinity() {
    let value = I256::from_i64(-1).checked_mul_u64(65_536).unwrap();
    assert_eq!(value.div_floor_u64(45_000), Some(I256::from_i64(-2)));
    assert_eq!(
        I256::from_i64(-1).div_floor_u64(2),
        Some(I256::from_i64(-1))
    );
    assert_eq!(
        I256::from_i64(-90_000).div_floor_u64(45_000),
        Some(I256::from_i64(-2))
    );
    assert_eq!(
        I256::from_i64(65_536).div_floor_u64(45_000),
        Some(I256::from_i64(1))
    );
    assert_eq!(I256::MIN.div_floor_u64(1), Some(I256::MIN));
    assert_eq!(I256::ONE.div_floor_u64(0), None);
}

#[test]
fn i256_conversions_clamp_without_host_width_dependence() {
    assert_eq!(I256::from_i64(i64::MIN).try_to_i64(), Some(i64::MIN));
    assert_eq!(I256::from_i64(i64::MAX).try_to_i64(), Some(i64::MAX));
    assert_eq!(I256::MAX.clamp_i64(), i64::MAX);
    assert_eq!(I256::MIN.clamp_i64(), i64::MIN);
    assert_eq!(I256::from_i64(-1).try_to_u256(), None);
    assert_eq!(I256::from_nonnegative(U256::ONE), Some(I256::ONE));
    assert_eq!(
        I256::from_nonnegative(U256::ONE.checked_shl(255).unwrap()),
        None
    );
}
