use super::*;

#[test]
fn integers_are_fixed_width_big_endian() {
    let mut encoder = Encoder::default();
    encoder.u16(0x0102);
    encoder.u32(0x0304_0506);
    encoder.u64(0x0708_090a_0b0c_0d0e);
    encoder.u128(0x0f10_1112_1314_1516_1718_191a_1b1c_1d1e);
    let bytes = encoder.finish();

    assert_eq!(
        bytes,
        vec![
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
            0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c,
            0x1d, 0x1e,
        ]
    );
    let mut decoder = Decoder::new(&bytes);
    assert_eq!(decoder.u16(), Ok(0x0102));
    assert_eq!(decoder.u32(), Ok(0x0304_0506));
    assert_eq!(decoder.u64(), Ok(0x0708_090a_0b0c_0d0e));
    assert_eq!(
        decoder.u128(),
        Ok(0x0f10_1112_1314_1516_1718_191a_1b1c_1d1e)
    );
    assert_eq!(decoder.ensure_finished(), Ok(()));
}

#[test]
fn decoder_does_not_accept_implicit_trailing_bytes() {
    let mut decoder = Decoder::new(&[1, 2]);
    assert_eq!(decoder.u8(), Ok(1));
    assert_eq!(
        decoder.ensure_finished(),
        Err(CanonicalDecodeError::TrailingBytes)
    );
    assert_eq!(decoder.bytes(2), Err(CanonicalDecodeError::UnexpectedEof));
    assert_eq!(decoder.remaining(), 1);
}
