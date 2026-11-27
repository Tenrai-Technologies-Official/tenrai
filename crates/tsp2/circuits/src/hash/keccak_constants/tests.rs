use super::KECCAK_ROUND_CONSTANTS;

/// Independently regenerate the FIPS 202 iota constants from the 8-bit
/// Keccak LFSR, instead of comparing the table to another copied table.
#[test]
fn round_constants_match_keccak_lfsr() {
    let mut lfsr = 0x01_u8;
    for expected in KECCAK_ROUND_CONSTANTS {
        let mut generated = 0_u64;
        for j in 0..7 {
            if lfsr & 1 != 0 {
                generated ^= 1_u64 << ((1 << j) - 1);
            }
            let feedback = if lfsr & 0x80 != 0 { 0x71 } else { 0 };
            lfsr = (lfsr << 1) ^ feedback;
        }
        assert_eq!(generated, expected);
    }
}
