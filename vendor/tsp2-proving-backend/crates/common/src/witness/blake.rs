use std::array::from_fn;
use std::simd::u32x16;

use stwo::prover::backend::simd::m31::PackedM31;

use crate::preprocessed_columns::blake::{BLAKE_SIGMA, N_BLAKE_SIGMA_COLS};
use crate::prover_types::simd::PackedUInt32;

const NUM_INPUT_WORDS_G: usize = 6;
const NUM_OUTPUT_WORDS_G: usize = 4;
pub const G_STATE_INDICES: [[usize; 4]; 8] = [
    [0, 4, 8, 12],
    [1, 5, 9, 13],
    [2, 6, 10, 14],
    [3, 7, 11, 15],
    [0, 5, 10, 15],
    [1, 6, 11, 12],
    [2, 7, 8, 13],
    [3, 4, 9, 14],
];

/// Applies [`u32::rotate_right(N)`] to each element of the vector
#[inline(always)]
fn rotate<const N: u32>(x: u32x16) -> u32x16 {
    (x >> N) | (x << (u32::BITS - N))
}

#[derive(Debug)]
pub struct PackedBlakeG {}

impl PackedBlakeG {
    pub fn deduce_output(
        input: [PackedUInt32; NUM_INPUT_WORDS_G],
    ) -> [PackedUInt32; NUM_OUTPUT_WORDS_G] {
        PackedBlakeG::blake_g(input.map(|x| x.simd)).map(|simd| PackedUInt32 { simd })
    }

    pub fn blake_g(input: [u32x16; NUM_INPUT_WORDS_G]) -> [u32x16; NUM_OUTPUT_WORDS_G] {
        let [mut a, mut b, mut c, mut d, m0, m1] = input;

        a = a + b + m0;
        d ^= a;
        d = rotate::<16>(d);

        c += d;
        b ^= c;
        b = rotate::<12>(b);

        a = a + b + m1;
        d ^= a;
        d = rotate::<8>(d);

        c += d;
        b ^= c;
        b = rotate::<7>(b);

        [a, b, c, d]
    }
}

#[derive(Debug)]
pub struct PackedTripleXor32 {}

impl PackedTripleXor32 {
    pub fn deduce_output([a, b, c]: [PackedUInt32; 3]) -> PackedUInt32 {
        a ^ b ^ c
    }
}

#[derive(Debug)]
pub struct PackedBlakeRoundSigma {}

impl PackedBlakeRoundSigma {
    pub fn deduce_output(round: PackedM31) -> [PackedM31; N_BLAKE_SIGMA_COLS] {
        Self::packed_sigma(round.into_simd()).map(|v| unsafe { PackedM31::from_simd_unchecked(v) })
    }

    pub fn packed_sigma(round: u32x16) -> [u32x16; N_BLAKE_SIGMA_COLS] {
        from_fn(|i| u32x16::from(round.to_array().map(|x| BLAKE_SIGMA[x as usize][i])))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_g() {
        let input0 = [305419896_u32, 4294967295, 2147483647, 123456789, 987654321, 468798];
        let input1 = [3694142613, 170668591, 2859583592, 2750542364, 101488500, 3940201164];
        let input = from_fn(|i| {
            PackedUInt32::from_simd(u32x16::from_slice(&[input0[i], input1[i]].repeat(8)))
        });

        let exp0 = [2827666065, 4146123195, 3407348176, 3638212488];
        let exp1 = [2049993894, 223224271, 100412452, 1063654435];
        let expected =
            from_fn(|i| PackedUInt32::from_simd(u32x16::from_slice(&[exp0[i], exp1[i]].repeat(8))));

        let actual = PackedBlakeG::deduce_output(input);

        assert_eq!(expected, actual);
    }

    #[test]
    fn test_round_sigma() {
        let input =
            unsafe { PackedM31::from_simd_unchecked(u32x16::from_slice(&[7, 2].repeat(8))) };

        let exp0 = [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10];
        let exp1 = [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4];

        let expected: [PackedM31; 16] = unsafe {
            from_fn(|i| {
                PackedM31::from_simd_unchecked(u32x16::from_slice(&[exp0[i], exp1[i]].repeat(8)))
            })
        };

        let actual = PackedBlakeRoundSigma::deduce_output(input);

        for (expected, actual) in expected.iter().zip(actual.iter()) {
            assert_eq!(expected.to_array(), actual.to_array());
        }
    }
}
