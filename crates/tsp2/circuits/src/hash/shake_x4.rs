//! SHAKE256 for four equally long inputs at once. The digests are those of plain SHAKE256; only
//! the permutation runs on four states side by side, with AVX2 where the processor has it.

const RATE: usize = 136;
const LANES: usize = 25;
const WAYS: usize = 4;
const DIGEST_BYTES: usize = 48;
const SHAKE_PADDING: u8 = 0x1f;

const ROUND_CONSTANTS: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808a,
    0x8000000080008000,
    0x000000000000808b,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008a,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000a,
    0x000000008000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];

/// Keccak-f[1600] on one state.
fn permute(a: &mut [u64; LANES]) {
    for round_constant in ROUND_CONSTANTS {
        let c: [u64; 5] =
            std::array::from_fn(|x| a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20]);
        let d: [u64; 5] = std::array::from_fn(|x| c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1));
        let mut b = [0_u64; LANES];
        macro_rules! rho_pi {
            ($($target:literal $source:literal $x:literal $rotation:literal),* $(,)?) => {
                $(b[$target] = (a[$source] ^ d[$x]).rotate_left($rotation);)*
            };
        }
        rho_pi!(
            0 0 0 0, 10 1 1 1, 20 2 2 62, 5 3 3 28, 15 4 4 27,
            16 5 0 36, 1 6 1 44, 11 7 2 6, 21 8 3 55, 6 9 4 20,
            7 10 0 3, 17 11 1 10, 2 12 2 43, 12 13 3 25, 22 14 4 39,
            23 15 0 41, 8 16 1 45, 18 17 2 15, 3 18 3 21, 13 19 4 8,
            14 20 0 18, 24 21 1 2, 9 22 2 61, 19 23 3 56, 4 24 4 14,
        );
        for y in (0..LANES).step_by(5) {
            for x in 0..5 {
                a[y + x] = b[y + x] ^ (!b[y + (x + 1) % 5] & b[y + (x + 2) % 5]);
            }
        }
        a[0] ^= round_constant;
    }
}

/// Four Keccak states, lane by lane.
#[derive(Clone)]
#[repr(align(32))]
struct Lanes4([[u64; WAYS]; LANES]);

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn permute_x4_avx2(state: &mut Lanes4) {
    use core::arch::x86_64::*;
    macro_rules! xor {
        ($first:expr $(, $rest:expr)*) => { { let value = $first; $(let value = _mm256_xor_si256(value, $rest);)* value } };
    }
    macro_rules! rotate {
        ($value:expr, 0) => {
            $value
        };
        ($value:expr, $rotation:literal) => {
            _mm256_or_si256(
                _mm256_slli_epi64::<$rotation>($value),
                _mm256_srli_epi64::<{ 64 - $rotation }>($value),
            )
        };
    }
    let lanes = state.0.as_mut_ptr() as *mut __m256i;
    let mut a: [__m256i; LANES] =
        std::array::from_fn(|lane| unsafe { _mm256_load_si256(lanes.add(lane)) });
    for round_constant in ROUND_CONSTANTS {
        let c: [__m256i; 5] =
            std::array::from_fn(|x| xor!(a[x], a[x + 5], a[x + 10], a[x + 15], a[x + 20]));
        let d: [__m256i; 5] = [
            xor!(c[4], rotate!(c[1], 1)),
            xor!(c[0], rotate!(c[2], 1)),
            xor!(c[1], rotate!(c[3], 1)),
            xor!(c[2], rotate!(c[4], 1)),
            xor!(c[3], rotate!(c[0], 1)),
        ];
        let mut b = [_mm256_setzero_si256(); LANES];
        macro_rules! rho_pi {
            ($($target:literal $source:literal $x:literal $rotation:tt),* $(,)?) => {
                $(b[$target] = rotate!(xor!(a[$source], d[$x]), $rotation);)*
            };
        }
        rho_pi!(
            0 0 0 0, 10 1 1 1, 20 2 2 62, 5 3 3 28, 15 4 4 27,
            16 5 0 36, 1 6 1 44, 11 7 2 6, 21 8 3 55, 6 9 4 20,
            7 10 0 3, 17 11 1 10, 2 12 2 43, 12 13 3 25, 22 14 4 39,
            23 15 0 41, 8 16 1 45, 18 17 2 15, 3 18 3 21, 13 19 4 8,
            14 20 0 18, 24 21 1 2, 9 22 2 61, 19 23 3 56, 4 24 4 14,
        );
        for y in (0..LANES).step_by(5) {
            for x in 0..5 {
                a[y + x] = xor!(
                    b[y + x],
                    _mm256_andnot_si256(b[y + (x + 1) % 5], b[y + (x + 2) % 5])
                );
            }
        }
        a[0] = xor!(a[0], _mm256_set1_epi64x(round_constant as i64));
    }
    for (lane, value) in a.iter().enumerate() {
        unsafe { _mm256_store_si256(lanes.add(lane), *value) };
    }
}

fn permute_x4_each(state: &mut Lanes4) {
    for way in 0..WAYS {
        let mut one: [u64; LANES] = std::array::from_fn(|lane| state.0[lane][way]);
        permute(&mut one);
        for (lane, value) in one.into_iter().enumerate() {
            state.0[lane][way] = value;
        }
    }
}

fn permute_x4(state: &mut Lanes4) {
    #[cfg(target_arch = "x86_64")]
    if std::arch::is_x86_feature_detected!("avx2") {
        // Safety: the processor has AVX2, and `Lanes4` is aligned for 256-bit loads.
        unsafe { permute_x4_avx2(state) };
        return;
    }
    permute_x4_each(state);
}

/// One SHAKE256 state between absorbing and squeezing.
#[derive(Clone, Copy)]
pub(crate) struct ShakeState {
    lanes: [u64; LANES],
    offset: u32,
}

impl Default for ShakeState {
    fn default() -> Self {
        Self {
            lanes: [0; LANES],
            offset: 0,
        }
    }
}

impl ShakeState {
    pub(crate) fn absorb(&mut self, bytes: &[u8]) {
        let mut offset = self.offset as usize;
        for &byte in bytes {
            self.lanes[offset / 8] ^= u64::from(byte) << (8 * (offset % 8));
            offset += 1;
            if offset == RATE {
                permute(&mut self.lanes);
                offset = 0;
            }
        }
        self.offset = offset as u32;
    }

    pub(crate) fn finish(mut self) -> [u8; DIGEST_BYTES] {
        let offset = self.offset as usize;
        self.lanes[offset / 8] ^= u64::from(SHAKE_PADDING) << (8 * (offset % 8));
        self.lanes[(RATE - 1) / 8] ^= 0x80 << 56;
        permute(&mut self.lanes);
        std::array::from_fn(|byte| (self.lanes[byte / 8] >> (8 * (byte % 8))) as u8)
    }
}

/// Four SHAKE256 states at one offset, absorbing inputs of equal length.
#[derive(Clone)]
pub(crate) struct ShakeBatch {
    lanes: Lanes4,
    offset: usize,
}

impl ShakeBatch {
    pub(crate) fn new(states: [&ShakeState; WAYS]) -> Self {
        let offset = states[0].offset;
        assert!(
            states.iter().all(|state| state.offset == offset),
            "the states absorbed different lengths"
        );
        let mut lanes = Lanes4([[0; WAYS]; LANES]);
        for (lane, values) in lanes.0.iter_mut().enumerate() {
            *values = std::array::from_fn(|way| states[way].lanes[lane]);
        }
        Self {
            lanes,
            offset: offset as usize,
        }
    }

    /// Absorbs one equally long message into each of the four states.
    pub(crate) fn absorb(&mut self, messages: [&[u8]; WAYS]) {
        let length = messages[0].len();
        assert!(
            messages.iter().all(|message| message.len() == length),
            "the inputs differ in length"
        );
        let mut position = 0;
        while position < length {
            if self.offset == RATE {
                permute_x4(&mut self.lanes);
                self.offset = 0;
            }
            let lane = self.offset / 8;
            let byte = self.offset % 8;
            if byte == 0 && position + 8 <= length {
                for (way, message) in messages.iter().enumerate() {
                    let word: [u8; 8] = message[position..position + 8]
                        .try_into()
                        .expect("eight bytes");
                    self.lanes.0[lane][way] ^= u64::from_le_bytes(word);
                }
                position += 8;
                self.offset += 8;
                continue;
            }
            for (way, message) in messages.iter().enumerate() {
                self.lanes.0[lane][way] ^= u64::from(message[position]) << (8 * byte);
            }
            position += 1;
            self.offset += 1;
        }
    }

    fn pad(&mut self) {
        if self.offset == RATE {
            permute_x4(&mut self.lanes);
            self.offset = 0;
        }
        let lane = self.offset / 8;
        let byte = self.offset % 8;
        for way in 0..WAYS {
            self.lanes.0[lane][way] ^= u64::from(SHAKE_PADDING) << (8 * byte);
            self.lanes.0[(RATE - 1) / 8][way] ^= 0x80 << 56;
        }
    }

    /// The four states, ready to absorb more one by one.
    pub(crate) fn into_states(mut self) -> [ShakeState; WAYS] {
        if self.offset == RATE {
            permute_x4(&mut self.lanes);
            self.offset = 0;
        }
        std::array::from_fn(|way| ShakeState {
            lanes: std::array::from_fn(|lane| self.lanes.0[lane][way]),
            offset: self.offset as u32,
        })
    }

    pub(crate) fn finish(mut self) -> [[u8; DIGEST_BYTES]; WAYS] {
        self.pad();
        permute_x4(&mut self.lanes);
        std::array::from_fn(|way| {
            std::array::from_fn(|byte| (self.lanes.0[byte / 8][way] >> (8 * (byte % 8))) as u8)
        })
    }
}

/// Checks proof-of-work nonces four at a time: one prepared state, then one permutation.
pub(crate) struct NonceBatch {
    template: Lanes4,
    lane: usize,
    shift: u32,
}

impl NonceBatch {
    /// `prepared` holds everything before the eight nonce bytes, which must fit its last block.
    pub(crate) fn new(prepared: &ShakeState) -> Self {
        let offset = prepared.offset as usize;
        assert!(offset + 8 < RATE, "the nonce and the padding fit one block");
        let mut batch = ShakeBatch::new([prepared; WAYS]);
        batch.offset = offset + 8;
        batch.pad();
        Self {
            template: batch.lanes,
            lane: offset / 8,
            shift: 8 * (offset % 8) as u32,
        }
    }

    /// Whether each nonce's digest begins with `bits` zero bits, counted from the low end of its
    /// first sixteen little-endian bytes.
    pub(crate) fn matches(&self, nonces: [u64; WAYS], bits: u32) -> [bool; WAYS] {
        let mut lanes = self.template.clone();
        for (way, nonce) in nonces.into_iter().enumerate() {
            lanes.0[self.lane][way] ^= nonce << self.shift;
            if self.shift != 0 {
                lanes.0[self.lane + 1][way] ^= nonce >> (64 - self.shift);
            }
        }
        permute_x4(&mut lanes);
        std::array::from_fn(|way| {
            let low = u128::from(lanes.0[0][way]) | (u128::from(lanes.0[1][way]) << 64);
            low.trailing_zeros() >= bits
        })
    }
}

#[cfg(test)]
mod tests;
