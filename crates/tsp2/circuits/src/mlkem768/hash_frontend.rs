//! FIPS 203 encapsulation hashes. Compute `hpk = SHA3-256(pk)` and
//! `K || coins = SHA3-512(m || hpk)`. K-PKE uses `m` and `coins`.
//! The capsule KDF uses the shared secret `K`.

#[cfg(test)]
use circuits::ivalue::qm31_from_u32s;
use circuits::{
    context::Context,
    eval,
    ivalue::IValue,
    ops::{Guess, eq, guess, pointwise_mul},
    wrappers::{M31Wrapper, U16Wrapper},
};
use stwo::core::fields::m31::M31;

#[cfg(test)]
use crate::cost_trace::Reporter as GateCostReporter;

use crate::hash::sha384::word_ops::Word64;
use crate::{
    capsule::witness::TSP2_CAPSULE_KEM_CIPHERTEXT_BYTES,
    hash::keccak_constants::KECCAK_ROUND_CONSTANTS,
    hash::sha384::{Bit, Byte, require_boolean_bytes},
};

/// FIPS 203 ML-KEM-768 public-key encoding width.
pub(crate) const ML_KEM768_PUBLIC_KEY_BYTES: usize = 1_184;
/// FIPS 203 ML-KEM encapsulation randomness width.
pub(crate) const ML_KEM768_ENCAPSULATION_SEED_BYTES: usize = 32;
/// FIPS 203 ML-KEM shared-secret width.
pub(crate) const ML_KEM768_SHARED_SECRET_BYTES: usize = 32;
/// FIPS 203 ML-KEM K-PKE coins width from `G`'s second half.
pub(crate) const ML_KEM768_KPKE_COINS_BYTES: usize = 32;

const SHA3_256_RATE_BYTES: usize = 136;
const SHA3_512_RATE_BYTES: usize = 72;
const SHA3_DOMAIN_SUFFIX: u8 = 0x06;
const KECCAK_LANES: usize = 25;
const KECCAK_LANE_BITS: usize = 64;

const ML_KEM768_HPK_BLOCKS: usize = ML_KEM768_PUBLIC_KEY_BYTES / SHA3_256_RATE_BYTES + 1;
const ML_KEM768_G_INPUT_BYTES: usize =
    ML_KEM768_ENCAPSULATION_SEED_BYTES + ML_KEM768_SHARED_SECRET_BYTES;
const ML_KEM768_G_OUTPUT_BYTES: usize = ML_KEM768_SHARED_SECRET_BYTES + ML_KEM768_KPKE_COINS_BYTES;
const ML_KEM768_G_BLOCKS: usize = ML_KEM768_G_INPUT_BYTES / SHA3_512_RATE_BYTES + 1;

const _: () = assert!(ML_KEM768_HPK_BLOCKS == 9);
const _: () = assert!(ML_KEM768_G_INPUT_BYTES == 64);
const _: () = assert!(ML_KEM768_G_BLOCKS == 1);

pub(crate) type Lane = [Bit; KECCAK_LANE_BITS];

/// Keccak rho offsets indexed as `[x][y]`.
const KECCAK_RHO_OFFSETS: [[usize; 5]; 5] = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
];

/// Intermediate FIPS 203 handles. K-PKE consumes `coins` and binds its
/// ciphertext to the capsule. The capsule KDF consumes `K`.
#[derive(Clone, Copy)]
pub(crate) struct ConstrainedMlKem768EncapsulationHashes {
    pub(crate) public_key_hash: [Byte; ML_KEM768_SHARED_SECRET_BYTES],
    pub(crate) shared_secret: [Byte; ML_KEM768_SHARED_SECRET_BYTES],
    pub(crate) coins: [Byte; ML_KEM768_KPKE_COINS_BYTES],
}

/// Constrains the FIPS 203 ML-KEM-768 encapsulation hash front end from already allocated wires.
///
/// The caller must pass the recipient-record public-key handles and the one sender-only
/// encapsulation-message (`m`) allocation that its K-PKE relation consumes.
pub(crate) fn constrain_mlkem768_encapsulation_hash_frontend<Value: IValue>(
    context: &mut Context<Value>,
    recipient_public_key: &[Byte; ML_KEM768_PUBLIC_KEY_BYTES],
    encapsulation_seed: &[Byte; ML_KEM768_ENCAPSULATION_SEED_BYTES],
) -> ConstrainedMlKem768EncapsulationHashes {
    #[cfg(test)]
    let mut cost_reporter = GateCostReporter::new(context);
    require_boolean_bytes(context, recipient_public_key);
    require_boolean_bytes(context, encapsulation_seed);
    #[cfg(test)]
    cost_reporter.mark("mlkem-frontend/input-bitness", context);

    let public_key_hash: [Byte; ML_KEM768_SHARED_SECRET_BYTES] =
        sha3_fixed::<SHA3_256_RATE_BYTES, ML_KEM768_SHARED_SECRET_BYTES, Value>(
            context,
            recipient_public_key,
        )
        .try_into()
        .expect("SHA3-256 has the fixed ML-KEM hpk width");
    #[cfg(test)]
    cost_reporter.mark("mlkem-frontend/hpk-sha3-256", context);
    require_boolean_bytes(context, &public_key_hash);
    #[cfg(test)]
    cost_reporter.mark("mlkem-frontend/hpk-output-bitness", context);

    // Build the fixed array from the same seed and `hpk` wires.
    // This preserves the constraints on both inputs.
    let g_input: [Byte; ML_KEM768_G_INPUT_BYTES] = std::array::from_fn(|index| {
        if index < ML_KEM768_ENCAPSULATION_SEED_BYTES {
            encapsulation_seed[index]
        } else {
            public_key_hash[index - ML_KEM768_ENCAPSULATION_SEED_BYTES]
        }
    });
    #[cfg(test)]
    cost_reporter.mark("mlkem-frontend/seed-hpk-handle-splice", context);
    let g: [Byte; ML_KEM768_G_OUTPUT_BYTES] =
        sha3_fixed::<SHA3_512_RATE_BYTES, ML_KEM768_G_OUTPUT_BYTES, Value>(context, &g_input)
            .try_into()
            .expect("SHA3-512 has the fixed ML-KEM G width");
    #[cfg(test)]
    cost_reporter.mark("mlkem-frontend/g-sha3-512", context);
    let shared_secret: [Byte; ML_KEM768_SHARED_SECRET_BYTES] = g[..ML_KEM768_SHARED_SECRET_BYTES]
        .try_into()
        .expect("the first half of G has the shared-secret width");
    let coins: [Byte; ML_KEM768_KPKE_COINS_BYTES] = g[ML_KEM768_SHARED_SECRET_BYTES..]
        .try_into()
        .expect("the second half of G has the K-PKE coins width");
    require_boolean_bytes(context, &shared_secret);
    require_boolean_bytes(context, &coins);
    #[cfg(test)]
    cost_reporter.mark("mlkem-frontend/g-output-bitness", context);

    ConstrainedMlKem768EncapsulationHashes {
        public_key_hash,
        shared_secret,
        coins,
    }
}

/// Same-context FIPS shared-secret and ciphertext handles for capsule AEAD. This is not a K-PKE
/// proof: the ciphertext still has to be checked against encryption with the same message, public
/// key, and coins.
#[derive(Clone, Copy)]
pub(crate) struct ConstrainedMlKem768FinalSharedSecret {
    ciphertext: [Byte; TSP2_CAPSULE_KEM_CIPHERTEXT_BYTES],
    shared_secret: [Byte; ML_KEM768_SHARED_SECRET_BYTES],
}

impl ConstrainedMlKem768FinalSharedSecret {
    /// Returns the raw ciphertext handles to bind to the capsule field.
    pub(crate) const fn ciphertext(&self) -> &[Byte; TSP2_CAPSULE_KEM_CIPHERTEXT_BYTES] {
        &self.ciphertext
    }

    /// Returns `K`, the first half of FIPS `G(m || H(ek))`.
    pub(crate) const fn shared_secret(&self) -> &[Byte; ML_KEM768_SHARED_SECRET_BYTES] {
        &self.shared_secret
    }
}

/// Carries FIPS `K` and the ciphertext through to the capsule relation.
/// This only preserves handles and does not itself establish their validity.
pub(crate) fn carry_mlkem768_secret_and_ciphertext<Value: IValue>(
    context: &mut Context<Value>,
    hashes: &ConstrainedMlKem768EncapsulationHashes,
    ciphertext: &[Byte; TSP2_CAPSULE_KEM_CIPHERTEXT_BYTES],
) -> ConstrainedMlKem768FinalSharedSecret {
    #[cfg(test)]
    let mut cost_reporter = GateCostReporter::new(context);
    require_boolean_bytes(context, &hashes.shared_secret);
    require_boolean_bytes(context, ciphertext);
    #[cfg(test)]
    cost_reporter.mark("mlkem-frontend/carry-k-and-ciphertext-bitness", context);
    ConstrainedMlKem768FinalSharedSecret {
        ciphertext: *ciphertext,
        shared_secret: hashes.shared_secret,
    }
}

/// Fixed-input SHA3 sponge. All current users have outputs shorter than one rate block, so
/// squeezing needs no additional permutation.
fn sha3_fixed<const RATE_BYTES: usize, const OUTPUT_BYTES: usize, Value: IValue>(
    context: &mut Context<Value>,
    message: &[Byte],
) -> Vec<Byte> {
    keccak_fixed::<RATE_BYTES, OUTPUT_BYTES, Value>(context, message, SHA3_DOMAIN_SUFFIX)
}

/// Fixed-input Keccak sponge shared by SHA3 and SHAKE. `domain_suffix` is
/// explicit so FIPS SHA3's `0x06` padding cannot be mistaken for SHAKE's
/// `0x1f` padding.
fn keccak_fixed<const RATE_BYTES: usize, const OUTPUT_BYTES: usize, Value: IValue>(
    context: &mut Context<Value>,
    message: &[Byte],
    domain_suffix: u8,
) -> Vec<Byte> {
    assert!(
        RATE_BYTES <= KECCAK_LANES * 8,
        "a Keccak rate fits the state"
    );
    assert!(
        OUTPUT_BYTES <= RATE_BYTES,
        "the fixed frontend squeezes one block"
    );
    let blocks = message.len() / RATE_BYTES + 1;
    let zero = context.zero();
    let mut state = [Word64::from_limbs([zero; 4]); KECCAK_LANES];
    for block_index in 0..blocks {
        let block = padded_rate_block::<RATE_BYTES, Value>(
            context,
            message,
            block_index,
            blocks,
            domain_suffix,
        );
        absorb_limbs(context, &mut state, &block);
        state = crate::native::keccak::native_keccak_f1600(context, state);
    }
    state_bytes(context, &state, OUTPUT_BYTES)
}

/// The first bytes of a state in limb form. Only the lanes that are read leave that form.
pub(crate) fn state_bytes<Value: IValue>(
    context: &mut Context<Value>,
    state: &[Word64; KECCAK_LANES],
    bytes: usize,
) -> Vec<Byte> {
    let lanes: Vec<Lane> = state[..bytes.div_ceil(8)]
        .iter()
        .map(|word| native_word_to_lane(context, *word))
        .collect();
    (0..bytes)
        .map(|byte| lane_byte(lanes[byte / 8], byte % 8))
        .collect()
}

/// XORs a rate block into a state in limb form. The state stays in that form between permutations,
/// so that no bit of it is ever decomposed: the xor component bounds what it reads and yields, and
/// the permutation bounds its inputs. Bytes in SHA3 are absorbed little-endian within each 64-bit
/// lane, while `Byte` stores its bit handles in canonical big-endian order.
pub(crate) fn absorb_limbs<Value: IValue>(
    context: &mut Context<Value>,
    state: &mut [Word64; KECCAK_LANES],
    block: &[Byte],
) {
    assert_eq!(block.len() % 8, 0, "a rate block is a number of lanes");
    let zero = context.zero();
    for (lane, bytes) in block.chunks_exact(8).enumerate() {
        let message: [circuits::context::Var; 4] = std::array::from_fn(|limb| {
            let first = 2 * (3 - limb);
            let bits: [Bit; 16] = std::array::from_fn(|bit| bytes[first + bit / 8][7 - bit % 8]);
            if bits.iter().all(|&bit| bit == zero) {
                return zero;
            }
            for bit in bits {
                context.require_boolean_once(bit);
            }
            pack_scalar_little_endian_bits(context, &bits)
        });
        let old = state[lane].limbs;
        let mut limbs = old;
        for high in [0, 2] {
            let old_pair = [old[high], old[high + 1]];
            let new_pair = [message[high], message[high + 1]];
            if new_pair == [zero; 2] {
                continue;
            }
            if old_pair == [zero; 2] {
                limbs[high..high + 2].copy_from_slice(&new_pair);
            } else {
                let out = crate::hash::sha384::word_ops::xor_pair(context, old_pair, new_pair);
                limbs[high..high + 2].copy_from_slice(&out);
            }
        }
        state[lane] = Word64::from_limbs(limbs);
    }
}

/// Creates one fixed SHA3/SHAKE rate block. The explicit domain suffix and
/// multi-rate end bit are XORed into the canonical zero/message block.
fn padded_rate_block<const RATE_BYTES: usize, Value: IValue>(
    context: &mut Context<Value>,
    message: &[Byte],
    block_index: usize,
    blocks: usize,
    domain_suffix: u8,
) -> [Byte; RATE_BYTES] {
    assert!(block_index < blocks);
    let zero = constant_byte(context, 0);
    let mut block = [zero; RATE_BYTES];
    let start = block_index * RATE_BYTES;
    let end = core::cmp::min(start + RATE_BYTES, message.len());
    if start < end {
        block[..end - start].copy_from_slice(&message[start..end]);
    }

    let suffix_block = message.len() / RATE_BYTES;
    if block_index == suffix_block {
        let suffix_offset = message.len() % RATE_BYTES;
        block[suffix_offset] = xor_byte_with_constant(context, block[suffix_offset], domain_suffix);
    }
    if block_index + 1 == blocks {
        block[RATE_BYTES - 1] = xor_byte_with_constant(context, block[RATE_BYTES - 1], 0x80);
    }
    block
}

/// Absorption into a zero state is a handle permutation, for either scalar or
/// packed bits. No alternative input witnesses or unconstrained bits are made.
pub(crate) fn absorb_single_rate_block<const N: usize, Value: IValue>(
    context: &mut Context<Value>,
    block: &[Byte; N],
) -> [Lane; KECCAK_LANES] {
    assert!(N <= KECCAK_LANES * 8);
    let mut state = [[context.zero(); KECCAK_LANE_BITS]; KECCAK_LANES];
    for (byte_index, byte) in block.iter().enumerate() {
        for bit_in_byte in 0..8 {
            state[byte_index / 8][(byte_index % 8) * 8 + bit_in_byte] = byte[7 - bit_in_byte];
        }
    }
    state
}

/// Fixed-shape sponge per message, shared by matrix SHAKE128 and PRF2 SHAKE256.
/// All messages fit one absorption block; the output may span several squeezing
/// blocks.
pub(crate) fn constrain_single_block_keccak_xof_packed<
    const RATE_BYTES: usize,
    const OUTPUT_BYTES: usize,
    const ACTIVE: usize,
    Value: IValue,
>(
    context: &mut Context<Value>,
    messages: [&[Byte]; ACTIVE],
    domain_suffix: u8,
) -> [Vec<Byte>; ACTIVE] {
    assert!(ACTIVE > 0 && ACTIVE <= 4);
    assert!(RATE_BYTES > 0 && RATE_BYTES <= KECCAK_LANES * 8);
    let input_bytes = messages[0].len();
    assert!(
        input_bytes < RATE_BYTES,
        "one absorption block including suffix"
    );
    assert!(messages.iter().all(|message| message.len() == input_bytes));
    for message in messages {
        require_boolean_bytes(context, message);
    }
    messages.map(|message| {
        let zero = constant_byte(context, 0);
        let mut block = [zero; RATE_BYTES];
        block[..input_bytes].copy_from_slice(message);
        let suffix = if input_bytes == RATE_BYTES - 1 {
            domain_suffix ^ 0x80
        } else {
            domain_suffix
        };
        block[input_bytes] = constant_byte(context, suffix);
        if input_bytes != RATE_BYTES - 1 {
            block[RATE_BYTES - 1] = constant_byte(context, 0x80);
        }
        let state = absorb_single_rate_block(context, &block);
        let mut words = state.map(|lane| native_word_from_lane(context, lane));
        let mut output = Vec::with_capacity(OUTPUT_BYTES);
        while output.len() < OUTPUT_BYTES {
            words = crate::native::keccak::native_keccak_f1600(context, words);
            let take = (OUTPUT_BYTES - output.len()).min(RATE_BYTES);
            // Only the lanes that are read leave the limb form.
            let lanes: Vec<Lane> = words[..take.div_ceil(8)]
                .iter()
                .map(|word| native_word_to_lane(context, *word))
                .collect();
            output.extend((0..take).map(|byte| lane_byte(lanes[byte / 8], byte % 8)));
        }
        output
    })
}

/// Applies Keccak-f[1600] in the standard `x + 5*y` lane layout.
pub(crate) fn keccak_f1600<Value: IValue>(
    context: &mut Context<Value>,
    state: &mut [Lane; KECCAK_LANES],
) {
    let words = state.map(|lane| native_word_from_lane(context, lane));
    let words = crate::native::keccak::native_keccak_f1600(context, words);
    *state = words.map(|word| native_word_to_lane(context, word));
}

/// Shared permutation for scalar bits and four coordinate-packed bits. The
/// explicit mask gives NOT and Iota the same Boolean one in each active lane.
fn keccak_f1600_with_one_mask<Value: IValue>(
    context: &mut Context<Value>,
    state: &mut [Lane; KECCAK_LANES],
    one: Bit,
) {
    keccak_permutation(context, state, &CoordinateKeccakWords { one });
}

#[cfg(test)]
pub(crate) fn keccak_f1600_scalar_bit_reference<Value: IValue>(
    context: &mut Context<Value>,
    state: &mut [Lane; KECCAK_LANES],
) {
    let one = context.one();
    keccak_f1600_with_one_mask(context, state, one);
}

trait KeccakWords<Value: IValue> {
    type Word: Copy;
    fn constant(&self, context: &mut Context<Value>, value: u64) -> Self::Word;
    fn xor(&self, context: &mut Context<Value>, words: &[Self::Word]) -> Self::Word;
    fn rotate_left(
        &self,
        context: &mut Context<Value>,
        word: Self::Word,
        bits: usize,
    ) -> Self::Word;
    fn not(&self, context: &mut Context<Value>, word: Self::Word) -> Self::Word;
    fn and(&self, context: &mut Context<Value>, left: Self::Word, right: Self::Word) -> Self::Word;
}

struct CoordinateKeccakWords {
    one: Bit,
}

impl<Value: IValue> KeccakWords<Value> for CoordinateKeccakWords {
    type Word = Lane;
    fn constant(&self, context: &mut Context<Value>, value: u64) -> Lane {
        let zero = context.zero();
        std::array::from_fn(|bit| {
            if (value >> bit) & 1 != 0 {
                self.one
            } else {
                zero
            }
        })
    }
    fn xor(&self, context: &mut Context<Value>, words: &[Lane]) -> Lane {
        lane_xor(context, words)
    }
    fn rotate_left(&self, _context: &mut Context<Value>, word: Lane, bits: usize) -> Lane {
        lane_rotate_left(word, bits)
    }
    fn not(&self, context: &mut Context<Value>, word: Lane) -> Lane {
        lane_not(context, word, self.one)
    }
    fn and(&self, context: &mut Context<Value>, left: Lane, right: Lane) -> Lane {
        lane_and(context, left, right)
    }
}

fn pack_scalar_little_endian_bits<Value: IValue>(
    context: &mut Context<Value>,
    bits: &[Bit; 16],
) -> Bit {
    let two = context.constant(stwo::core::fields::qm31::QM31::from(2u32));
    bits.iter()
        .rev()
        .copied()
        .fold(context.zero(), |accumulator, bit| {
            eval!(context, ((accumulator) * (two)) + (bit))
        })
}

pub(crate) fn native_word_from_lane<Value: IValue>(
    context: &mut Context<Value>,
    lane: Lane,
) -> Word64 {
    let zero = context.zero();
    if lane.iter().all(|&bit| bit == zero) {
        return Word64::from_limbs([zero; 4]);
    }
    for bit in lane {
        context.require_boolean_once(bit);
    }
    Word64::from_limbs(std::array::from_fn(|limb| {
        let bits = std::array::from_fn(|bit| lane[(3 - limb) * 16 + bit]);
        let packed = pack_scalar_little_endian_bits(context, &bits);
        // Normalize only the hint. Equality to the original bitpack and the Boolean boundary, not
        // this projection, prove the value.
        let hint = context.get(packed).m31_to_u32().unpack_u32() & 0xffff;
        let bounded =
            *U16Wrapper::new_unsafe(Value::from_qm31(stwo::core::fields::qm31::QM31::from(hint)))
                .guess(context)
                .raw();
        eq(context, packed, bounded);
        bounded
    }))
}

fn native_word_to_lane<Value: IValue>(context: &mut Context<Value>, word: Word64) -> Lane {
    let mut lane = [context.zero(); KECCAK_LANE_BITS];
    for limb in 0..4 {
        let hint = context.get(word.limbs[limb]).m31_to_u32().unpack_u32() & 0xffff;
        let bits = std::array::from_fn(|bit| {
            let value = guess(
                context,
                Value::from_qm31(stwo::core::fields::qm31::QM31::from((hint >> bit) & 1)),
            );
            context.require_boolean_once(value);
            value
        });
        let packed = pack_scalar_little_endian_bits(context, &bits);
        eq(context, word.limbs[limb], packed);
        lane[(3 - limb) * 16..(4 - limb) * 16].copy_from_slice(&bits);
    }
    lane
}

/// One round schedule for the native scalar and coordinate-packed kernels.
fn keccak_permutation<Value: IValue, Words: KeccakWords<Value>>(
    context: &mut Context<Value>,
    state: &mut [Words::Word; KECCAK_LANES],
    words: &Words,
) {
    for round_constant in KECCAK_ROUND_CONSTANTS {
        let parity: [Words::Word; 5] = std::array::from_fn(|x| {
            words.xor(
                context,
                &[
                    state[x],
                    state[x + 5],
                    state[x + 10],
                    state[x + 15],
                    state[x + 20],
                ],
            )
        });
        let theta: [Words::Word; 5] = std::array::from_fn(|x| {
            let rotated = words.rotate_left(context, parity[(x + 1) % 5], 1);
            words.xor(context, &[parity[(x + 4) % 5], rotated])
        });
        for y in 0..5 {
            for x in 0..5 {
                state[x + 5 * y] = words.xor(context, &[state[x + 5 * y], theta[x]]);
            }
        }

        let zero_lane = words.constant(context, 0);
        let mut rotated = [zero_lane; KECCAK_LANES];
        for y in 0..5 {
            for x in 0..5 {
                let destination_x = y;
                let destination_y = (2 * x + 3 * y) % 5;
                rotated[destination_x + 5 * destination_y] =
                    words.rotate_left(context, state[x + 5 * y], KECCAK_RHO_OFFSETS[x][y]);
            }
        }

        for y in 0..5 {
            for x in 0..5 {
                let inverted = words.not(context, rotated[(x + 1) % 5 + 5 * y]);
                let masked = words.and(context, inverted, rotated[(x + 2) % 5 + 5 * y]);
                state[x + 5 * y] = words.xor(context, &[rotated[x + 5 * y], masked]);
            }
        }
        let constant = words.constant(context, round_constant);
        state[0] = words.xor(context, &[state[0], constant]);
    }
}

pub(crate) fn lane_byte(lane: Lane, byte_index: usize) -> Byte {
    debug_assert!(byte_index < 8);
    std::array::from_fn(|bit_in_byte| lane[byte_index * 8 + (7 - bit_in_byte)])
}

fn lane_rotate_left(lane: Lane, bits: usize) -> Lane {
    debug_assert!(bits < KECCAK_LANE_BITS);
    std::array::from_fn(|bit| lane[(bit + KECCAK_LANE_BITS - bits) % KECCAK_LANE_BITS])
}

fn lane_xor<Value: IValue>(context: &mut Context<Value>, lanes: &[Lane]) -> Lane {
    debug_assert!(!lanes.is_empty());
    std::array::from_fn(|bit| {
        lanes
            .iter()
            .copied()
            .skip(1)
            .fold(lanes[0][bit], |accumulator, lane| {
                bit_xor(context, accumulator, lane[bit])
            })
    })
}

fn lane_not<Value: IValue>(context: &mut Context<Value>, lane: Lane, one: Bit) -> Lane {
    std::array::from_fn(|bit| eval!(context, (one) - (lane[bit])))
}

fn lane_and<Value: IValue>(context: &mut Context<Value>, left: Lane, right: Lane) -> Lane {
    std::array::from_fn(|bit| bit_and(context, left[bit], right[bit]))
}

pub(crate) fn constant_byte<Value: IValue>(context: &mut Context<Value>, value: u8) -> Byte {
    std::array::from_fn(|bit| constant_bit(context, (value & (1 << (7 - bit))) != 0))
}

fn xor_byte_with_constant<Value: IValue>(
    context: &mut Context<Value>,
    byte: Byte,
    value: u8,
) -> Byte {
    let constant = constant_byte(context, value);
    std::array::from_fn(|bit| bit_xor(context, byte[bit], constant[bit]))
}

fn constant_bit<Value: IValue>(context: &mut Context<Value>, value: bool) -> Bit {
    M31Wrapper::const_m31(context, M31::from(u32::from(value)))
        .raw()
        .to_owned()
}

fn bit_and<Value: IValue>(context: &mut Context<Value>, left: Bit, right: Bit) -> Bit {
    pointwise_mul(context, left, right)
}

fn bit_xor<Value: IValue>(context: &mut Context<Value>, left: Bit, right: Bit) -> Bit {
    let difference = eval!(context, (left) - (right));
    pointwise_mul(context, difference, difference)
}

#[cfg(test)]
mod tests;
