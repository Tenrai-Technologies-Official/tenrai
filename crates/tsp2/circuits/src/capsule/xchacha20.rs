//! XChaCha20 encryption of the capsule: HChaCha20, then four IETF ChaCha20 blocks with counters 1
//! to 4, each ciphertext byte equal to its capsule handle. No host keystream or ciphertext
//! computation is accepted as a shortcut.

#[cfg(test)]
use circuits::wrappers::M31Wrapper;
use circuits::{
    blake::triple_xor,
    context::{Context, Var},
    eval,
    ivalue::{IValue, qm31_from_u32s},
    ops::{Guess, eq, guess},
    simd::get_coord,
    wrappers::{U16Wrapper, U32Wrapper},
};
#[cfg(test)]
use stwo::core::fields::m31::M31;
use stwo::core::fields::qm31::QM31;

#[cfg(test)]
use crate::hash::sha384::private_bytes;
use crate::{
    capsule::kdf::TSP2_CAPSULE_AEAD_KEY_BYTES,
    capsule::witness::{
        TSP2_CAPSULE_AEAD_CIPHERTEXT_BYTES, TSP2_CAPSULE_NONCE_BYTES, TSP2_NOTE_OPENING_BYTES,
    },
    hash::sha384::{Bit, Byte, constant_bytes, require_boolean_bytes},
};

mod reference;
pub(crate) use reference::*;

/// XChaCha20 has a 256-bit key.
pub(crate) const XCHACHA20_KEY_BYTES: usize = TSP2_CAPSULE_AEAD_KEY_BYTES;
/// XChaCha20's extended nonce consists of a 128-bit HChaCha nonce and an
/// 64-bit suffix used in the IETF ChaCha20 nonce.
pub(crate) const XCHACHA20_NONCE_BYTES: usize = TSP2_CAPSULE_NONCE_BYTES;
/// TSP-2 seals exactly one fixed-width note opening.
pub(crate) const XCHACHA20_PLAINTEXT_BYTES: usize = TSP2_NOTE_OPENING_BYTES;
/// The first 240 bytes of the TSP-2 sealed opening are XChaCha20 ciphertext; its final sixteen
/// bytes are the Poly1305 tag and are absent from this encryption-only leaf.
pub(crate) const XCHACHA20_CIPHERTEXT_BYTES: usize = TSP2_CAPSULE_AEAD_CIPHERTEXT_BYTES;

const CHACHA_WORD_BITS: usize = 32;
const CHACHA_STATE_WORDS: usize = 16;
const CHACHA_BLOCK_BYTES: usize = 64;
const CHACHA_DOUBLE_ROUNDS: usize = 10;
const CHACHA20_IETF_NONCE_BYTES: usize = 12;
const XCHACHA20_STREAM_BLOCKS: usize = XCHACHA20_PLAINTEXT_BYTES.div_ceil(CHACHA_BLOCK_BYTES);

const _: () = assert!(XCHACHA20_KEY_BYTES == 32);
const _: () = assert!(XCHACHA20_NONCE_BYTES == 24);
const _: () = assert!(XCHACHA20_PLAINTEXT_BYTES == 240);
const _: () = assert!(XCHACHA20_CIPHERTEXT_BYTES == XCHACHA20_PLAINTEXT_BYTES);
const _: () = assert!(XCHACHA20_STREAM_BLOCKS == 4);

/// A ChaCha word represented least-significant bit first.  `Byte` uses the
/// conventional most-significant-bit-first layout, so the two conversions
/// below are locally audited.
#[cfg(test)]
type Word = [Bit; CHACHA_WORD_BITS];

/// Little-endian scalar limbs, each proved to lie in 0..2^16.
#[derive(Clone, Copy)]
struct Word32 {
    limbs: [Var; 2],
}

trait ChachaWords<Value: IValue> {
    type Word: Copy;
    fn constant(context: &mut Context<Value>, value: u32) -> Self::Word;
    fn from_le_bytes(context: &mut Context<Value>, bytes: &[Byte]) -> Self::Word;
    fn to_le_bytes(context: &mut Context<Value>, word: Self::Word) -> [Byte; 4];
    /// `plaintext ^ word = ciphertext`, on the bytes of one little-endian word.
    fn require_encrypted(
        context: &mut Context<Value>,
        word: Self::Word,
        plaintext: &[Byte],
        ciphertext: &[Byte],
    );
    fn add(context: &mut Context<Value>, left: Self::Word, right: Self::Word) -> Self::Word;
    fn xor(context: &mut Context<Value>, left: Self::Word, right: Self::Word) -> Self::Word;
    fn rotate_left(context: &mut Context<Value>, word: Self::Word, amount: usize) -> Self::Word;
}

struct LimbWords;

/// Ciphertext and the counter-zero Poly1305 key from the same stream.
/// Pass the key handles directly to Poly1305.
#[derive(Clone, Copy)]
pub(crate) struct ConstrainedXChaCha20Stream {
    pub(crate) poly1305_one_time_key: [Byte; 32],
    pub(crate) ciphertext: [Byte; XCHACHA20_CIPHERTEXT_BYTES],
}

/// Constrain the ciphertext from the existing KDF output and note-opening handles.
/// Reuse the raw capsule's nonce and ciphertext handles from the digest constraint.
/// Return the first 32 stream bytes for the Poly1305 key.
pub(crate) fn constrain_xchacha20_note_opening_ciphertext<Value: IValue>(
    context: &mut Context<Value>,
    key: &[Byte; XCHACHA20_KEY_BYTES],
    nonce: &[Byte; XCHACHA20_NONCE_BYTES],
    plaintext: &[Byte; XCHACHA20_PLAINTEXT_BYTES],
    ciphertext: &[Byte; XCHACHA20_CIPHERTEXT_BYTES],
) -> ConstrainedXChaCha20Stream {
    constrain_xchacha20_with_words::<Value, LimbWords>(context, key, nonce, plaintext, ciphertext)
}

fn constrain_xchacha20_with_words<Value: IValue, Words: ChachaWords<Value>>(
    context: &mut Context<Value>,
    key: &[Byte; XCHACHA20_KEY_BYTES],
    nonce: &[Byte; XCHACHA20_NONCE_BYTES],
    plaintext: &[Byte; XCHACHA20_PLAINTEXT_BYTES],
    ciphertext: &[Byte; XCHACHA20_CIPHERTEXT_BYTES],
) -> ConstrainedXChaCha20Stream {
    // Constrain the byte handles to Boolean bits before applying the ChaCha gates.
    require_boolean_bytes(context, key);
    require_boolean_bytes(context, nonce);
    require_boolean_bytes(context, plaintext);
    require_boolean_bytes(context, ciphertext);

    let hchacha_nonce: [Byte; 16] = nonce[..16]
        .try_into()
        .expect("the fixed XChaCha nonce has a 16-byte HChaCha prefix");
    let subkey = hchacha20_with_words::<Value, Words>(context, key, &hchacha_nonce);
    let ietf_nonce = ietf_nonce_from_xchacha_suffix(context, nonce);

    // RFC 8439 reserves counter zero for the AEAD's Poly1305 one-time key.
    let counter_zero_block =
        chacha20_block_with_words::<Value, Words>(context, &subkey, 0, &ietf_nonce);
    let poly1305_one_time_key: [Byte; 32] = counter_zero_block[..32]
        .try_into()
        .expect("the ChaCha20 block has a 32-byte Poly1305 key prefix");

    for block_index in 0..XCHACHA20_STREAM_BLOCKS {
        let counter = u32::try_from(block_index + 1)
            .expect("the fixed TSP-2 ChaCha20 block counter fits u32");
        let stream = chacha20_block_words::<Value, Words>(context, &subkey, counter, &ietf_nonce);
        for (word, &value) in stream.iter().enumerate() {
            let offset = block_index * CHACHA_BLOCK_BYTES + word * 4;
            if offset == XCHACHA20_PLAINTEXT_BYTES {
                break;
            }
            let (plain, cipher) = (
                &plaintext[offset..offset + 4],
                &ciphertext[offset..offset + 4],
            );
            Words::require_encrypted(context, value, plain, cipher);
        }
    }
    ConstrainedXChaCha20Stream {
        poly1305_one_time_key,
        ciphertext: *ciphertext,
    }
}

/// Applies HChaCha20 to the first sixteen XChaCha nonce bytes.
fn hchacha20<Value: IValue>(
    context: &mut Context<Value>,
    key: &[Byte; XCHACHA20_KEY_BYTES],
    nonce: &[Byte; 16],
) -> [Byte; XCHACHA20_KEY_BYTES] {
    hchacha20_with_words::<Value, LimbWords>(context, key, nonce)
}

fn hchacha20_with_words<Value: IValue, Words: ChachaWords<Value>>(
    context: &mut Context<Value>,
    key: &[Byte; XCHACHA20_KEY_BYTES],
    nonce: &[Byte; 16],
) -> [Byte; XCHACHA20_KEY_BYTES] {
    let mut state = chacha_state::<Value, Words, 16>(context, key, None, nonce);
    for _ in 0..CHACHA_DOUBLE_ROUNDS {
        double_round::<Value, Words>(context, &mut state);
    }

    let selected = [
        state[0], state[1], state[2], state[3], state[12], state[13], state[14], state[15],
    ];
    words_to_le_bytes::<Value, Words, 8, 32>(context, selected)
}

/// Builds one RFC 8439 ChaCha20 block with the XChaCha-derived key and
/// 96-bit IETF nonce.  Counter zero is reserved for Poly1305 one-time-key
/// generation; TSP-2 note-opening encryption starts at counter one.
fn chacha20_block<Value: IValue>(
    context: &mut Context<Value>,
    key: &[Byte; XCHACHA20_KEY_BYTES],
    counter: u32,
    nonce: &[Byte; CHACHA20_IETF_NONCE_BYTES],
) -> [Byte; CHACHA_BLOCK_BYTES] {
    chacha20_block_with_words::<Value, LimbWords>(context, key, counter, nonce)
}

fn chacha20_block_with_words<Value: IValue, Words: ChachaWords<Value>>(
    context: &mut Context<Value>,
    key: &[Byte; XCHACHA20_KEY_BYTES],
    counter: u32,
    nonce: &[Byte; CHACHA20_IETF_NONCE_BYTES],
) -> [Byte; CHACHA_BLOCK_BYTES] {
    let state = chacha20_block_words::<Value, Words>(context, key, counter, nonce);
    words_to_le_bytes::<Value, Words, CHACHA_STATE_WORDS, CHACHA_BLOCK_BYTES>(context, state)
}

fn chacha20_block_words<Value: IValue, Words: ChachaWords<Value>>(
    context: &mut Context<Value>,
    key: &[Byte; XCHACHA20_KEY_BYTES],
    counter: u32,
    nonce: &[Byte; CHACHA20_IETF_NONCE_BYTES],
) -> [Words::Word; CHACHA_STATE_WORDS] {
    let mut state =
        chacha_state::<Value, Words, CHACHA20_IETF_NONCE_BYTES>(context, key, Some(counter), nonce);
    let original = state;
    for _ in 0..CHACHA_DOUBLE_ROUNDS {
        double_round::<Value, Words>(context, &mut state);
    }
    for word in 0..CHACHA_STATE_WORDS {
        state[word] = Words::add(context, state[word], original[word]);
    }
    state
}

/// Forms the IETF ChaCha20 nonce `0x00000000 || nonce[16..24]` required by
/// XChaCha20 after HChaCha20 subkey derivation.
fn ietf_nonce_from_xchacha_suffix<Value: IValue>(
    context: &mut Context<Value>,
    nonce: &[Byte; XCHACHA20_NONCE_BYTES],
) -> [Byte; CHACHA20_IETF_NONCE_BYTES] {
    let zero_byte: Byte = constant_bytes(context, &[0])[0];
    let mut output = [zero_byte; CHACHA20_IETF_NONCE_BYTES];
    output[4..].copy_from_slice(&nonce[16..]);
    output
}

/// Initializes ChaCha's sixteen 32-bit little-endian words.
///
/// `suffix` is 16 bytes for HChaCha20 (no counter) and 12 bytes for IETF
/// ChaCha20 (one counter).  Keeping the two cases together makes the fixed
/// state layout auditable rather than relying on a host-side word array.
fn chacha_state<Value: IValue, Words: ChachaWords<Value>, const SUFFIX_BYTES: usize>(
    context: &mut Context<Value>,
    key: &[Byte; XCHACHA20_KEY_BYTES],
    counter: Option<u32>,
    suffix: &[Byte; SUFFIX_BYTES],
) -> [Words::Word; CHACHA_STATE_WORDS] {
    let mut state = [Words::constant(context, 0); CHACHA_STATE_WORDS];
    state[0] = Words::constant(context, 0x6170_7865);
    state[1] = Words::constant(context, 0x3320_646e);
    state[2] = Words::constant(context, 0x7962_2d32);
    state[3] = Words::constant(context, 0x6b20_6574);
    for word in 0..8 {
        state[4 + word] = Words::from_le_bytes(context, &key[word * 4..word * 4 + 4]);
    }

    match counter {
        None => {
            assert_eq!(SUFFIX_BYTES, 16, "HChaCha20 uses a 16-byte nonce");
            for word in 0..4 {
                state[12 + word] = Words::from_le_bytes(context, &suffix[word * 4..word * 4 + 4]);
            }
        }
        Some(counter) => {
            assert_eq!(SUFFIX_BYTES, 12, "IETF ChaCha20 uses a 12-byte nonce");
            state[12] = Words::constant(context, counter);
            for word in 0..3 {
                state[13 + word] = Words::from_le_bytes(context, &suffix[word * 4..word * 4 + 4]);
            }
        }
    }
    state
}

/// One ChaCha20 double round: four column rounds followed by four diagonal
/// rounds, in the RFC-defined order.
fn double_round<Value: IValue, Words: ChachaWords<Value>>(
    context: &mut Context<Value>,
    state: &mut [Words::Word; CHACHA_STATE_WORDS],
) {
    quarter_round::<Value, Words>(context, state, 0, 4, 8, 12);
    quarter_round::<Value, Words>(context, state, 1, 5, 9, 13);
    quarter_round::<Value, Words>(context, state, 2, 6, 10, 14);
    quarter_round::<Value, Words>(context, state, 3, 7, 11, 15);
    quarter_round::<Value, Words>(context, state, 0, 5, 10, 15);
    quarter_round::<Value, Words>(context, state, 1, 6, 11, 12);
    quarter_round::<Value, Words>(context, state, 2, 7, 8, 13);
    quarter_round::<Value, Words>(context, state, 3, 4, 9, 14);
}

/// One RFC 8439 quarter round over the selected word representation.
fn quarter_round<Value: IValue, Words: ChachaWords<Value>>(
    context: &mut Context<Value>,
    state: &mut [Words::Word; CHACHA_STATE_WORDS],
    a: usize,
    b: usize,
    c: usize,
    d: usize,
) {
    let a_after_first_add = Words::add(context, state[a], state[b]);
    state[a] = a_after_first_add;
    let d_after_first_xor = Words::xor(context, state[d], state[a]);
    state[d] = Words::rotate_left(context, d_after_first_xor, 16);
    let c_after_first_add = Words::add(context, state[c], state[d]);
    state[c] = c_after_first_add;
    let b_after_first_xor = Words::xor(context, state[b], state[c]);
    state[b] = Words::rotate_left(context, b_after_first_xor, 12);
    let a_after_second_add = Words::add(context, state[a], state[b]);
    state[a] = a_after_second_add;
    let d_after_second_xor = Words::xor(context, state[d], state[a]);
    state[d] = Words::rotate_left(context, d_after_second_xor, 8);
    let c_after_second_add = Words::add(context, state[c], state[d]);
    state[c] = c_after_second_add;
    let b_after_second_xor = Words::xor(context, state[b], state[c]);
    state[b] = Words::rotate_left(context, b_after_second_xor, 7);
}

const LIMB_BITS: u32 = 16;
const LIMB_MASK: u32 = 0xffff;
const RADIX: u32 = 1 << LIMB_BITS;
const _: () = assert!(2 * LIMB_MASK + 1 < stwo::core::fields::m31::P);
const _: () = assert!(LIMB_MASK * (1 << 15) < stwo::core::fields::m31::P);

fn scalar_constant<Value: IValue>(context: &mut Context<Value>, value: u32) -> Var {
    context.constant(QM31::from(value))
}

fn private_limb<Value: IValue>(context: &mut Context<Value>, value: u32) -> Var {
    *U16Wrapper::new_unsafe(Value::from_qm31(QM31::from(value)))
        .guess(context)
        .raw()
}

fn low_u16_hint<Value: IValue>(value: Value) -> u32 {
    // Hint extraction is total for arbitrary field coordinates. The equality
    // to the original wire, never this projection, proves the scalar value.
    value.m31_to_u32().unpack_u32() & LIMB_MASK
}

fn private_carry<Value: IValue>(context: &mut Context<Value>, value: u32) -> Var {
    let carry = guess(context, Value::from_qm31(QM31::from(value)));
    let square = eval!(context, (carry) * (carry));
    eq(context, square, carry);
    carry
}

fn pack_little_endian_bits<Value: IValue>(context: &mut Context<Value>, bits: &[Bit]) -> Var {
    let two = scalar_constant(context, 2);
    bits.iter()
        .rev()
        .copied()
        .fold(context.zero(), |accumulator, bit| {
            eval!(context, ((accumulator) * (two)) + (bit))
        })
}

fn limb_bits<Value: IValue>(context: &mut Context<Value>, limb: Var) -> [Bit; 16] {
    let value = low_u16_hint(context.get(limb));
    let bits = std::array::from_fn(|bit| private_carry(context, (value >> bit) & 1));
    let reconstructed = pack_little_endian_bits(context, &bits);
    eq(context, reconstructed, limb);
    bits
}

struct AddWitness {
    output: Word32,
    carries: [Var; 2],
}

fn add_witness<Value: IValue>(
    context: &mut Context<Value>,
    left: Word32,
    right: Word32,
) -> AddWitness {
    let mut incoming = 0;
    let mut carries = [context.zero(); 2];
    let limbs = std::array::from_fn(|limb| {
        // Hints remain total even for malformed input wires. The constraints below, not masking the
        // hint, establish the integer relation.
        let total = low_u16_hint(context.get(left.limbs[limb]))
            + low_u16_hint(context.get(right.limbs[limb]))
            + incoming;
        let output = private_limb(context, total & LIMB_MASK);
        incoming = total >> LIMB_BITS;
        carries[limb] = private_carry(context, incoming);
        output
    });
    AddWitness {
        output: Word32 { limbs },
        carries,
    }
}

fn constrain_add<Value: IValue>(
    context: &mut Context<Value>,
    left: Word32,
    right: Word32,
    witness: &AddWitness,
) {
    let radix = scalar_constant(context, RADIX);
    for limb in 0..2 {
        let incoming = if limb == 0 {
            context.zero()
        } else {
            witness.carries[0]
        };
        let total = eval!(
            context,
            ((left.limbs[limb]) + (right.limbs[limb])) + (incoming)
        );
        let reconstructed = eval!(
            context,
            (witness.output.limbs[limb]) + ((witness.carries[limb]) * (radix))
        );
        eq(context, total, reconstructed);
    }
}

fn packed_u32<Value: IValue>(context: &mut Context<Value>, word: Word32) -> U32Wrapper<Var> {
    let imaginary = context.constant(qm31_from_u32s(0, 1, 0, 0));
    U32Wrapper::new_unsafe(eval!(
        context,
        (word.limbs[0]) + ((word.limbs[1]) * (imaginary))
    ))
}

fn constrain_split<Value: IValue>(
    context: &mut Context<Value>,
    input: Var,
    low: Var,
    high: Var,
    low_bits: u32,
) -> Var {
    assert!((1..LIMB_BITS).contains(&low_bits));
    let low_scale = scalar_constant(context, 1 << (LIMB_BITS - low_bits));
    let high_scale = scalar_constant(context, 1 << low_bits);
    let scaled_low_expression = eval!(context, (low) * (low_scale));
    let scaled_high = eval!(context, (high) * (high_scale));
    // A fresh u16 guess owns its yield; equality constrains the expression
    // without making the existing Mul output a second lookup yield.
    let scaled_low = private_limb(context, low_u16_hint(context.get(scaled_low_expression)));
    eq(context, scaled_low_expression, scaled_low);
    if low_bits == 15 {
        // At 15 bits the unreduced reconstruction could equal P; retain
        // the second range check for this unused but supported boundary.
        let bounded_high = private_limb(context, low_u16_hint(context.get(scaled_high)));
        eq(context, scaled_high, bounded_high);
    }
    // For low_bits <= 14, high*2^low_bits+low < 2^(16+low_bits) <= 2^30.
    // Equality to the u16 input therefore narrows high without field wrap.
    let reconstructed = eval!(context, (low) + (scaled_high));
    eq(context, input, reconstructed);
    scaled_low
}

#[cfg(test)]
mod tests;
