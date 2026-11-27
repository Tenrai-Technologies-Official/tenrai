use super::*;

pub(super) fn split_limb<Value: IValue>(
    context: &mut Context<Value>,
    input: Var,
    low_bits: u32,
) -> (Var, Var) {
    let value = low_u16_hint(context.get(input));
    let low = private_limb(context, value & ((1 << low_bits) - 1));
    let high = private_limb(context, value >> low_bits);
    (constrain_split(context, input, low, high, low_bits), high)
}

impl<Value: IValue> ChachaWords<Value> for LimbWords {
    type Word = Word32;

    fn constant(context: &mut Context<Value>, value: u32) -> Word32 {
        Word32 {
            limbs: [
                scalar_constant(context, value & LIMB_MASK),
                scalar_constant(context, value >> 16),
            ],
        }
    }

    fn from_le_bytes(context: &mut Context<Value>, bytes: &[Byte]) -> Word32 {
        assert_eq!(bytes.len(), 4);
        Word32 {
            limbs: std::array::from_fn(|limb| {
                // Equality retains the original 16 bits. The fresh bounded
                // limb keeps later native witness hints total for bad inputs.
                let bits: [Bit; 16] =
                    std::array::from_fn(|bit| bytes[2 * limb + bit / 8][7 - bit % 8]);
                let packed = pack_little_endian_bits(context, &bits);
                let limb = private_limb(context, low_u16_hint(context.get(packed)));
                eq(context, packed, limb);
                limb
            }),
        }
    }

    fn to_le_bytes(context: &mut Context<Value>, word: Word32) -> [Byte; 4] {
        let bits = word.limbs.map(|limb| limb_bits(context, limb));
        std::array::from_fn(|byte| {
            std::array::from_fn(|bit| bits[byte / 2][(byte % 2) * 8 + 7 - bit])
        })
    }

    fn require_encrypted(
        context: &mut Context<Value>,
        word: Word32,
        plaintext: &[Byte],
        ciphertext: &[Byte],
    ) {
        let plain = Self::from_le_bytes(context, plaintext);
        let cipher = Self::from_le_bytes(context, ciphertext);
        let output = Self::xor(context, word, plain);
        for (output, cipher) in output.limbs.into_iter().zip(cipher.limbs) {
            eq(context, output, cipher);
        }
    }

    fn add(context: &mut Context<Value>, left: Word32, right: Word32) -> Word32 {
        let witness = add_witness(context, left, right);
        constrain_add(context, left, right, &witness);
        witness.output
    }

    fn xor(context: &mut Context<Value>, left: Word32, right: Word32) -> Word32 {
        let left = packed_u32(context, left);
        let right = packed_u32(context, right);
        let zero = U32Wrapper::const_u32(context, 0);
        let output = triple_xor(context, left, right, zero);
        Word32 {
            limbs: [
                *get_coord(context, output.raw(), 0).raw(),
                *get_coord(context, output.raw(), 1).raw(),
            ],
        }
    }

    fn rotate_left(context: &mut Context<Value>, word: Word32, amount: usize) -> Word32 {
        assert!(
            matches!(amount, 16 | 12 | 8 | 7),
            "ChaCha rotation schedule"
        );
        if amount == 16 {
            return Word32 {
                limbs: [word.limbs[1], word.limbs[0]],
            };
        }
        let parts = word
            .limbs
            .map(|limb| split_limb(context, limb, 16 - amount as u32));
        Word32 {
            limbs: std::array::from_fn(|limb| {
                // Disjoint, range-proved bit positions: no carry or field wrap.
                eval!(context, (parts[limb].0) + (parts[1 - limb].1))
            }),
        }
    }
}

pub(super) fn words_to_le_bytes<
    Value: IValue,
    Words: ChachaWords<Value>,
    const N_WORDS: usize,
    const N_BYTES: usize,
>(
    context: &mut Context<Value>,
    words: [Words::Word; N_WORDS],
) -> [Byte; N_BYTES] {
    assert_eq!(N_BYTES, 4 * N_WORDS);
    let bytes = words.map(|word| Words::to_le_bytes(context, word));
    std::array::from_fn(|byte| bytes[byte / 4][byte % 4])
}

#[cfg(test)]
pub(super) struct BitWords;

#[cfg(test)]
impl<Value: IValue> ChachaWords<Value> for BitWords {
    type Word = Word;
    fn constant(context: &mut Context<Value>, value: u32) -> Word {
        constant_word(context, value)
    }
    fn from_le_bytes(_context: &mut Context<Value>, bytes: &[Byte]) -> Word {
        word_from_le_bytes(bytes)
    }
    fn to_le_bytes(_context: &mut Context<Value>, word: Word) -> [Byte; 4] {
        std::array::from_fn(|byte| std::array::from_fn(|bit| word[byte * 8 + 7 - bit]))
    }
    fn require_encrypted(
        context: &mut Context<Value>,
        word: Word,
        plaintext: &[Byte],
        ciphertext: &[Byte],
    ) {
        let stream = <Self as ChachaWords<Value>>::to_le_bytes(context, word);
        for (byte, stream) in stream.iter().enumerate() {
            let derived = xor_byte(context, plaintext[byte], *stream);
            require_equal_bytes(context, &[derived], &ciphertext[byte..=byte]);
        }
    }
    fn add(context: &mut Context<Value>, left: Word, right: Word) -> Word {
        add_word(context, left, right)
    }
    fn xor(context: &mut Context<Value>, left: Word, right: Word) -> Word {
        xor_word(context, left, right)
    }
    fn rotate_left(_context: &mut Context<Value>, word: Word, amount: usize) -> Word {
        rotate_left(word, amount)
    }
}

/// Adds two 32-bit words modulo `2^32` using an explicit Boolean ripple carry. The carry beyond bit
/// 31 is discarded.
#[cfg(test)]
fn add_word<Value: IValue>(context: &mut Context<Value>, left: Word, right: Word) -> Word {
    let zero = constant_bit(context, false);
    let mut carry = zero;
    let mut result = [zero; CHACHA_WORD_BITS];
    for bit in 0..CHACHA_WORD_BITS {
        let xor = xor_bit(context, left[bit], right[bit]);
        result[bit] = xor_bit(context, xor, carry);
        // `(left & right)` and `(carry & (left ^ right))` cannot both be
        // one for Boolean inputs, so XOR is their Boolean OR without a
        // degree-increasing third product.
        let direct = and_bit(context, left[bit], right[bit]);
        let propagated = and_bit(context, carry, xor);
        carry = xor_bit(context, direct, propagated);
    }
    result
}

#[cfg(test)]
pub(super) fn rotate_left(word: Word, amount: usize) -> Word {
    debug_assert!(amount < CHACHA_WORD_BITS);
    std::array::from_fn(|bit| word[(bit + CHACHA_WORD_BITS - amount) % CHACHA_WORD_BITS])
}

#[cfg(test)]
fn xor_word<Value: IValue>(context: &mut Context<Value>, left: Word, right: Word) -> Word {
    std::array::from_fn(|bit| xor_bit(context, left[bit], right[bit]))
}

#[cfg(test)]
fn xor_byte<Value: IValue>(context: &mut Context<Value>, left: Byte, right: Byte) -> Byte {
    std::array::from_fn(|bit| xor_bit(context, left[bit], right[bit]))
}

#[cfg(test)]
fn word_from_le_bytes(bytes: &[Byte]) -> Word {
    assert_eq!(bytes.len(), 4, "one ChaCha word has exactly four bytes");
    std::array::from_fn(|bit| {
        let byte = bit / 8;
        let bit_in_byte = bit % 8;
        bytes[byte][7 - bit_in_byte]
    })
}

#[cfg(test)]
pub(super) fn require_equal_bytes<Value: IValue>(
    context: &mut Context<Value>,
    left: &[Byte],
    right: &[Byte],
) {
    assert_eq!(left.len(), right.len(), "the fixed ciphertext widths match");
    for (left, right) in left.iter().zip(right) {
        for (left, right) in left.iter().zip(right) {
            eq(context, *left, *right);
        }
    }
}

#[cfg(test)]
pub(super) fn constant_word<Value: IValue>(context: &mut Context<Value>, value: u32) -> Word {
    std::array::from_fn(|bit| constant_bit(context, (value & (1_u32 << bit)) != 0))
}

#[cfg(test)]
pub(super) fn constant_bit<Value: IValue>(context: &mut Context<Value>, value: bool) -> Bit {
    M31Wrapper::const_m31(context, M31::from(u32::from(value)))
        .raw()
        .to_owned()
}

#[cfg(test)]
fn and_bit<Value: IValue>(context: &mut Context<Value>, left: Bit, right: Bit) -> Bit {
    eval!(context, (left) * (right))
}

#[cfg(test)]
fn xor_bit<Value: IValue>(context: &mut Context<Value>, left: Bit, right: Bit) -> Bit {
    crate::hash::sha384::bit_xor(context, left, right)
}

/// Host reference for fixture construction and known-answer tests only.  It
/// is never used by the circuit relation above.
pub(crate) fn xchacha20_encrypt_reference(
    key: &[u8; XCHACHA20_KEY_BYTES],
    nonce: &[u8; XCHACHA20_NONCE_BYTES],
    plaintext: &[u8; XCHACHA20_PLAINTEXT_BYTES],
) -> [u8; XCHACHA20_CIPHERTEXT_BYTES] {
    let mut hchacha_nonce = [0_u8; 16];
    hchacha_nonce.copy_from_slice(&nonce[..16]);
    let subkey = hchacha20_reference(key, &hchacha_nonce);
    let mut ietf_nonce = [0_u8; CHACHA20_IETF_NONCE_BYTES];
    ietf_nonce[4..].copy_from_slice(&nonce[16..]);

    let mut output = [0_u8; XCHACHA20_CIPHERTEXT_BYTES];
    for block_index in 0..XCHACHA20_STREAM_BLOCKS {
        let counter = u32::try_from(block_index + 1)
            .expect("the fixed TSP-2 ChaCha20 block counter fits u32");
        let stream = chacha20_block_reference(&subkey, counter, &ietf_nonce);
        for (byte_in_block, stream_byte) in stream.iter().enumerate() {
            let offset = block_index * CHACHA_BLOCK_BYTES + byte_in_block;
            if offset == XCHACHA20_PLAINTEXT_BYTES {
                break;
            }
            output[offset] = plaintext[offset] ^ stream_byte;
        }
    }
    output
}

/// Host reference for the 32-byte Poly1305 one-time key derived by XChaCha20 block counter zero. It
/// is test/witness-construction support only; the circuit above derives the same value from wires.
pub(crate) fn xchacha20_poly1305_one_time_key_reference(
    key: &[u8; XCHACHA20_KEY_BYTES],
    nonce: &[u8; XCHACHA20_NONCE_BYTES],
) -> [u8; 32] {
    let mut hchacha_nonce = [0_u8; 16];
    hchacha_nonce.copy_from_slice(&nonce[..16]);
    let subkey = hchacha20_reference(key, &hchacha_nonce);
    let mut ietf_nonce = [0_u8; CHACHA20_IETF_NONCE_BYTES];
    ietf_nonce[4..].copy_from_slice(&nonce[16..]);
    chacha20_block_reference(&subkey, 0, &ietf_nonce)[..32]
        .try_into()
        .expect("the ChaCha20 block has a 32-byte Poly1305 key prefix")
}

pub(super) fn hchacha20_reference(
    key: &[u8; XCHACHA20_KEY_BYTES],
    nonce: &[u8; 16],
) -> [u8; XCHACHA20_KEY_BYTES] {
    let mut state = chacha_state_reference(key, None, nonce);
    for _ in 0..CHACHA_DOUBLE_ROUNDS {
        double_round_reference(&mut state);
    }
    let selected = [
        state[0], state[1], state[2], state[3], state[12], state[13], state[14], state[15],
    ];
    eight_words_to_le_bytes_reference(selected)
}

pub(super) fn chacha20_block_reference(
    key: &[u8; XCHACHA20_KEY_BYTES],
    counter: u32,
    nonce: &[u8; CHACHA20_IETF_NONCE_BYTES],
) -> [u8; CHACHA_BLOCK_BYTES] {
    let mut state = chacha_state_reference(key, Some(counter), nonce);
    let original = state;
    for _ in 0..CHACHA_DOUBLE_ROUNDS {
        double_round_reference(&mut state);
    }
    for word in 0..CHACHA_STATE_WORDS {
        state[word] = state[word].wrapping_add(original[word]);
    }
    sixteen_words_to_le_bytes_reference(state)
}

fn chacha_state_reference<const SUFFIX_BYTES: usize>(
    key: &[u8; XCHACHA20_KEY_BYTES],
    counter: Option<u32>,
    suffix: &[u8; SUFFIX_BYTES],
) -> [u32; CHACHA_STATE_WORDS] {
    let mut state = [0_u32; CHACHA_STATE_WORDS];
    state[..4].copy_from_slice(&[0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574]);
    for word in 0..8 {
        state[4 + word] = u32::from_le_bytes(
            key[word * 4..word * 4 + 4]
                .try_into()
                .expect("one fixed ChaCha key word has four bytes"),
        );
    }
    match counter {
        None => {
            assert_eq!(SUFFIX_BYTES, 16, "HChaCha20 uses a 16-byte nonce");
            for word in 0..4 {
                state[12 + word] = u32::from_le_bytes(
                    suffix[word * 4..word * 4 + 4]
                        .try_into()
                        .expect("one fixed HChaCha nonce word has four bytes"),
                );
            }
        }
        Some(counter) => {
            assert_eq!(SUFFIX_BYTES, 12, "IETF ChaCha20 uses a 12-byte nonce");
            state[12] = counter;
            for word in 0..3 {
                state[13 + word] = u32::from_le_bytes(
                    suffix[word * 4..word * 4 + 4]
                        .try_into()
                        .expect("one fixed IETF nonce word has four bytes"),
                );
            }
        }
    }
    state
}

fn double_round_reference(state: &mut [u32; CHACHA_STATE_WORDS]) {
    quarter_round_reference(state, 0, 4, 8, 12);
    quarter_round_reference(state, 1, 5, 9, 13);
    quarter_round_reference(state, 2, 6, 10, 14);
    quarter_round_reference(state, 3, 7, 11, 15);
    quarter_round_reference(state, 0, 5, 10, 15);
    quarter_round_reference(state, 1, 6, 11, 12);
    quarter_round_reference(state, 2, 7, 8, 13);
    quarter_round_reference(state, 3, 4, 9, 14);
}

fn quarter_round_reference(
    state: &mut [u32; CHACHA_STATE_WORDS],
    a: usize,
    b: usize,
    c: usize,
    d: usize,
) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] = (state[d] ^ state[a]).rotate_left(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_left(12);
    state[a] = state[a].wrapping_add(state[b]);
    state[d] = (state[d] ^ state[a]).rotate_left(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_left(7);
}

fn eight_words_to_le_bytes_reference(words: [u32; 8]) -> [u8; 32] {
    std::array::from_fn(|byte| words[byte / 4].to_le_bytes()[byte % 4])
}

fn sixteen_words_to_le_bytes_reference(
    words: [u32; CHACHA_STATE_WORDS],
) -> [u8; CHACHA_BLOCK_BYTES] {
    std::array::from_fn(|byte| words[byte / 4].to_le_bytes()[byte % 4])
}
