use super::*;

/// Constrain the five-input carry to `0..=4` by requiring the product
/// `c (c - 1) (c - 2) (c - 3) (c - 4)` to vanish in M31.
pub(super) fn private_five_addend_carry<Value: IValue>(
    context: &mut Context<Value>,
    value: u32,
) -> Var {
    const MAX_CARRY: u32 = 4;
    assert!(
        value <= MAX_CARRY,
        "five-input SHA-512 carry must be in 0..=4"
    );

    let carry = M31Wrapper::<Value>::from_m31(M31::from(value)).guess(context);
    let raw = *carry.raw();
    let mut vanishing = raw;
    for root in 1..=MAX_CARRY {
        let root = M31Wrapper::const_m31(context, M31::from(root))
            .raw()
            .to_owned();
        let factor = eval!(context, (raw) - (root));
        vanishing = eval!(context, (vanishing) * (factor));
    }
    eq(context, vanishing, context.zero());
    raw
}

/// Allocates a small unsigned binary integer as Boolean bits and returns its base-field encoding.
/// It is local to the SHA-512 carry gadget: no caller may use an unconstrained small field element
/// as a carry.
pub(super) fn private_small_unsigned<Value: IValue>(
    context: &mut Context<Value>,
    value: u32,
    bit_width: usize,
) -> Var {
    assert!(bit_width > 0);
    assert!(
        value < (1_u32 << bit_width),
        "SHA-512 carry must fit its fixed binary width"
    );
    let bits: Vec<_> = (0..bit_width)
        .map(|bit| private_bit(context, ((value >> bit) & 1) != 0))
        .collect();
    let mut encoded = *bits
        .last()
        .expect("a positive carry bit width has a most-significant bit");
    for bit in bits[..bits.len() - 1].iter().rev() {
        let doubled = eval!(context, (encoded) + (encoded));
        encoded = eval!(context, (doubled) + (*bit));
    }
    encoded
}

pub(super) fn small_sigma0<Value: IValue>(context: &mut Context<Value>, word: Word) -> Word {
    let shifted = word_shift_right(context, word, 7);
    word_xor(
        context,
        &[
            word_rotate_right(word, 1),
            word_rotate_right(word, 8),
            shifted,
        ],
    )
}

pub(super) fn small_sigma1<Value: IValue>(context: &mut Context<Value>, word: Word) -> Word {
    let shifted = word_shift_right(context, word, 6);
    word_xor(
        context,
        &[
            word_rotate_right(word, 19),
            word_rotate_right(word, 61),
            shifted,
        ],
    )
}

pub(super) fn big_sigma0<Value: IValue>(context: &mut Context<Value>, word: Word) -> Word {
    word_xor(
        context,
        &[
            word_rotate_right(word, 28),
            word_rotate_right(word, 34),
            word_rotate_right(word, 39),
        ],
    )
}

pub(super) fn big_sigma1<Value: IValue>(context: &mut Context<Value>, word: Word) -> Word {
    word_xor(
        context,
        &[
            word_rotate_right(word, 14),
            word_rotate_right(word, 18),
            word_rotate_right(word, 41),
        ],
    )
}

pub(super) fn word_choose<Value: IValue>(
    context: &mut Context<Value>,
    x: Word,
    y: Word,
    z: Word,
) -> Word {
    #[cfg(test)]
    let before = gate_cost_model_enabled().then(|| GateCounts::capture(context));
    let result = std::array::from_fn(|bit| bit_choose(context, x[bit], y[bit], z[bit]));
    #[cfg(test)]
    if let Some(before) = before {
        record_sha512_operation(Sha512Operation::Choose, before, context);
    }
    result
}

pub(super) fn word_majority<Value: IValue>(
    context: &mut Context<Value>,
    a: Word,
    b: Word,
    c: Word,
) -> Word {
    #[cfg(test)]
    let before = gate_cost_model_enabled().then(|| GateCounts::capture(context));
    let result = std::array::from_fn(|bit| bit_majority(context, a[bit], b[bit], c[bit]));
    #[cfg(test)]
    if let Some(before) = before {
        record_sha512_operation(Sha512Operation::Majority, before, context);
    }
    result
}

pub(super) fn sha384<Value: IValue>(context: &mut Context<Value>, message: &[Byte]) -> DigestWords {
    let digest = four::constrained_sha384_from_canonical_preimage(context, message);
    std::array::from_fn(|word| std::array::from_fn(|bit| digest[word * 8 + bit / 8][bit % 8]))
}

#[cfg(test)]
pub(super) fn sha384_packed_bit_reference<Value: IValue>(
    context: &mut Context<Value>,
    message: &[Byte],
) -> DigestWords {
    let padding = sha512_padding(message.len());
    let mut padded = message.to_vec();
    append_constant_bytes(context, &mut padded, &padding);
    debug_assert_eq!(padded.len() % SHA512_BLOCK_BYTES, 0);
    let mut state = SHA384_INITIAL_STATE.map(|word| packed_constant_word(context, word));
    for block in padded.chunks_exact(SHA512_BLOCK_BYTES) {
        state = packed_sha512_compress_block(context, state, block);
    }
    let digest: [PackedWord; 6] = state[..6].try_into().expect("SHA-384 has six digest words");
    digest.map(|word| word.bits)
}

/// Computes SHA-384's chaining state after one complete *public* SHA-512 block. The caller must
/// derive `block` from verifier-owned canonical bytes; it must never be supplied as a prover
/// witness.
pub(crate) fn sha384_midstate_after_public_block(block: &[u8; SHA512_BLOCK_BYTES]) -> [u64; 8] {
    sha512_compress_native(SHA384_INITIAL_STATE, block)
}

/// Continue from the verifier's SHA-384 midstate. Supply the remaining blocks
/// with padding for the original message length.
pub(crate) fn constrain_sha384_from_public_prefix_midstate<Value: IValue>(
    context: &mut Context<Value>,
    midstate: [u64; 8],
    remaining_padded_blocks: &[[Byte; SHA512_BLOCK_BYTES]],
) -> Vec<Byte> {
    assert!(
        !remaining_padded_blocks.is_empty(),
        "a fixed SHA-384 suffix must contain at least one compression block"
    );
    let mut state = midstate.map(|word| packed_constant_word(context, word));
    for block in remaining_padded_blocks {
        state = packed_sha512_compress_block(context, state, block);
    }
    let digest: [PackedWord; 6] = state[..6].try_into().expect("SHA-384 has six digest words");
    digest_words_to_bytes(digest.map(|word| word.bits))
}

/// Native differential-test helper for a public-prefix SHA-384 path.
pub(crate) fn sha384_digest_from_public_prefix_midstate_reference(
    midstate: [u64; 8],
    remaining_padded_blocks: &[[u8; SHA512_BLOCK_BYTES]],
) -> [u8; SHA384_DIGEST_BYTES] {
    assert!(
        !remaining_padded_blocks.is_empty(),
        "a fixed SHA-384 suffix must contain at least one compression block"
    );
    let state = remaining_padded_blocks
        .iter()
        .fold(midstate, |state, block| {
            sha512_compress_native(state, block)
        });
    let mut digest = [0_u8; SHA384_DIGEST_BYTES];
    for (index, word) in state[..6].iter().enumerate() {
        digest[index * 8..(index + 1) * 8].copy_from_slice(&word.to_be_bytes());
    }
    digest
}

/// Returns the SHA-512 padded message for a fixed relation.
///
/// Keeping padding construction shared between the full and midstate routes prevents an accidental
/// suffix-length encoding from changing SHA-384 semantics.
pub(crate) fn sha512_padded_message(message: &[u8]) -> Vec<u8> {
    let mut padded = Vec::with_capacity(message.len() + SHA512_BLOCK_BYTES);
    padded.extend_from_slice(message);
    padded.extend_from_slice(&sha512_padding(message.len()));
    debug_assert_eq!(padded.len() % SHA512_BLOCK_BYTES, 0);
    padded
}

/// One SHA-512 compression over an already canonical 128-byte block.
#[cfg(test)]
pub(super) fn bitwise_sha512_compress_block<Value: IValue>(
    context: &mut Context<Value>,
    state: [Word; 8],
    block: &[Byte],
) -> [Word; 8] {
    assert_eq!(block.len(), SHA512_BLOCK_BYTES);
    #[cfg(test)]
    let mut cost_reporter = gate_cost_model_enabled().then(|| {
        let ordinal = next_sha512_compression_ordinal();
        begin_sha512_operation_tally(ordinal);
        (ordinal, GateCostReporter::new(context))
    });
    let mut schedule = Vec::with_capacity(SHA384_ROUNDS);
    for word in block.chunks_exact(8) {
        schedule.push(word_from_bytes(word));
    }
    for index in 16..SHA384_ROUNDS {
        let sigma_one = small_sigma1(context, schedule[index - 2]);
        let sigma_zero = small_sigma0(context, schedule[index - 15]);
        schedule.push(word_sum(
            context,
            &[
                sigma_one,
                schedule[index - 7],
                sigma_zero,
                schedule[index - 16],
            ],
        ));
    }
    #[cfg(test)]
    if let Some((ordinal, reporter)) = &mut cost_reporter {
        reporter.mark(
            &format!("sha512-compression/{ordinal:04}/schedule-expand"),
            context,
        );
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
    for round in 0..SHA384_ROUNDS {
        let sigma_one = big_sigma1(context, e);
        let choose = word_choose(context, e, f, g);
        let round_constant = constant_word(context, SHA512_ROUND_CONSTANTS[round]);
        let temp_one = word_sum(
            context,
            &[h, sigma_one, choose, round_constant, schedule[round]],
        );
        let sigma_zero = big_sigma0(context, a);
        let majority = word_majority(context, a, b, c);
        let temp_two = word_sum(context, &[sigma_zero, majority]);
        h = g;
        g = f;
        f = e;
        e = word_add(context, d, temp_one);
        d = c;
        c = b;
        b = a;
        a = word_add(context, temp_one, temp_two);
    }
    #[cfg(test)]
    if let Some((ordinal, reporter)) = &mut cost_reporter {
        reporter.mark(&format!("sha512-compression/{ordinal:04}/rounds"), context);
    }
    let output = [
        word_add(context, state[0], a),
        word_add(context, state[1], b),
        word_add(context, state[2], c),
        word_add(context, state[3], d),
        word_add(context, state[4], e),
        word_add(context, state[5], f),
        word_add(context, state[6], g),
        word_add(context, state[7], h),
    ];
    #[cfg(test)]
    if let Some((ordinal, reporter)) = &mut cost_reporter {
        reporter.mark(
            &format!("sha512-compression/{ordinal:04}/feed-forward"),
            context,
        );
        finish_sha512_operation_tally();
    }
    output
}

pub(super) fn sha512_compress_native(
    state: [u64; 8],
    block: &[u8; SHA512_BLOCK_BYTES],
) -> [u64; 8] {
    let mut schedule = [0_u64; SHA384_ROUNDS];
    for (index, word) in block.chunks_exact(8).enumerate() {
        schedule[index] = u64::from_be_bytes(
            word.try_into()
                .expect("a SHA-512 block has sixteen eight-byte words"),
        );
    }
    for index in 16..SHA384_ROUNDS {
        schedule[index] = schedule[index - 2].rotate_right(19)
            ^ schedule[index - 2].rotate_right(61)
            ^ (schedule[index - 2] >> 6);
        schedule[index] = schedule[index]
            .wrapping_add(schedule[index - 7])
            .wrapping_add(
                schedule[index - 15].rotate_right(1)
                    ^ schedule[index - 15].rotate_right(8)
                    ^ (schedule[index - 15] >> 7),
            )
            .wrapping_add(schedule[index - 16]);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
    for (round, constant) in SHA512_ROUND_CONSTANTS.iter().copied().enumerate() {
        let sigma_one = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
        let choose = (e & f) ^ ((!e) & g);
        let temp_one = h
            .wrapping_add(sigma_one)
            .wrapping_add(choose)
            .wrapping_add(constant)
            .wrapping_add(schedule[round]);
        let sigma_zero = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
        let majority = (a & b) ^ (a & c) ^ (b & c);
        let temp_two = sigma_zero.wrapping_add(majority);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp_one);
        d = c;
        c = b;
        b = a;
        a = temp_one.wrapping_add(temp_two);
    }
    [
        state[0].wrapping_add(a),
        state[1].wrapping_add(b),
        state[2].wrapping_add(c),
        state[3].wrapping_add(d),
        state[4].wrapping_add(e),
        state[5].wrapping_add(f),
        state[6].wrapping_add(g),
        state[7].wrapping_add(h),
    ]
}

pub(super) fn sha512_padding(message_bytes: usize) -> Vec<u8> {
    let bit_length = u128::try_from(message_bytes)
        .expect("message length fits u128")
        .checked_mul(8)
        .expect("message bit length fits u128");
    let zero_bytes = (112 + SHA512_BLOCK_BYTES - ((message_bytes + 1) % SHA512_BLOCK_BYTES))
        % SHA512_BLOCK_BYTES;
    let mut padding = Vec::with_capacity(1 + zero_bytes + 16);
    padding.push(0x80);
    padding.resize(1 + zero_bytes, 0);
    padding.extend_from_slice(&bit_length.to_be_bytes());
    padding
}

pub(super) fn digest_words_to_claim<Value: IValue>(
    context: &mut Context<Value>,
    digest: [Word; 6],
) -> [Var; N_RESERVED] {
    let bytes = digest_words_to_bytes(digest);
    digest_bytes_to_claim(context, &bytes)
}

pub(super) fn digest_words_to_bytes(digest: DigestWords) -> Vec<Byte> {
    digest
        .into_iter()
        .flat_map(|word| {
            (0..8).map(move |offset| std::array::from_fn(|bit| word[offset * 8 + bit]))
        })
        .collect()
}

fn pack_u24_le<Value: IValue>(context: &mut Context<Value>, bytes: &[Byte]) -> Var {
    debug_assert_eq!(bytes.len(), 3);
    let mut value = context.zero();
    for (byte_index, byte) in bytes.iter().enumerate() {
        for (bit_index, bit) in byte.iter().copied().enumerate() {
            let shift = byte_index * 8 + (7 - bit_index);
            let factor = M31Wrapper::const_m31(context, M31::from(1_u32 << shift));
            let term = eval!(context, (bit) * (*factor.raw()));
            value = eval!(context, (value) + (term));
        }
    }
    value
}

pub(super) fn pack_u16_be<Value: IValue>(context: &mut Context<Value>, bytes: &[Byte; 2]) -> Var {
    let mut value = context.zero();
    for (byte_index, byte) in bytes.iter().enumerate() {
        for (bit_index, bit) in byte.iter().copied().enumerate() {
            let shift = (1 - byte_index) * 8 + (7 - bit_index);
            let factor = M31Wrapper::const_m31(context, M31::from(1_u32 << shift));
            let term = eval!(context, (bit) * (*factor.raw()));
            value = eval!(context, (value) + (term));
        }
    }
    value
}

pub(crate) fn digest_bytes_to_claim<Value: IValue>(
    context: &mut Context<Value>,
    bytes: &[Byte],
) -> [Var; N_RESERVED] {
    assert_eq!(bytes.len(), SHA384_DIGEST_BYTES);

    let mut claim = [context.zero(); N_RESERVED];
    for (word_index, bytes) in bytes.chunks_exact(12).enumerate() {
        let limbs =
            std::array::from_fn(|limb| pack_u24_le(context, &bytes[limb * 3..limb * 3 + 3]));
        claim[word_index] = from_partial_evals(context, limbs);
    }
    claim
}

#[cfg(test)]
pub(super) fn decode_claim(
    context: &FinalizedContext<QM31>,
    claim: [Var; N_RESERVED],
) -> [u8; SHA384_DIGEST_BYTES] {
    let mut digest = [0_u8; SHA384_DIGEST_BYTES];
    for (word_index, raw) in claim.into_iter().take(4).enumerate() {
        for (limb_index, coordinate) in context.get(raw).to_m31_array().into_iter().enumerate() {
            let limb = coordinate.0;
            assert!(limb <= 0x00ff_ffff);
            let offset = (word_index * 4 + limb_index) * 3;
            digest[offset..offset + 3].copy_from_slice(&limb.to_le_bytes()[..3]);
        }
    }
    assert!(
        claim
            .into_iter()
            .skip(4)
            .all(|raw| context.get(raw) == QM31::from(0_u32))
    );
    digest
}
