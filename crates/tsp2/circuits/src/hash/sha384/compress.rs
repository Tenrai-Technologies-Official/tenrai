use super::*;

pub(super) fn constant_word<Value: IValue>(context: &mut Context<Value>, value: u64) -> Word {
    std::array::from_fn(|bit| constant_bit(context, ((value >> (63 - bit)) & 1) == 1))
}

pub(super) fn word_from_bytes(bytes: &[Byte]) -> Word {
    debug_assert_eq!(bytes.len(), 8);
    std::array::from_fn(|bit| bytes[bit / 8][bit % 8])
}

pub(super) fn word_rotate_right(word: Word, count: usize) -> Word {
    debug_assert!(count < SHA384_WORD_BITS);
    std::array::from_fn(|bit| word[(bit + SHA384_WORD_BITS - count) % SHA384_WORD_BITS])
}

pub(super) fn word_shift_right<Value: IValue>(
    context: &mut Context<Value>,
    word: Word,
    count: usize,
) -> Word {
    debug_assert!(count < SHA384_WORD_BITS);
    std::array::from_fn(|bit| {
        if bit < count {
            constant_bit(context, false)
        } else {
            word[bit - count]
        }
    })
}

pub(super) fn word_xor<Value: IValue>(context: &mut Context<Value>, words: &[Word]) -> Word {
    debug_assert!(!words.is_empty());
    #[cfg(test)]
    let before = gate_cost_model_enabled().then(|| GateCounts::capture(context));
    let result = words
        .iter()
        .copied()
        .skip(1)
        .fold(words[0], |accumulator, word| {
            std::array::from_fn(|bit| bit_xor(context, accumulator[bit], word[bit]))
        });
    #[cfg(test)]
    if let Some(before) = before {
        record_sha512_operation(Sha512Operation::Xor, before, context);
    }
    result
}

pub(super) fn word_add<Value: IValue>(
    context: &mut Context<Value>,
    left: Word,
    right: Word,
) -> Word {
    #[cfg(test)]
    let before = gate_cost_model_enabled().then(|| GateCounts::capture(context));
    let result = word_sum_modulo(context, &[left, right]);
    #[cfg(test)]
    if let Some(before) = before {
        record_sha512_operation(Sha512Operation::Add, before, context);
    }
    result
}

pub(super) fn word_sum<Value: IValue>(context: &mut Context<Value>, words: &[Word]) -> Word {
    debug_assert!(!words.is_empty());
    if words.len() == 1 {
        return words[0];
    }
    #[cfg(test)]
    let before = gate_cost_model_enabled().then(|| GateCounts::capture(context));
    let result = word_sum_modulo(context, words);
    #[cfg(test)]
    if let Some(before) = before {
        record_sha512_operation(Sha512Operation::Sum, before, context);
    }
    result
}

/// Add words modulo 2^64 with a single carry trace.
/// At each bit, `carry_in + sum(addend_bits) = output_bit + 2 * carry_out`.
/// Boolean output and carry digits keep the sum within the integer range of M31.
/// Five SHA-512 addends need three carry bits.
fn word_sum_modulo<Value: IValue>(context: &mut Context<Value>, words: &[Word]) -> Word {
    assert!(
        words.len() >= 2,
        "the shared-carry SHA-512 adder needs at least two words"
    );
    // The five-input carry is at most four. A degree-five range gate avoids three bit wires.
    let carry_bits = (usize::BITS - (words.len() - 1).leading_zeros()) as usize;
    debug_assert!(carry_bits > 0);

    let mut result = [context.zero(); SHA384_WORD_BITS];
    let mut carry = context.zero();
    let mut carry_value = 0_u32;

    for bit in (0..SHA384_WORD_BITS).rev() {
        let input_value = words.iter().fold(carry_value, |sum, word| {
            sum.checked_add(context.get(word[bit]).unpack_u32())
                .expect("fixed SHA-512 carry sum fits u32")
        });
        let output = private_bit(context, (input_value & 1) != 0);
        let next_carry_value = input_value >> 1;
        debug_assert!(next_carry_value < (1_u32 << carry_bits));
        let next_carry = if words.len() == 5 {
            private_five_addend_carry(context, next_carry_value)
        } else {
            private_small_unsigned(context, next_carry_value, carry_bits)
        };

        let left = words
            .iter()
            .fold(carry, |sum, word| eval!(context, (sum) + (word[bit])));
        // Double by addition to avoid a multiplication gate per bit.
        let twice_carry = eval!(context, (next_carry) + (next_carry));
        let right = eval!(context, (output) + (twice_carry));
        eq(context, left, right);

        result[bit] = output;
        carry = next_carry;
        carry_value = next_carry_value;
    }
    result
}

/// SHA-512 word with four 16-bit limbs packed into QM31 coordinates.
///
/// The Boolean representation remains authoritative. The packed limbs are a constrained view reused
/// by modular additions. A limb equation binds all addends, the result, and the incoming/outgoing
/// carry:
///
/// ```text
/// sum(addend_limb) + carry_in = result_limb + 2^16 * carry_out.
/// ```
///
/// The coordinate-wise carry range polynomial admits exactly 0 through `addend_count - 1`.
/// Consequently the four equations are ordinary integer equations below M31's modulus, and the
/// first carry is precisely the modulo-2^64 overflow that SHA-512 discards.
#[derive(Clone, Copy)]
pub(super) struct PackedWord {
    pub(super) bits: Word,
    pub(super) packed_limbs: Var,
}

pub(super) struct PackedWordSumWitness {
    pub(super) output: PackedWord,
    pub(super) carries: [Var; SHA512_WORD_LIMBS],
}

/// Packs one big-endian, Boolean 16-bit limb into one base-field coordinate.
pub(super) fn pack_packed_limb_be<Value: IValue>(
    context: &mut Context<Value>,
    bits: &[Bit],
) -> Var {
    assert_eq!(bits.len(), SHA512_LIMB_BITS);
    let mut value = context.zero();
    for bit in bits {
        let doubled = eval!(context, (value) + (value));
        value = eval!(context, (doubled) + (*bit));
    }
    value
}

/// Direct weighted packing is kept as a measurement baseline. The existing
/// circuit API represents each variable-by-constant product as a multiplication
/// gate, so it is not assumed to be cheaper than Horner packing.
#[cfg(test)]
pub(super) fn pack_candidate_limb_be_weighted<Value: IValue>(
    context: &mut Context<Value>,
    bits: &[Bit],
) -> Var {
    assert_eq!(bits.len(), SHA512_LIMB_BITS);
    bits.iter()
        .enumerate()
        .fold(context.zero(), |sum, (index, bit)| {
            let weight = 1_u32 << (SHA512_LIMB_BITS - index - 1);
            let coefficient = context.constant(circuits::ivalue::qm31_from_u32s(weight, 0, 0, 0));
            let term = eval!(context, (*bit) * (coefficient));
            eval!(context, (sum) + (term))
        })
}

/// Builds the packed view from the existing Boolean SHA-512 bits.
pub(super) fn packed_word_from_bits<Value: IValue>(
    context: &mut Context<Value>,
    bits: Word,
) -> PackedWord {
    let limbs: [Var; SHA512_WORD_LIMBS] = std::array::from_fn(|limb| {
        let start = limb * SHA512_LIMB_BITS;
        pack_packed_limb_be(context, &bits[start..start + SHA512_LIMB_BITS])
    });
    PackedWord {
        bits,
        packed_limbs: from_partial_evals(context, limbs),
    }
}

/// Reads one concrete limb only to construct the private witness. Constraints
/// below bind the resulting circuit variables.
fn packed_word_limb_value<Value: IValue>(
    context: &Context<Value>,
    word: &PackedWord,
    limb: usize,
) -> u32 {
    assert!(limb < SHA512_WORD_LIMBS);
    let start = limb * SHA512_LIMB_BITS;
    word.bits[start..start + SHA512_LIMB_BITS]
        .iter()
        .fold(0_u32, |value, bit| {
            let bit = context.get(*bit).unpack_u32();
            assert!(bit <= 1, "packed SHA-512 limb needs Boolean bits");
            (value << 1) | bit
        })
}

pub(super) fn private_packed_limb_carry<Value: IValue>(
    context: &mut Context<Value>,
    value: u32,
    maximum: u32,
) -> Var {
    assert!(value <= maximum, "packed SHA-512 carry out of range");
    *M31Wrapper::<Value>::from_m31(M31::from(value))
        .guess(context)
        .raw()
}

/// Applies the allowed-carry set to all four packed coordinates at once. `pointwise_mul` is used:
/// ordinary QM31 multiplication would mix coordinates and would not prove four independent range
/// relations.
pub(super) fn constrain_packed_limb_carries<Value: IValue>(
    context: &mut Context<Value>,
    carries: Var,
    maximum: u32,
) {
    assert!(maximum > 0);
    let mut vanishing = carries;
    for root in 1..=maximum {
        let root = context.constant(circuits::ivalue::qm31_from_u32s(root, root, root, root));
        let factor = eval!(context, (carries) - (root));
        vanishing = circuits::ops::pointwise_mul(context, vanishing, factor);
    }
    eq(context, vanishing, context.zero());
}

pub(super) fn packed_word_sum_witness<Value: IValue>(
    context: &mut Context<Value>,
    words: &[PackedWord],
) -> PackedWordSumWitness {
    assert!(
        (2..=7).contains(&words.len()),
        "packed SHA-512 sum supports two through seven addends"
    );
    let maximum_carry = u32::try_from(words.len() - 1).expect("small fixed addend count");
    let mut output_bits = [context.zero(); SHA384_WORD_BITS];
    let mut carries = [context.zero(); SHA512_WORD_LIMBS];
    let mut carry_in = 0_u32;

    for limb in (0..SHA512_WORD_LIMBS).rev() {
        let total = words.iter().fold(carry_in, |sum, word| {
            sum.checked_add(packed_word_limb_value(context, word, limb))
                .expect("fixed SHA-512 limb sum fits u32")
        });
        let output_limb = total & ((1_u32 << SHA512_LIMB_BITS) - 1);
        carry_in = total >> SHA512_LIMB_BITS;
        for bit in 0..SHA512_LIMB_BITS {
            output_bits[limb * SHA512_LIMB_BITS + bit] = private_bit(
                context,
                ((output_limb >> (SHA512_LIMB_BITS - 1 - bit)) & 1) != 0,
            );
        }
        carries[limb] = private_packed_limb_carry(context, carry_in, maximum_carry);
    }

    PackedWordSumWitness {
        output: packed_word_from_bits(context, output_bits),
        carries,
    }
}

pub(super) fn constrain_packed_limb_sum<Value: IValue>(
    context: &mut Context<Value>,
    words: &[PackedWord],
    witness: &PackedWordSumWitness,
) {
    assert!(
        (2..=7).contains(&words.len()),
        "packed SHA-512 sum supports two through seven addends"
    );
    let maximum_carry = u32::try_from(words.len() - 1).expect("small fixed addend count");
    let input_sum = words.iter().fold(context.zero(), |sum, word| {
        eval!(context, (sum) + (word.packed_limbs))
    });
    let carry_out = from_partial_evals(context, witness.carries);
    let carry_in = from_partial_evals(
        context,
        [
            witness.carries[1],
            witness.carries[2],
            witness.carries[3],
            context.zero(),
        ],
    );
    // Scale the four packed M31 limbs separately to preserve their independence.
    let radix = 1_u32 << SHA512_LIMB_BITS;
    let radix_each_coordinate =
        context.constant(circuits::ivalue::qm31_from_u32s(radix, radix, radix, radix));
    let scaled_carry_out = circuits::ops::pointwise_mul(context, radix_each_coordinate, carry_out);
    let left = eval!(context, (input_sum) + (carry_in));
    let right = eval!(context, (witness.output.packed_limbs) + (scaled_carry_out));
    eq(context, left, right);
    constrain_packed_limb_carries(context, carry_out, maximum_carry);
}

pub(super) fn packed_word_sum<Value: IValue>(
    context: &mut Context<Value>,
    words: &[PackedWord],
) -> PackedWord {
    let witness = packed_word_sum_witness(context, words);
    constrain_packed_limb_sum(context, words, &witness);
    witness.output
}

pub(super) fn packed_constant_word<Value: IValue>(
    context: &mut Context<Value>,
    value: u64,
) -> PackedWord {
    let limbs: [u32; SHA512_WORD_LIMBS] = std::array::from_fn(|limb| {
        let shift = (SHA512_WORD_LIMBS - limb - 1) * SHA512_LIMB_BITS;
        ((value >> shift) & ((1_u64 << SHA512_LIMB_BITS) - 1)) as u32
    });
    PackedWord {
        bits: constant_word(context, value),
        packed_limbs: context.constant(circuits::ivalue::qm31_from_u32s(
            limbs[0], limbs[1], limbs[2], limbs[3],
        )),
    }
}

fn packed_small_sigma0<Value: IValue>(
    context: &mut Context<Value>,
    word: PackedWord,
) -> PackedWord {
    let shifted = word_shift_right(context, word.bits, 7);
    let bits = word_xor(
        context,
        &[
            word_rotate_right(word.bits, 1),
            word_rotate_right(word.bits, 8),
            shifted,
        ],
    );
    packed_word_from_bits(context, bits)
}

fn packed_small_sigma1<Value: IValue>(
    context: &mut Context<Value>,
    word: PackedWord,
) -> PackedWord {
    let shifted = word_shift_right(context, word.bits, 6);
    let bits = word_xor(
        context,
        &[
            word_rotate_right(word.bits, 19),
            word_rotate_right(word.bits, 61),
            shifted,
        ],
    );
    packed_word_from_bits(context, bits)
}

fn packed_big_sigma0<Value: IValue>(context: &mut Context<Value>, word: PackedWord) -> PackedWord {
    let bits = word_xor(
        context,
        &[
            word_rotate_right(word.bits, 28),
            word_rotate_right(word.bits, 34),
            word_rotate_right(word.bits, 39),
        ],
    );
    packed_word_from_bits(context, bits)
}

fn packed_big_sigma1<Value: IValue>(context: &mut Context<Value>, word: PackedWord) -> PackedWord {
    let bits = word_xor(
        context,
        &[
            word_rotate_right(word.bits, 14),
            word_rotate_right(word.bits, 18),
            word_rotate_right(word.bits, 41),
        ],
    );
    packed_word_from_bits(context, bits)
}

fn packed_word_choose<Value: IValue>(
    context: &mut Context<Value>,
    x: PackedWord,
    y: PackedWord,
    z: PackedWord,
) -> PackedWord {
    let bits = word_choose(context, x.bits, y.bits, z.bits);
    packed_word_from_bits(context, bits)
}

fn packed_word_majority<Value: IValue>(
    context: &mut Context<Value>,
    a: PackedWord,
    b: PackedWord,
    c: PackedWord,
) -> PackedWord {
    let bits = word_majority(context, a.bits, b.bits, c.bits);
    packed_word_from_bits(context, bits)
}

pub(super) fn packed_sha512_compress_block<Value: IValue>(
    context: &mut Context<Value>,
    state: [PackedWord; 8],
    block: &[Byte],
) -> [PackedWord; 8] {
    packed_sha512_compress_block_with_round_sums(context, state, block, |context, words| {
        let [
            d,
            h,
            sigma_one,
            choose,
            round_constant,
            schedule,
            sigma_zero,
            majority,
        ] = words;
        // SHA-512 additions are modulo 2^64, so the two round outputs can
        // bind the original addends directly without materializing T1/T2.
        let next_e = packed_word_sum(
            context,
            &[d, h, sigma_one, choose, round_constant, schedule],
        );
        let next_a = packed_word_sum(
            context,
            &[
                h,
                sigma_one,
                choose,
                round_constant,
                schedule,
                sigma_zero,
                majority,
            ],
        );
        (next_e, next_a)
    })
}

pub(super) fn packed_sha512_compress_block_with_round_sums<Value: IValue>(
    context: &mut Context<Value>,
    state: [PackedWord; 8],
    block: &[Byte],
    round_sums: impl Fn(&mut Context<Value>, [PackedWord; 8]) -> (PackedWord, PackedWord),
) -> [PackedWord; 8] {
    assert_eq!(block.len(), SHA512_BLOCK_BYTES);
    #[cfg(test)]
    let mut cost_reporter = gate_cost_model_enabled().then(|| {
        let ordinal = next_sha512_compression_ordinal();
        begin_sha512_operation_tally(ordinal);
        (ordinal, GateCostReporter::new(context))
    });
    let mut schedule = Vec::with_capacity(SHA384_ROUNDS);
    for word in block.chunks_exact(8) {
        schedule.push(packed_word_from_bits(context, word_from_bytes(word)));
    }
    for index in 16..SHA384_ROUNDS {
        let sigma_one = packed_small_sigma1(context, schedule[index - 2]);
        let sigma_zero = packed_small_sigma0(context, schedule[index - 15]);
        schedule.push(packed_word_sum(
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
        let sigma_one = packed_big_sigma1(context, e);
        let choose = packed_word_choose(context, e, f, g);
        let round_constant = packed_constant_word(context, SHA512_ROUND_CONSTANTS[round]);
        let sigma_zero = packed_big_sigma0(context, a);
        let majority = packed_word_majority(context, a, b, c);
        let (next_e, next_a) = round_sums(
            context,
            [
                d,
                h,
                sigma_one,
                choose,
                round_constant,
                schedule[round],
                sigma_zero,
                majority,
            ],
        );
        h = g;
        g = f;
        f = e;
        e = next_e;
        d = c;
        c = b;
        b = a;
        a = next_a;
    }
    #[cfg(test)]
    if let Some((ordinal, reporter)) = &mut cost_reporter {
        reporter.mark(&format!("sha512-compression/{ordinal:04}/rounds"), context);
    }
    let output = [
        packed_word_sum(context, &[state[0], a]),
        packed_word_sum(context, &[state[1], b]),
        packed_word_sum(context, &[state[2], c]),
        packed_word_sum(context, &[state[3], d]),
        packed_word_sum(context, &[state[4], e]),
        packed_word_sum(context, &[state[5], f]),
        packed_word_sum(context, &[state[6], g]),
        packed_word_sum(context, &[state[7], h]),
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
