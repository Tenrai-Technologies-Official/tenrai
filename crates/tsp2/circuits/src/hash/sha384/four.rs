use super::word_ops::Word64;
use super::{
    Byte, SHA384_INITIAL_STATE, SHA512_BLOCK_BYTES, append_constant_bytes, pack_packed_limb_be,
    require_boolean_bytes, sha512_padding,
};
use circuits::{
    context::{Context, Var},
    eval,
    ivalue::IValue,
    ops::{Guess, eq, guess},
    wrappers::U16Wrapper,
};
use stwo::core::fields::qm31::QM31;

#[derive(Clone, Copy)]
struct LaneWord<const LANES: usize> {
    lanes: [Word64; LANES],
}

fn constant_word<Value: IValue, const LANES: usize>(
    context: &mut Context<Value>,
    value: u64,
) -> LaneWord<LANES> {
    LaneWord {
        lanes: [Word64::constant(context, value); LANES],
    }
}

/// Each lane's compression is proven by the native SHA-512 component.
fn compress<Value: IValue, const LANES: usize>(
    context: &mut Context<Value>,
    state: [LaneWord<LANES>; 8],
    words: [LaneWord<LANES>; 16],
) -> [LaneWord<LANES>; 8] {
    let lanes: [[Word64; 8]; LANES] = std::array::from_fn(|lane| {
        crate::native::sha512::native_compress(
            context,
            state.map(|word| word.lanes[lane]),
            words.map(|word| word.lanes[lane]),
        )
    });
    std::array::from_fn(|word| LaneWord {
        lanes: std::array::from_fn(|lane| lanes[lane][word]),
    })
}

/// Decomposes only the final digest limbs; all rounds retain bounded integer limbs.
fn output_limb_bits<Value: IValue>(context: &mut Context<Value>, limb: Var) -> [Var; 16] {
    let mut remaining = context.get(limb);
    let half = Value::from_qm31(QM31::from(1u32 << 30));
    let mut bits = [context.zero(); 16];
    for index in (0..16).rev() {
        let value = remaining.pointwise_lsb();
        let bit = guess(context, value);
        let square = eval!(context, (bit) * (bit));
        eq(context, square, bit);
        bits[index] = bit;
        remaining = (remaining - value) * half;
    }
    let packed = pack_packed_limb_be(context, &bits);
    eq(context, packed, limb);
    bits
}

fn input_limb<Value: IValue>(context: &mut Context<Value>, bits: &[Var; 16]) -> Var {
    let packed = pack_packed_limb_be(context, bits);
    // Witness hints must also be total for a malformed input bit. The equality
    // preserves the original bitpack; masking here cannot make an invalid
    // input satisfy either this equality or the input Boolean constraints.
    let hint = context.get(packed).m31_to_u32().unpack_u32() & 0xffff;
    let limb = *U16Wrapper::new_unsafe(Value::from_qm31(QM31::from(hint)))
        .guess(context)
        .raw();
    eq(context, limb, packed);
    limb
}

fn constrained_sha384<Value: IValue, const LANES: usize>(
    context: &mut Context<Value>,
    messages: [&[Byte]; LANES],
) -> [Vec<Byte>; LANES] {
    assert!(LANES == 1 || LANES == 4);
    let padding = messages.map(|message| sha512_padding(message.len()));
    let padded_lengths: [usize; LANES] =
        std::array::from_fn(|lane| messages[lane].len() + padding[lane].len());
    assert!(
        padded_lengths
            .iter()
            .all(|length| *length == padded_lengths[0])
    );
    for message in messages {
        require_boolean_bytes(context, message);
    }
    let padded: [Vec<Byte>; LANES] = std::array::from_fn(|lane| {
        let mut bytes = messages[lane].to_vec();
        append_constant_bytes(context, &mut bytes, &padding[lane]);
        bytes
    });
    let mut state: [LaneWord<LANES>; 8] =
        SHA384_INITIAL_STATE.map(|value| constant_word(context, value));
    for block in 0..padded_lengths[0] / SHA512_BLOCK_BYTES {
        let words: [LaneWord<LANES>; 16] = std::array::from_fn(|word| LaneWord {
            lanes: std::array::from_fn(|lane| {
                Word64::from_limbs(std::array::from_fn(|limb| {
                    let offset = block * SHA512_BLOCK_BYTES + word * 8 + limb * 2;
                    let bits: [Var; 16] =
                        std::array::from_fn(|bit| padded[lane][offset + bit / 8][bit % 8]);
                    input_limb(context, &bits)
                }))
            }),
        });
        state = compress(context, state, words);
    }
    std::array::from_fn(|lane| {
        let mut bytes = Vec::with_capacity(48);
        for word in &state[..6] {
            for &limb in &word.lanes[lane].limbs {
                let bits = output_limb_bits(context, limb);
                bytes.push(std::array::from_fn(|bit| bits[bit]));
                bytes.push(std::array::from_fn(|bit| bits[bit + 8]));
            }
        }
        bytes
    })
}

/// The big-endian limbs of a digest given as bytes.
pub(crate) fn digest_limbs_of_bytes<Value: IValue>(
    context: &mut Context<Value>,
    bytes: &[Byte],
) -> [Var; 24] {
    assert_eq!(bytes.len(), 48);
    std::array::from_fn(|limb| {
        let bits: [Var; 16] = std::array::from_fn(|bit| bytes[2 * limb + bit / 8][bit % 8]);
        input_limb(context, &bits)
    })
}

/// The bytes of a digest given as big-endian limbs.
pub(crate) fn digest_bytes_of_limbs<Value: IValue>(
    context: &mut Context<Value>,
    limbs: &[Var; 24],
) -> Vec<Byte> {
    let mut bytes = Vec::with_capacity(48);
    for &limb in limbs {
        let bits = output_limb_bits(context, limb);
        bytes.push(std::array::from_fn(|bit| bits[bit]));
        bytes.push(std::array::from_fn(|bit| bits[bit + 8]));
    }
    bytes
}

/// SHA-384 of padded blocks given as big-endian limbs. Only the native
/// compressor may run here: its bit columns bound every message limb to 16 bits,
/// which the generic compressor expects its caller to have done.
pub(crate) fn sha384_of_padded_limbs<Value: IValue>(
    context: &mut Context<Value>,
    limbs: &[Var],
) -> [Var; 24] {
    assert_eq!(limbs.len() % 64, 0);
    let mut state: [LaneWord<1>; 8] =
        SHA384_INITIAL_STATE.map(|value| constant_word(context, value));
    for block in limbs.chunks_exact(64) {
        let words: [LaneWord<1>; 16] = std::array::from_fn(|word| LaneWord {
            lanes: [Word64::from_limbs(std::array::from_fn(|limb| {
                block[4 * word + limb]
            }))],
        });
        state = compress(context, state, words);
    }
    std::array::from_fn(|index| state[index / 4].lanes[0].limbs[index % 4])
}

/// Computes one SHA-384 message with the shared range-checked limb compressor.
pub(super) fn constrained_sha384_from_canonical_preimage<Value: IValue>(
    context: &mut Context<Value>,
    message: &[Byte],
) -> Vec<Byte> {
    let [digest] = constrained_sha384::<Value, 1>(context, [message]);
    digest
}

/// Computes the existing four independent SHA-384 messages with range-checked limbs.
pub(crate) fn constrained_sha384_four_from_canonical_preimages<Value: IValue>(
    context: &mut Context<Value>,
    messages: [&[Byte]; 4],
) -> [Vec<Byte>; 4] {
    constrained_sha384::<Value, 4>(context, messages)
}

#[cfg(test)]
mod tests;
