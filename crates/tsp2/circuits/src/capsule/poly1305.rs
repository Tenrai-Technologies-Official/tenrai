//! Poly1305 over limbs, for the output capsule. It consumes the counter-zero XChaCha20 key, the
//! 48-byte context AAD, the 240-byte ciphertext and the 16-byte tag on the handles the enclosing
//! role binds to its capsule digest.
//!
//! ```text
//! tag = Poly1305_r,s(aad[48] || ciphertext[240] || u64le(48) || u64le(240))
//! ```
//!
//! Both lengths are multiples of sixteen, so RFC 8439's two optional zero-padding regions are
//! empty. The circuit still constructs the final sixteen-byte length block and appends the required
//! high `1` bit to every Poly1305 block. It clamps `r` and proves each step as the integer identity
//! `(h + block) * r + 5 q = h' + 2^130 q` on 13-bit limbs. Only the last accumulator has to be
//! canonical; before that a value in `[p, 2^130)` is as good as its residue.

use circuits::{
    context::{Context, Var},
    eval,
    ivalue::IValue,
    ops::{eq, guess},
};
use stwo::core::fields::qm31::QM31;

use crate::{
    capsule::kdf::TSP2_CAPSULE_AEAD_KEY_BYTES,
    capsule::witness::{TSP2_CAPSULE_AEAD_CIPHERTEXT_BYTES, TSP2_CAPSULE_AEAD_TAG_BYTES},
    hash::sha384::{
        Bit, Byte, SHA384_DIGEST_BYTES, constant_bytes, require_boolean_bytes,
        word_ops::{private_limb, require_u16},
    },
};

/// Poly1305's one-time key has an `r || s` layout.
pub(crate) const POLY1305_ONE_TIME_KEY_BYTES: usize = TSP2_CAPSULE_AEAD_KEY_BYTES;
/// The TSP-2 capsule context is the AEAD associated data.
pub(crate) const POLY1305_AAD_BYTES: usize = SHA384_DIGEST_BYTES;
/// The first fixed part of the TSP-2 sealed opening is ciphertext.
pub(crate) const POLY1305_CIPHERTEXT_BYTES: usize = TSP2_CAPSULE_AEAD_CIPHERTEXT_BYTES;
/// The final fixed part of the TSP-2 sealed opening is the Poly1305 tag.
pub(crate) const POLY1305_TAG_BYTES: usize = TSP2_CAPSULE_AEAD_TAG_BYTES;

const POLY1305_BLOCK_BYTES: usize = 16;
const POLY1305_AAD_BLOCKS: usize = POLY1305_AAD_BYTES / POLY1305_BLOCK_BYTES;
const POLY1305_CIPHERTEXT_BLOCKS: usize = POLY1305_CIPHERTEXT_BYTES / POLY1305_BLOCK_BYTES;
const POLY1305_TOTAL_BLOCKS: usize = POLY1305_AAD_BLOCKS + POLY1305_CIPHERTEXT_BLOCKS + 1;
const LIMB_BITS: usize = 13;
const LIMBS: usize = 10;
const LIMB_MASK: u64 = (1 << LIMB_BITS) - 1;
/// Limb 9 of a 128-bit value has this many bits, and the block's high `1` lies just above them.
const TOP_BITS: usize = 128 - (LIMBS - 1) * LIMB_BITS;
/// A carry out of a product column is `low + 2^16 high` with `high` below this.
const CARRY_HIGH_LIMIT: u64 = 3;
const FIELD_SIZE: u64 = stwo::core::fields::m31::P as u64;

const _: () = assert!(POLY1305_ONE_TIME_KEY_BYTES == 32);
const _: () = assert!(POLY1305_AAD_BYTES == 48);
const _: () = assert!(POLY1305_CIPHERTEXT_BYTES == 240);
const _: () = assert!(POLY1305_TAG_BYTES == 16);
const _: () = assert!(POLY1305_AAD_BLOCKS == 3);
const _: () = assert!(POLY1305_CIPHERTEXT_BLOCKS == 15);
const _: () = assert!(POLY1305_TOTAL_BLOCKS == 19);
// Each side of a column equation stays below the field modulus.
// Accumulation and key limbs are below 2^14 and 2^13 respectively.
// There are at most ten products per column, with 16-bit quotient limbs.
const LARGEST_CARRY: u64 = (1 << 16) * CARRY_HIGH_LIMIT;
const _: () = assert!(10 * (1 << 14) * (1 << 13) + 5 * (1 << 16) + LARGEST_CARRY < FIELD_SIZE);
const _: () = assert!((1 << 16) + (1 << LIMB_BITS) * LARGEST_CARRY < FIELD_SIZE);

type Limbs = [Var; LIMBS];

/// The derived canonical tag handles.  The caller must still use the supplied
/// raw-tag handles in the capsule digest; this relation has already equated
/// them with these derived handles.
#[derive(Clone, Copy)]
#[expect(
    dead_code,
    reason = "the fields name what the relation binds, for its review"
)]
pub(crate) struct ConstrainedPoly1305Tag {
    pub(crate) bytes: [Byte; POLY1305_TAG_BYTES],
}

/// Bind the tag to the capsule's AAD and ciphertext.
/// Pass the counter-zero key from the XChaCha20 relation that constrained the ciphertext.
pub(crate) fn constrain_poly1305_tag<Value: IValue>(
    context: &mut Context<Value>,
    one_time_key: &[Byte; POLY1305_ONE_TIME_KEY_BYTES],
    aad: &[Byte; POLY1305_AAD_BYTES],
    ciphertext: &[Byte; POLY1305_CIPHERTEXT_BYTES],
    tag: &[Byte; POLY1305_TAG_BYTES],
) -> ConstrainedPoly1305Tag {
    // `Byte` is only an eight-variable alias.  Establish bitness once at the
    // leaf boundary before packing limbs or comparing the tag.
    require_boolean_bytes(context, one_time_key);
    require_boolean_bytes(context, aad);
    require_boolean_bytes(context, ciphertext);
    require_boolean_bytes(context, tag);

    // RFC 8439 clamps `r` after key generation. Clear those bits in the relation.
    let r_bits = clamped_r_bits(context, &one_time_key[..POLY1305_TAG_BYTES]);
    let r = limbs_of_bits(context, &r_bits);

    let zero = context.zero();
    let mut accumulator = [zero; LIMBS];
    for block in aad.chunks_exact(POLY1305_BLOCK_BYTES) {
        accumulator = poly1305_step(context, &accumulator, &r, block);
    }
    for block in ciphertext.chunks_exact(POLY1305_BLOCK_BYTES) {
        accumulator = poly1305_step(context, &accumulator, &r, block);
    }
    let lengths = poly1305_length_block();
    let length_block = constant_bytes(context, &lengths);
    accumulator = poly1305_step(context, &accumulator, &r, &length_block);

    require_below_modulus(context, &accumulator);
    let s_bits = bytes_to_little_endian_bits(&one_time_key[POLY1305_TAG_BYTES..]);
    let s = limbs_of_bits(context, &s_bits);
    let tag_bits = bytes_to_little_endian_bits(tag);
    let tag_limbs = limbs_of_bits(context, &tag_bits);
    require_tag(context, &accumulator, &s, &tag_limbs);
    ConstrainedPoly1305Tag { bytes: *tag }
}

fn constant<Value: IValue>(context: &mut Context<Value>, value: u32) -> Var {
    context.constant(QM31::from(value))
}

/// The low 16 bits of a wire, for witness hints only: they are total for any field value, and
/// the equations on the wire, never this projection, decide what is proven.
fn hint<Value: IValue>(context: &Context<Value>, wire: Var) -> u64 {
    u64::from(context.get(wire).m31_to_u32().unpack_u32())
}

fn private_value<Value: IValue>(context: &mut Context<Value>, value: u64) -> Var {
    private_limb(
        context,
        Value::from_qm31(QM31::from((value & 0xffff) as u32)),
    )
}

/// A private value in `0..2^bits`, for `2 <= bits <= 16`. The multiple stays below the field size.
fn private_bounded<Value: IValue>(context: &mut Context<Value>, value: u64, bits: usize) -> Var {
    let wire = private_value(context, value);
    if bits < 16 {
        let room = constant(context, 1 << (16 - bits));
        let shifted = eval!(context, (wire) * (room));
        require_u16(context, shifted);
    }
    wire
}

fn private_bit<Value: IValue>(context: &mut Context<Value>, value: u64) -> Var {
    let bit = guess(context, Value::from_qm31(QM31::from((value & 1) as u32)));
    context.require_boolean_once(bit);
    bit
}

/// `sum 2^i bits[i]` of Boolean wires.
fn pack_bits<Value: IValue>(context: &mut Context<Value>, bits: &[Bit]) -> Var {
    let two = constant(context, 2);
    bits.iter().rev().fold(context.zero(), |value, &bit| {
        eval!(context, ((value) * (two)) + (bit))
    })
}

/// The 13-bit limbs of at most 130 little-endian bits.
fn limbs_of_bits<Value: IValue>(context: &mut Context<Value>, bits: &[Bit]) -> Limbs {
    assert!(bits.len() <= LIMBS * LIMB_BITS);
    std::array::from_fn(|limb| {
        let start = (limb * LIMB_BITS).min(bits.len());
        let end = ((limb + 1) * LIMB_BITS).min(bits.len());
        pack_bits(context, &bits[start..end])
    })
}

/// The limbs of one sixteen-byte block with the mandatory appended high one bit.
fn block_limbs<Value: IValue>(context: &mut Context<Value>, block: &[Byte]) -> Limbs {
    assert_eq!(block.len(), POLY1305_BLOCK_BYTES);
    let bits = bytes_to_little_endian_bits(block);
    let mut limbs = limbs_of_bits(context, &bits);
    let high = constant(context, 1 << TOP_BITS);
    limbs[LIMBS - 1] = eval!(context, (limbs[LIMBS - 1]) + (high));
    limbs
}

/// Little-endian limbs of an integer, with carries pushed up until every limb has 13 bits.
fn normalized(mut limbs: Vec<u64>) -> Vec<u64> {
    let mut index = 0;
    while index < limbs.len() {
        let carry = limbs[index] >> LIMB_BITS;
        limbs[index] &= LIMB_MASK;
        if carry != 0 {
            if index + 1 == limbs.len() {
                limbs.push(0);
            }
            limbs[index + 1] += carry;
        }
        index += 1;
    }
    limbs
}

/// The honest quotient and canonical remainder of an integer modulo `2^130 - 5`.
fn divide(product: Vec<u64>) -> ([u64; LIMBS], [u64; LIMBS]) {
    let mut remainder = normalized(product);
    let mut quotient = vec![0_u64; LIMBS];
    while remainder.len() > LIMBS && remainder[LIMBS..].iter().any(|&limb| limb != 0) {
        let high = remainder.split_off(LIMBS);
        for (index, &limb) in high.iter().enumerate() {
            remainder[index] += 5 * limb;
            if index == quotient.len() {
                quotient.push(0);
            }
            quotient[index] += limb;
        }
        remainder = normalized(remainder);
        quotient = normalized(quotient);
    }
    remainder.resize(LIMBS, 0);
    let at_least_modulus =
        remainder[0] >= LIMB_MASK - 4 && remainder[1..].iter().all(|&limb| limb == LIMB_MASK);
    if at_least_modulus {
        remainder[0] -= LIMB_MASK - 4;
        remainder[1..].fill(0);
        quotient[0] += 1;
        quotient = normalized(quotient);
    }
    quotient.resize(LIMBS, 0);
    let limbs = |values: &[u64]| std::array::from_fn(|limb| values[limb]);
    (limbs(&quotient), limbs(&remainder))
}

/// One `h = (h + block) * r mod (2^130 - 5)` step, with an accumulator of 13-bit limbs on both sides.
fn poly1305_step<Value: IValue>(
    context: &mut Context<Value>,
    accumulator: &Limbs,
    r: &Limbs,
    block: &[Byte],
) -> Limbs {
    let block = block_limbs(context, block);
    let sum: Limbs =
        std::array::from_fn(|limb| eval!(context, (accumulator[limb]) + (block[limb])));
    multiply_modulo(context, &sum, r)
}

/// `left * right` modulo `2^130 - 5`, for limbs below `2^14` and `2^13`.
fn multiply_modulo<Value: IValue>(
    context: &mut Context<Value>,
    left: &Limbs,
    right: &Limbs,
) -> Limbs {
    let mut honest = vec![0_u64; 2 * LIMBS - 1];
    for (i, &left) in left.iter().enumerate() {
        for (j, &right) in right.iter().enumerate() {
            honest[i + j] += (hint(context, left) & 0xffff) * (hint(context, right) & 0xffff);
        }
    }
    let (quotient, remainder) = divide(honest);
    let quotient: Limbs = quotient.map(|limb| private_value(context, limb));
    let remainder: Limbs = remainder.map(|limb| private_bounded(context, limb, LIMB_BITS));

    let five = constant(context, 5);
    let radix = constant(context, 1 << LIMB_BITS);
    let word = constant(context, 1 << 16);
    let room = constant(context, (1 << 16) - CARRY_HIGH_LIMIT as u32);
    let mut carry = context.zero();
    for column in 0..2 * LIMBS - 1 {
        let mut total = carry;
        for i in column.saturating_sub(LIMBS - 1)..=column.min(LIMBS - 1) {
            let product = eval!(context, (left[i]) * (right[column - i]));
            total = eval!(context, (total) + (product));
        }
        let output = if column < LIMBS {
            total = eval!(context, (total) + ((quotient[column]) * (five)));
            remainder[column]
        } else {
            quotient[column - LIMBS]
        };
        let carry_value = hint(context, total).wrapping_sub(hint(context, output)) >> LIMB_BITS;
        let low = private_value(context, carry_value);
        let high = private_value(context, carry_value >> 16);
        let shifted_high = eval!(context, (high) + (room));
        require_u16(context, shifted_high);
        carry = eval!(context, (low) + ((high) * (word)));
        let rebuilt = eval!(context, (output) + ((carry) * (radix)));
        eq(context, total, rebuilt);
    }
    eq(context, carry, quotient[LIMBS - 1]);
    remainder
}

/// `value < 2^130 - 5`, by adding 5 without leaving 130 bits.
fn require_below_modulus<Value: IValue>(context: &mut Context<Value>, value: &Limbs) {
    let radix = constant(context, 1 << LIMB_BITS);
    let mut carry = constant(context, 5);
    for (limb, &part) in value.iter().enumerate() {
        let total = hint(context, part) + hint(context, carry);
        let out = private_bounded(context, total & LIMB_MASK, LIMB_BITS);
        if limb + 1 == LIMBS {
            let plain = eval!(context, (part) + (carry));
            eq(context, plain, out);
        } else {
            let next = private_bit(context, total >> LIMB_BITS);
            let plain = eval!(context, (part) + (carry));
            let rebuilt = eval!(context, (out) + ((next) * (radix)));
            eq(context, plain, rebuilt);
            carry = next;
        }
    }
}

/// `value + s = tag + 2^128 overflow`, which is the final addition modulo `2^128`.
fn require_tag<Value: IValue>(context: &mut Context<Value>, value: &Limbs, s: &Limbs, tag: &Limbs) {
    let radix = constant(context, 1 << LIMB_BITS);
    let top = constant(context, 1 << TOP_BITS);
    let mut carry = context.zero();
    for limb in 0..LIMBS {
        let plain = eval!(context, ((value[limb]) + (s[limb])) + (carry));
        let total = hint(context, plain);
        if limb + 1 == LIMBS {
            let overflow = private_bounded(context, total >> TOP_BITS, 3);
            let rebuilt = eval!(context, (tag[limb]) + ((overflow) * (top)));
            eq(context, plain, rebuilt);
        } else {
            let next = private_bit(context, total >> LIMB_BITS);
            let rebuilt = eval!(context, (tag[limb]) + ((next) * (radix)));
            eq(context, plain, rebuilt);
            carry = next;
        }
    }
}

/// Return clamped `r` in little-endian bit order.
/// Mask the raw key by substituting circuit zeros for the cleared bits.
fn clamped_r_bits<Value: IValue>(context: &mut Context<Value>, r: &[Byte]) -> Vec<Bit> {
    assert_eq!(r.len(), POLY1305_TAG_BYTES);
    const RETAINED_BITS: [u8; POLY1305_TAG_BYTES] = [
        0xff, 0xff, 0xff, 0x0f, 0xfc, 0xff, 0xff, 0x0f, 0xfc, 0xff, 0xff, 0x0f, 0xfc, 0xff, 0xff,
        0x0f,
    ];
    let zero = context.zero();
    let mut bits = Vec::with_capacity(POLY1305_TAG_BYTES * 8);
    for (byte, retained) in r.iter().zip(RETAINED_BITS) {
        for bit in 0..8 {
            bits.push(if (retained & (1 << bit)) != 0 {
                byte[7 - bit]
            } else {
                zero
            });
        }
    }
    bits
}

fn bytes_to_little_endian_bits(bytes: &[Byte]) -> Vec<Bit> {
    let mut bits = Vec::with_capacity(bytes.len() * 8);
    for byte in bytes {
        for bit in 0..8 {
            bits.push(byte[7 - bit]);
        }
    }
    bits
}

fn poly1305_length_block() -> [u8; POLY1305_BLOCK_BYTES] {
    let mut block = [0_u8; POLY1305_BLOCK_BYTES];
    block[..8].copy_from_slice(&(POLY1305_AAD_BYTES as u64).to_le_bytes());
    block[8..].copy_from_slice(&(POLY1305_CIPHERTEXT_BYTES as u64).to_le_bytes());
    block
}

/// Host reference for test-vector and fixture construction only. It is never
/// used in the circuit relation above.
pub(crate) fn poly1305_tag_reference(
    one_time_key: &[u8; POLY1305_ONE_TIME_KEY_BYTES],
    aad: &[u8; POLY1305_AAD_BYTES],
    ciphertext: &[u8; POLY1305_CIPHERTEXT_BYTES],
) -> [u8; POLY1305_TAG_BYTES] {
    let mut message =
        Vec::with_capacity(POLY1305_AAD_BYTES + POLY1305_CIPHERTEXT_BYTES + POLY1305_BLOCK_BYTES);
    message.extend_from_slice(aad);
    message.extend_from_slice(ciphertext);
    message.extend_from_slice(&poly1305_length_block());
    poly1305_mac_reference(one_time_key, &message)
}

/// Independent small-radix host reference used only by KATs. Its arithmetic is structurally
/// different from the bit-level circuit.
fn poly1305_mac_reference(
    one_time_key: &[u8; POLY1305_ONE_TIME_KEY_BYTES],
    message: &[u8],
) -> [u8; POLY1305_TAG_BYTES] {
    const LIMB_BITS: usize = 26;
    const LIMB_MASK: u64 = (1_u64 << LIMB_BITS) - 1;
    const MODULUS: [u64; 5] = [LIMB_MASK - 4, LIMB_MASK, LIMB_MASK, LIMB_MASK, LIMB_MASK];

    let mut r_bytes: [u8; POLY1305_TAG_BYTES] = one_time_key[..POLY1305_TAG_BYTES]
        .try_into()
        .expect("the Poly1305 r half has fixed width");
    r_bytes[3] &= 15;
    r_bytes[4] &= 252;
    r_bytes[7] &= 15;
    r_bytes[8] &= 252;
    r_bytes[11] &= 15;
    r_bytes[12] &= 252;
    r_bytes[15] &= 15;
    let r = limbs_from_block(&block_with_appended_zero(&r_bytes));

    let mut h = [0_u64; 5];
    for chunk in message.chunks(POLY1305_BLOCK_BYTES) {
        let block = block_with_appended_one(chunk);
        let n = limbs_from_block(&block);
        for limb in 0..5 {
            h[limb] += n[limb];
        }
        h = multiply_reduce_reference(h, r);
    }
    h = normalize_reference(h);
    if limbs_ge(h, MODULUS) {
        h = subtract_limbs(h, MODULUS);
    }

    let low = limbs_to_low_128_bytes(h);
    let s: [u8; POLY1305_TAG_BYTES] = one_time_key[POLY1305_TAG_BYTES..]
        .try_into()
        .expect("the Poly1305 s half has fixed width");
    u128::from_le_bytes(low)
        .wrapping_add(u128::from_le_bytes(s))
        .to_le_bytes()
}

fn block_with_appended_zero(bytes: &[u8; POLY1305_TAG_BYTES]) -> [u8; 17] {
    let mut block = [0_u8; 17];
    block[..POLY1305_TAG_BYTES].copy_from_slice(bytes);
    block
}

fn block_with_appended_one(bytes: &[u8]) -> [u8; 17] {
    assert!(bytes.len() <= POLY1305_BLOCK_BYTES);
    let mut block = [0_u8; 17];
    block[..bytes.len()].copy_from_slice(bytes);
    block[bytes.len()] = 1;
    block
}

fn limbs_from_block(block: &[u8; 17]) -> [u64; 5] {
    std::array::from_fn(|limb| {
        let mut value = 0_u64;
        for bit in 0..26 {
            let offset = limb * 26 + bit;
            let source = (block[offset / 8] >> (offset % 8)) & 1;
            value |= u64::from(source) << bit;
        }
        value
    })
}

fn multiply_reduce_reference(h: [u64; 5], r: [u64; 5]) -> [u64; 5] {
    let r1_5 = r[1] * 5;
    let r2_5 = r[2] * 5;
    let r3_5 = r[3] * 5;
    let r4_5 = r[4] * 5;
    let product = [
        h[0] * r[0] + h[1] * r4_5 + h[2] * r3_5 + h[3] * r2_5 + h[4] * r1_5,
        h[0] * r[1] + h[1] * r[0] + h[2] * r4_5 + h[3] * r3_5 + h[4] * r2_5,
        h[0] * r[2] + h[1] * r[1] + h[2] * r[0] + h[3] * r4_5 + h[4] * r3_5,
        h[0] * r[3] + h[1] * r[2] + h[2] * r[1] + h[3] * r[0] + h[4] * r4_5,
        h[0] * r[4] + h[1] * r[3] + h[2] * r[2] + h[3] * r[1] + h[4] * r[0],
    ];
    normalize_reference(product)
}

fn normalize_reference(mut limbs: [u64; 5]) -> [u64; 5] {
    const MASK: u64 = (1_u64 << 26) - 1;
    // Repeating a fixed complete carry walk makes the host reference robust for the largest
    // accepted 17-byte block without relying on a platform bigint.
    for _ in 0..6 {
        for limb in 0..4 {
            let carry = limbs[limb] >> 26;
            limbs[limb] &= MASK;
            limbs[limb + 1] += carry;
        }
        let carry = limbs[4] >> 26;
        limbs[4] &= MASK;
        limbs[0] += carry * 5;
    }
    assert!(
        limbs.iter().all(|limb| *limb <= MASK),
        "fixed carry schedule did not normalize the Poly1305 host reference"
    );
    limbs
}

fn limbs_ge(left: [u64; 5], right: [u64; 5]) -> bool {
    for limb in (0..5).rev() {
        if left[limb] != right[limb] {
            return left[limb] > right[limb];
        }
    }
    true
}

fn subtract_limbs(left: [u64; 5], right: [u64; 5]) -> [u64; 5] {
    let mut result = [0_u64; 5];
    let mut borrow = 0_i64;
    for limb in 0..5 {
        let mut difference = left[limb] as i64 - right[limb] as i64 - borrow;
        if difference < 0 {
            difference += 1_i64 << 26;
            borrow = 1;
        } else {
            borrow = 0;
        }
        result[limb] = difference as u64;
    }
    assert_eq!(
        borrow, 0,
        "only canonical-or-greater limbs may be subtracted"
    );
    result
}

fn limbs_to_low_128_bytes(limbs: [u64; 5]) -> [u8; POLY1305_TAG_BYTES] {
    let mut bytes = [0_u8; POLY1305_TAG_BYTES];
    for bit in 0..128 {
        let value = ((limbs[bit / 26] >> (bit % 26)) & 1) as u8;
        bytes[bit / 8] |= value << (bit % 8);
    }
    bytes
}

#[cfg(test)]
mod tests;
