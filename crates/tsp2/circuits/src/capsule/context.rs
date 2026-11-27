//! The capsule context.
//!
//! ```text
//! context = SHAKE256-384(
//!     TRAI_TSP2_V4_CAPSULE_CONTEXT_V1 || version || suite || chain_id ||
//!     creation_suite_binding_digest || note_commitment || kem_ciphertext || nonce
//! )
//! ```
//!
//! The byte grammar has no length framing: it mirrors the fixed capsule suite byte for byte. Its
//! 1,291 input bytes occupy ten SHAKE256 rate blocks.

use circuits::{context::Context, eval, ivalue::IValue, ops::eq, wrappers::M31Wrapper};
#[cfg(test)]
use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use stwo::core::fields::m31::M31;

#[cfg(test)]
use crate::hash::sha384::private_bytes;
use crate::{
    capsule::witness::{
        TSP2_CAPSULE_CONTEXT_DOMAIN, TSP2_CAPSULE_KEM_CIPHERTEXT_BYTES, TSP2_CAPSULE_NONCE_BYTES,
        TSP2_CAPSULE_SUITE_ID, TSP2_CAPSULE_VERSION,
    },
    hash::sha384::word_ops::Word64,
    hash::sha384::{Bit, Byte, SHA384_DIGEST_BYTES, constant_bytes, require_boolean_bytes},
    mlkem768::hash_frontend::{absorb_limbs, state_bytes},
    native::keccak::native_keccak_f1600,
};

/// SHAKE256 absorbs 1,088 bits at a time.
const SHAKE256_RATE_BYTES: usize = 136;
const KECCAK_LANES: usize = 25;

/// The fixed TSP-2 raw transcript before SHAKE padding.
const CAPSULE_CONTEXT_INPUT_BYTES: usize = TSP2_CAPSULE_CONTEXT_DOMAIN.len()
    + 2 // TSP-2 format version
    + 2 // TSP-2 suite id
    + SHA384_DIGEST_BYTES // chain id
    + SHA384_DIGEST_BYTES // creation suite binding
    + SHA384_DIGEST_BYTES // note commitment
    + TSP2_CAPSULE_KEM_CIPHERTEXT_BYTES
    + TSP2_CAPSULE_NONCE_BYTES;

/// The final suffix fits in the tenth rate block; this is a consensus-facing circuit-size invariant
/// of the circuits grammar, not a dynamic message parser.
const CAPSULE_CONTEXT_RATE_BLOCKS: usize =
    (CAPSULE_CONTEXT_INPUT_BYTES + SHAKE256_RATE_BYTES) / SHAKE256_RATE_BYTES;

const _: () = assert!(CAPSULE_CONTEXT_INPUT_BYTES == 1_291);
const _: () = assert!(CAPSULE_CONTEXT_RATE_BLOCKS == 10);

/// The private/public context digest wires consumed directly by the capsule KDF and AEAD
/// subrelations.
#[derive(Clone, Copy)]
pub(crate) struct ConstrainedCapsuleContext {
    pub(crate) bytes: [Byte; SHA384_DIGEST_BYTES],
}

/// Constrain the capsule context on handles shared with the raw-capsule digest.
/// Check `version` and `suite` against the fixed TSP-2 constants.
pub(crate) fn constrain_capsule_context_from_parts<Value: IValue>(
    context: &mut Context<Value>,
    version: &[Byte; 2],
    suite: &[Byte; 2],
    chain_id: &[Byte; SHA384_DIGEST_BYTES],
    creation_suite_binding_digest: &[Byte; SHA384_DIGEST_BYTES],
    note_commitment: &[Byte; SHA384_DIGEST_BYTES],
    kem_ciphertext: &[Byte; TSP2_CAPSULE_KEM_CIPHERTEXT_BYTES],
    nonce: &[Byte; TSP2_CAPSULE_NONCE_BYTES],
) -> ConstrainedCapsuleContext {
    // A `Byte` holds eight field variables.
    // Require Boolean bits here before passing them to Keccak.
    require_boolean_bytes(context, version);
    require_boolean_bytes(context, suite);
    require_boolean_bytes(context, chain_id);
    require_boolean_bytes(context, creation_suite_binding_digest);
    require_boolean_bytes(context, note_commitment);
    require_boolean_bytes(context, kem_ciphertext);
    require_boolean_bytes(context, nonce);

    let expected_version: [Byte; 2] = constant_bytes(context, &TSP2_CAPSULE_VERSION.to_be_bytes())
        .try_into()
        .expect("the fixed TSP-2 version has two bytes");
    let expected_suite: [Byte; 2] = constant_bytes(context, &TSP2_CAPSULE_SUITE_ID.to_be_bytes())
        .try_into()
        .expect("the fixed TSP-2 suite has two bytes");
    require_equal_bytes(context, version, &expected_version);
    require_equal_bytes(context, suite, &expected_suite);

    let mut message = Vec::with_capacity(CAPSULE_CONTEXT_INPUT_BYTES);
    message.extend(constant_bytes(context, TSP2_CAPSULE_CONTEXT_DOMAIN));
    message.extend_from_slice(version);
    message.extend_from_slice(suite);
    message.extend_from_slice(chain_id);
    message.extend_from_slice(creation_suite_binding_digest);
    message.extend_from_slice(note_commitment);
    message.extend_from_slice(kem_ciphertext);
    message.extend_from_slice(nonce);
    assert_eq!(
        message.len(),
        CAPSULE_CONTEXT_INPUT_BYTES,
        "the fixed TSP-2 capsule context grammar has its pinned byte width"
    );

    ConstrainedCapsuleContext {
        bytes: shake256_384_raw_message(context, &message),
    }
}

/// Host reference for KAT construction only.  It shares the same raw
/// concatenation grammar as the circuit relation but is never a verifier
/// substitute.
#[cfg(test)]
fn capsule_context_reference(
    version: [u8; 2],
    suite: [u8; 2],
    chain_id: [u8; SHA384_DIGEST_BYTES],
    creation_suite_binding_digest: [u8; SHA384_DIGEST_BYTES],
    note_commitment: [u8; SHA384_DIGEST_BYTES],
    kem_ciphertext: [u8; TSP2_CAPSULE_KEM_CIPHERTEXT_BYTES],
    nonce: [u8; TSP2_CAPSULE_NONCE_BYTES],
) -> [u8; SHA384_DIGEST_BYTES] {
    let mut state = Shake256::default();
    state.update(TSP2_CAPSULE_CONTEXT_DOMAIN);
    state.update(&version);
    state.update(&suite);
    state.update(&chain_id);
    state.update(&creation_suite_binding_digest);
    state.update(&note_commitment);
    state.update(&kem_ciphertext);
    state.update(&nonce);
    let mut output = [0_u8; SHA384_DIGEST_BYTES];
    state.finalize_xof().read(&mut output);
    output
}

/// Performs the ten fixed absorb/permutation rounds and squeezes the first 48 bytes.
fn shake256_384_raw_message<Value: IValue>(
    context: &mut Context<Value>,
    message: &[Byte],
) -> [Byte; SHA384_DIGEST_BYTES] {
    assert_eq!(
        message.len(),
        CAPSULE_CONTEXT_INPUT_BYTES,
        "only the fixed TSP-2 capsule-context grammar is admitted"
    );
    let zero = context.zero();
    let mut state = [Word64::from_limbs([zero; 4]); KECCAK_LANES];
    for block_index in 0..CAPSULE_CONTEXT_RATE_BLOCKS {
        let block = padded_rate_block(context, message, block_index);
        absorb_limbs(context, &mut state, &block);
        state = native_keccak_f1600(context, state);
    }
    state_bytes(context, &state, SHA384_DIGEST_BYTES)
        .try_into()
        .expect("the fixed digest width")
}

/// Builds one padded rate block.
fn padded_rate_block<Value: IValue>(
    context: &mut Context<Value>,
    message: &[Byte],
    block_index: usize,
) -> [Byte; SHAKE256_RATE_BYTES] {
    assert!(block_index < CAPSULE_CONTEXT_RATE_BLOCKS);
    let zero = constant_byte(context, 0);
    let mut block = [zero; SHAKE256_RATE_BYTES];
    let start = block_index * SHAKE256_RATE_BYTES;
    let end = core::cmp::min(start + SHAKE256_RATE_BYTES, message.len());
    if start < end {
        block[..end - start].copy_from_slice(&message[start..end]);
    }

    let suffix_block = message.len() / SHAKE256_RATE_BYTES;
    if block_index == suffix_block {
        let suffix_offset = message.len() % SHAKE256_RATE_BYTES;
        block[suffix_offset] = xor_byte_with_constant(context, block[suffix_offset], 0x1f);
    }
    if block_index + 1 == CAPSULE_CONTEXT_RATE_BLOCKS {
        block[SHAKE256_RATE_BYTES - 1] =
            xor_byte_with_constant(context, block[SHAKE256_RATE_BYTES - 1], 0x80);
    }
    block
}

fn require_equal_bytes<Value: IValue>(context: &mut Context<Value>, left: &[Byte], right: &[Byte]) {
    assert_eq!(left.len(), right.len());
    for (left, right) in left.iter().zip(right) {
        for (left_bit, right_bit) in left.iter().zip(right) {
            eq(context, *left_bit, *right_bit);
        }
    }
}

fn constant_byte<Value: IValue>(context: &mut Context<Value>, value: u8) -> Byte {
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

fn bit_xor<Value: IValue>(context: &mut Context<Value>, left: Bit, right: Bit) -> Bit {
    let difference = eval!(context, (left) - (right));
    eval!(context, (difference) * (difference))
}

#[cfg(test)]
mod tests;
