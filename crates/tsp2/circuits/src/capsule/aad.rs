//! Capsule AAD is the SHAKE256-384 digest of the domain tag and capsule context.
//! The KDF and Poly1305 relation use the same context handles.

use circuits::{context::Context, ivalue::IValue, ops::eq, wrappers::M31Wrapper};
#[cfg(test)]
use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use stwo::core::fields::m31::M31;

#[cfg(test)]
use crate::hash::sha384::private_bytes;
use crate::{
    capsule::witness::TSP2_CAPSULE_AAD_DOMAIN,
    hash::sha384::{Bit, Byte, SHA384_DIGEST_BYTES, constant_bytes, require_boolean_bytes},
};

/// SHAKE256 absorbs 1,088 bits per rate block.
const SHAKE256_RATE_BYTES: usize = 136;
const KECCAK_LANES: usize = 25;
const KECCAK_LANE_BITS: usize = 64;

/// The TSP-2 AAD grammar is one fixed SHAKE256 rate block.
const CAPSULE_AAD_INPUT_BYTES: usize = TSP2_CAPSULE_AAD_DOMAIN.len() + SHA384_DIGEST_BYTES;
const _: () = assert!(CAPSULE_AAD_INPUT_BYTES == 75);
const _: () = assert!(CAPSULE_AAD_INPUT_BYTES < SHAKE256_RATE_BYTES - 1);

type Lane = [Bit; KECCAK_LANE_BITS];

/// Constrained AAD bytes for the Poly1305 relation.
#[derive(Clone, Copy)]
pub(crate) struct ConstrainedCapsuleAad {
    pub(crate) bytes: [Byte; SHA384_DIGEST_BYTES],
}

/// Constrain the AAD digest. The input handles must satisfy Keccak's Boolean constraints.
pub(crate) fn constrain_capsule_aad_from_context<Value: IValue>(
    context: &mut Context<Value>,
    capsule_context: &[Byte; SHA384_DIGEST_BYTES],
) -> ConstrainedCapsuleAad {
    require_boolean_bytes(context, capsule_context);

    let mut block: [Byte; SHAKE256_RATE_BYTES] = constant_bytes(context, &[0; SHAKE256_RATE_BYTES])
        .try_into()
        .expect("the SHAKE256 rate has a fixed byte width");
    let domain = constant_bytes(context, TSP2_CAPSULE_AAD_DOMAIN);
    let domain_end = domain.len();
    let context_end = domain_end + capsule_context.len();
    assert_eq!(
        context_end, CAPSULE_AAD_INPUT_BYTES,
        "the fixed TSP-2 AAD grammar has its pinned byte width"
    );
    block[..domain_end].copy_from_slice(&domain);
    block[domain_end..context_end].copy_from_slice(capsule_context);
    // SHAKE's suffix is 11111b in the first free byte and the final multi-rate padding bit is in
    // the final rate byte. The grammar is strictly shorter than a rate block.
    block[context_end] = constant_byte(context, 0x1f);
    block[SHAKE256_RATE_BYTES - 1] = constant_byte(context, 0x80);

    let mut state = absorb_single_rate_block(context, &block);
    keccak_f1600(context, &mut state);
    ConstrainedCapsuleAad {
        bytes: std::array::from_fn(|index| lane_byte(state[index / 8], index % 8)),
    }
}

/// Host reference used only by fixed test vectors and the witness construction. It is never a
/// verifier substitute.
#[cfg(test)]
fn capsule_aad_reference(capsule_context: &[u8; SHA384_DIGEST_BYTES]) -> [u8; SHA384_DIGEST_BYTES] {
    let mut state = Shake256::default();
    state.update(TSP2_CAPSULE_AAD_DOMAIN);
    state.update(capsule_context);
    let mut output = [0_u8; SHA384_DIGEST_BYTES];
    state.finalize_xof().read(&mut output);
    output
}

/// Absorbs one SHAKE rate block into an all-zero Keccak state.  SHAKE absorbs
/// bytes little-endian within each lane, while `Byte` has canonical
/// big-endian bit ordering.
fn absorb_single_rate_block<Value: IValue>(
    context: &mut Context<Value>,
    block: &[Byte; SHAKE256_RATE_BYTES],
) -> [Lane; KECCAK_LANES] {
    let zero_lane = constant_lane(context, 0);
    let mut state = [zero_lane; KECCAK_LANES];
    for (byte_index, byte) in block.iter().enumerate() {
        let lane = byte_index / 8;
        let byte_in_lane = byte_index % 8;
        for bit_in_byte in 0..8 {
            state[lane][byte_in_lane * 8 + bit_in_byte] = byte[7 - bit_in_byte];
        }
    }
    state
}

/// Applies Keccak-f[1600] in its standard `x + 5*y` lane layout.
fn keccak_f1600<Value: IValue>(context: &mut Context<Value>, state: &mut [Lane; KECCAK_LANES]) {
    crate::mlkem768::hash_frontend::keccak_f1600(context, state);
}

fn require_equal_bytes<Value: IValue>(context: &mut Context<Value>, left: &[Byte], right: &[Byte]) {
    assert_eq!(left.len(), right.len());
    for (left_byte, right_byte) in left.iter().zip(right) {
        for (left_bit, right_bit) in left_byte.iter().zip(right_byte) {
            eq(context, *left_bit, *right_bit);
        }
    }
}

fn constant_lane<Value: IValue>(context: &mut Context<Value>, value: u64) -> Lane {
    std::array::from_fn(|bit| constant_bit(context, ((value >> bit) & 1) != 0))
}

fn lane_byte(lane: Lane, byte_index: usize) -> Byte {
    debug_assert!(byte_index < 8);
    std::array::from_fn(|bit_in_byte| lane[byte_index * 8 + (7 - bit_in_byte)])
}

fn constant_byte<Value: IValue>(context: &mut Context<Value>, value: u8) -> Byte {
    std::array::from_fn(|bit| constant_bit(context, (value & (1 << (7 - bit))) != 0))
}

fn constant_bit<Value: IValue>(context: &mut Context<Value>, value: bool) -> Bit {
    M31Wrapper::const_m31(context, M31::from(u32::from(value)))
        .raw()
        .to_owned()
}

#[cfg(test)]
mod tests;
