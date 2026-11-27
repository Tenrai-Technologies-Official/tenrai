//! SHAKE256-256 key derivation of the capsule.
//!
//! ```text
//! key = SHAKE256-256(TRAI_TSP2_V4_CAPSULE_KEY_V1 || shared_secret || context)
//! ```

#[cfg(test)]
use circuits::ops::eq;
use circuits::{context::Context, ivalue::IValue, wrappers::M31Wrapper};
use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use stwo::core::fields::m31::M31;
use zeroize::Zeroize;

use crate::{
    capsule::witness::{TSP2_CAPSULE_KEY_DOMAIN, TSP2_ML_KEM768_SHARED_SECRET_BYTES},
    hash::sha384::{
        Bit, Byte, SHA384_DIGEST_BYTES, constant_bytes, private_bytes, require_boolean_bytes,
    },
};

/// SHAKE256's byte rate (1088 bits).
const SHAKE256_RATE_BYTES: usize = 136;
const KECCAK_LANES: usize = 25;
const KECCAK_LANE_BITS: usize = 64;

/// The TSP-2 capsule KDF emits an XChaCha20-Poly1305 key.
pub(crate) const TSP2_CAPSULE_AEAD_KEY_BYTES: usize = 32;

/// The KDF context is the fixed SHAKE256-384 capsule context transcript.
pub(crate) const TSP2_CAPSULE_KDF_CONTEXT_BYTES: usize = SHA384_DIGEST_BYTES;

type Lane = [Bit; KECCAK_LANE_BITS];

/// Private KDF input. Drop clears these bytes. The backend owns any trace copies.
pub(crate) struct CapsuleKdfWitness {
    shared_secret: [u8; TSP2_ML_KEM768_SHARED_SECRET_BYTES],
}

impl CapsuleKdfWitness {
    pub(crate) const fn new(shared_secret: [u8; TSP2_ML_KEM768_SHARED_SECRET_BYTES]) -> Self {
        Self { shared_secret }
    }
}

impl core::fmt::Debug for CapsuleKdfWitness {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("CapsuleKdfWitness([SECRET])")
    }
}

impl Drop for CapsuleKdfWitness {
    fn drop(&mut self) {
        self.shared_secret.zeroize();
    }
}

/// The derived private AEAD key bits.
#[derive(Clone, Copy)]
pub(crate) struct ConstrainedCapsuleAeadKey {
    pub(crate) bytes: [Byte; TSP2_CAPSULE_AEAD_KEY_BYTES],
}

/// Host reference for the TSP-2 KDF grammar.
///
/// This is for fixed vectors and test witness construction only.
pub(crate) fn capsule_aead_key_kdf_reference(
    shared_secret: &[u8; TSP2_ML_KEM768_SHARED_SECRET_BYTES],
    context: &[u8; TSP2_CAPSULE_KDF_CONTEXT_BYTES],
) -> [u8; TSP2_CAPSULE_AEAD_KEY_BYTES] {
    let mut state = Shake256::default();
    state.update(TSP2_CAPSULE_KEY_DOMAIN);
    state.update(shared_secret);
    state.update(context);
    let mut output = [0_u8; TSP2_CAPSULE_AEAD_KEY_BYTES];
    state.finalize_xof().read(&mut output);
    output
}

/// Allocate the shared secret for a standalone KDF constraint.
/// Composed relations pass the ML-KEM and context output handles directly.
pub(crate) fn constrain_capsule_aead_key<Value: IValue>(
    context: &mut Context<Value>,
    witness: &CapsuleKdfWitness,
    verifier_context: &[u8; TSP2_CAPSULE_KDF_CONTEXT_BYTES],
) -> ConstrainedCapsuleAeadKey {
    let shared_secret: [Byte; TSP2_ML_KEM768_SHARED_SECRET_BYTES] =
        private_bytes(context, &witness.shared_secret)
            .try_into()
            .expect("the ML-KEM-768 shared secret has a fixed byte width");
    constrain_capsule_aead_key_from_shared_secret(context, &shared_secret, verifier_context)
}

/// Derive the key with a verifier-supplied context constant.
/// For a constrained context, pass its existing handles to the full KDF gadget.
pub(crate) fn constrain_capsule_aead_key_from_shared_secret<Value: IValue>(
    context: &mut Context<Value>,
    shared_secret: &[Byte; TSP2_ML_KEM768_SHARED_SECRET_BYTES],
    verifier_context: &[u8; TSP2_CAPSULE_KDF_CONTEXT_BYTES],
) -> ConstrainedCapsuleAeadKey {
    let verifier_context: [Byte; TSP2_CAPSULE_KDF_CONTEXT_BYTES] =
        constant_bytes(context, verifier_context)
            .try_into()
            .expect("the TSP-2 capsule KDF context has a fixed byte width");
    constrain_capsule_aead_key_from_shared_secret_and_context(
        context,
        shared_secret,
        &verifier_context,
    )
}

/// Derive the capsule key from the existing secret and capsule-context handles.
pub(crate) fn constrain_capsule_aead_key_from_shared_secret_and_context<Value: IValue>(
    context: &mut Context<Value>,
    shared_secret: &[Byte; TSP2_ML_KEM768_SHARED_SECRET_BYTES],
    capsule_context: &[Byte; TSP2_CAPSULE_KDF_CONTEXT_BYTES],
) -> ConstrainedCapsuleAeadKey {
    require_boolean_bytes(context, shared_secret);
    require_boolean_bytes(context, capsule_context);
    let block = kdf_rate_block(context, shared_secret, capsule_context);
    let mut state = absorb_single_rate_block(context, &block);
    keccak_f1600(context, &mut state);
    let bytes = std::array::from_fn(|index| lane_byte(state[index / 8], index % 8));
    ConstrainedCapsuleAeadKey { bytes }
}

/// Constructs the only absorbed rate block for this fixed grammar.
fn kdf_rate_block<Value: IValue>(
    context: &mut Context<Value>,
    shared_secret: &[Byte; TSP2_ML_KEM768_SHARED_SECRET_BYTES],
    capsule_context: &[Byte; TSP2_CAPSULE_KDF_CONTEXT_BYTES],
) -> [Byte; SHAKE256_RATE_BYTES] {
    let mut block: [Byte; SHAKE256_RATE_BYTES] = constant_bytes(context, &[0; SHAKE256_RATE_BYTES])
        .try_into()
        .expect("the SHAKE256 rate has a fixed byte width");
    let domain = constant_bytes(context, TSP2_CAPSULE_KEY_DOMAIN);
    let domain_end = domain.len();
    let secret_end = domain_end + shared_secret.len();
    let context_end = secret_end + capsule_context.len();
    assert!(
        context_end < SHAKE256_RATE_BYTES - 1,
        "the fixed TSP-2 KDF grammar must fit before SHAKE's final padding byte"
    );

    block[..domain_end].copy_from_slice(&domain);
    block[domain_end..secret_end].copy_from_slice(shared_secret);
    block[secret_end..context_end].copy_from_slice(capsule_context);
    // This input fits in one SHAKE rate block.
    // Place the 11111b suffix in the first free byte
    // and the final padding bit in the last rate byte.
    block[context_end] = constant_byte(context, 0x1f);
    block[SHAKE256_RATE_BYTES - 1] = constant_byte(context, 0x80);
    block
}

/// Absorbs one SHAKE rate block into an all-zero Keccak state.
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
            // SHAKE absorbs each byte low-bit first within its lane.
            // Reverse `Byte`'s canonical high-bit-first order at this boundary.
            state[lane][byte_in_lane * 8 + bit_in_byte] = byte[7 - bit_in_byte];
        }
    }
    state
}

/// Applies Keccak-f[1600] with the standard `x + 5*y` lane layout.
fn keccak_f1600<Value: IValue>(context: &mut Context<Value>, state: &mut [Lane; KECCAK_LANES]) {
    crate::mlkem768::hash_frontend::keccak_f1600(context, state);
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
