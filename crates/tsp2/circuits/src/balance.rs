//! A small two-input, two-output balance gate that exercises the proving backend in tests.

#[cfg(test)]
use circuit_common::preprocessed::PreprocessedCircuit;
use circuit_common::{
    N_RESERVED,
    finalize::{add_zk_blinding, pad_context},
};
#[cfg(test)]
use circuit_prover::prover::{
    BaseColumnPool, SimdBackend, prepare_circuit_proof_for_circuit_verifier,
    prove_circuit_assignment,
};
#[cfg(test)]
use circuit_serialize::serialize::CircuitSerialize;
#[cfg(test)]
use circuit_verifier::verify::{CircuitConfig, verify_circuit};
#[cfg(test)]
use circuits::blake::HashValue;
use circuits::ivalue::qm31_from_u32s;
use circuits::{
    context::{Context, FinalizedContext, Var},
    eval,
    ivalue::{IValue, NoValue},
    ops::{Guess, eq},
    wrappers::{M31Wrapper, U16Wrapper, U32Wrapper},
};
#[cfg(test)]
use stwo::core::vcs_lifted::blake2_merkle::Blake2sMerkleHasher;
use stwo::core::{
    fields::{m31::M31, qm31::QM31},
    fri::FriConfig,
    pcs::PcsConfig,
};

#[cfg(test)]
pub(crate) mod byte_verifier;
#[cfg(test)]
mod tests;

pub(crate) const LIMBS: usize = 8;
pub(crate) const BLINDING_ROWS: usize = crate::proof_profile::GENERIC_BLINDING_ROWS;

/// A test-only two-input/two-output `u128` value equation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BalanceWitness {
    inputs: [[u16; LIMBS]; 2],
    outputs: [[u16; LIMBS]; 2],
    fee: [u16; LIMBS],
    carry_codes: [u16; LIMBS],
}

impl BalanceWitness {
    /// Creates a small valid fixture without borrowing arithmetic from a field.
    pub const fn fixture() -> Self {
        Self {
            inputs: [[1_000, 0, 0, 0, 0, 0, 0, 0], [2_000, 0, 0, 0, 0, 0, 0, 0]],
            outputs: [[2_500, 0, 0, 0, 0, 0, 0, 0], [400, 0, 0, 0, 0, 0, 0, 0]],
            fee: [100, 0, 0, 0, 0, 0, 0, 0],
            carry_codes: [BALANCE_CARRY_ZERO; LIMBS],
        }
    }
}

/// A fixed 256-bit test binding carried in the circuit's public output.
pub type BalanceBinding = [u32; N_RESERVED];

/// Lossless fixed-width binding for the canonical SHA-384 statement digest.
///
/// The circuit's direct verifier owns eight raw `QM31` public-output slots. Four slots encode the
/// digest as sixteen canonical 24-bit limbs; the other four are exactly zero.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Tsp2StatementDigestBinding {
    words: [QM31; N_RESERVED],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Tsp2StatementDigestBindingError {
    NonCanonicalLimb,
    NonZeroTail,
    ReencodingMismatch,
}

impl Tsp2StatementDigestBinding {
    const DIGEST_BYTES: usize = 48;
    const ENCODED_WORDS: usize = 4;
    const LIMBS_PER_WORD: usize = 4;
    const LIMB_BYTES: usize = 3;

    pub(crate) fn from_sha384_digest(digest: [u8; Self::DIGEST_BYTES]) -> Self {
        let mut words = [qm31_from_u32s(0, 0, 0, 0); N_RESERVED];
        for (word_index, chunk) in digest
            .chunks_exact(Self::LIMBS_PER_WORD * Self::LIMB_BYTES)
            .enumerate()
        {
            words[word_index] = qm31_from_u32s(
                u24_le(&chunk[0..Self::LIMB_BYTES]),
                u24_le(&chunk[Self::LIMB_BYTES..2 * Self::LIMB_BYTES]),
                u24_le(&chunk[2 * Self::LIMB_BYTES..3 * Self::LIMB_BYTES]),
                u24_le(&chunk[3 * Self::LIMB_BYTES..4 * Self::LIMB_BYTES]),
            );
        }
        Self { words }
    }

    pub(crate) fn decode(
        words: [QM31; N_RESERVED],
    ) -> Result<Self, Tsp2StatementDigestBindingError> {
        if words[Self::ENCODED_WORDS..].iter().any(|word| {
            word.to_m31_array()
                .into_iter()
                .any(|coordinate| coordinate.0 != 0)
        }) {
            return Err(Tsp2StatementDigestBindingError::NonZeroTail);
        }

        let mut digest = [0_u8; Self::DIGEST_BYTES];
        for (word_index, word) in words[..Self::ENCODED_WORDS].iter().enumerate() {
            for (limb_index, coordinate) in word.to_m31_array().into_iter().enumerate() {
                let limb = coordinate.0;
                if limb > 0x00ff_ffff {
                    return Err(Tsp2StatementDigestBindingError::NonCanonicalLimb);
                }
                let offset = (word_index * Self::LIMBS_PER_WORD + limb_index) * Self::LIMB_BYTES;
                digest[offset..offset + Self::LIMB_BYTES]
                    .copy_from_slice(&limb.to_le_bytes()[..Self::LIMB_BYTES]);
            }
        }

        let binding = Self::from_sha384_digest(digest);
        if binding.words != words {
            return Err(Tsp2StatementDigestBindingError::ReencodingMismatch);
        }
        Ok(binding)
    }

    pub(crate) const fn words(self) -> [QM31; N_RESERVED] {
        self.words
    }
}

pub(crate) fn u24_le(bytes: &[u8]) -> u32 {
    debug_assert_eq!(bytes.len(), Tsp2StatementDigestBinding::LIMB_BYTES);
    u32::from(bytes[0]) | (u32::from(bytes[1]) << 8) | (u32::from(bytes[2]) << 16)
}

/// Uses the circuit's nominal 128-bit FRI formula.
pub fn nominal_fri_config(trace_log_size: u32) -> PcsConfig {
    let parameters = crate::proof_profile::GENERIC_FRI_PARAMETERS;
    let fri_config = FriConfig {
        pow_bits: parameters.pow_bits,
        log_blowup_factor: parameters.log_blowup_factor,
        log_last_layer_degree_bound: parameters.log_last_layer_degree_bound,
        n_queries: usize::try_from(parameters.n_queries).expect("FRI query count fits usize"),
        fold_step: parameters.fold_step,
    };
    assert_eq!(fri_config.security_bits(), 128);
    PcsConfig::from_fri_and_lifting_size(fri_config, trace_log_size + 2)
}

pub(crate) fn build_assignment(
    witness: BalanceWitness,
    binding: BalanceBinding,
    blinding_seed: [u8; 32],
) -> FinalizedContext<QM31> {
    let mut context = build_assignment_without_blinding(witness, binding);
    add_zk_blinding(&mut context, blinding_seed, BLINDING_ROWS);
    pad_context(&mut context);
    context
}

pub(crate) fn build_assignment_without_blinding(
    witness: BalanceWitness,
    binding: BalanceBinding,
) -> FinalizedContext<QM31> {
    let mut context = Context::<QM31>::new(N_RESERVED);
    let inputs = witness
        .inputs
        .map(|value| value.map(|limb| U16Wrapper::from(limb).guess(&mut context)));
    let outputs = witness
        .outputs
        .map(|value| value.map(|limb| U16Wrapper::from(limb).guess(&mut context)));
    let fee = witness
        .fee
        .map(|limb| U16Wrapper::from(limb).guess(&mut context));
    let carry_codes = witness
        .carry_codes
        .map(|code| U16Wrapper::from(code).guess(&mut context));
    let binding = binding.map(|word| U32Wrapper::from(word).guess(&mut context));
    build_balance_relation(&mut context, inputs, outputs, fee, carry_codes, binding);
    context.finalize(false)
}

pub(crate) fn build_topology(binding: BalanceBinding) -> FinalizedContext<NoValue> {
    let mut context = Context::<NoValue>::new(N_RESERVED);
    let _ = binding;
    let inputs = std::array::from_fn(|_| {
        std::array::from_fn(|_| U16Wrapper::from(NoValue).guess(&mut context))
    });
    let outputs = std::array::from_fn(|_| {
        std::array::from_fn(|_| U16Wrapper::from(NoValue).guess(&mut context))
    });
    let fee = std::array::from_fn(|_| U16Wrapper::from(NoValue).guess(&mut context));
    let carry_codes = std::array::from_fn(|_| U16Wrapper::from(NoValue).guess(&mut context));
    let binding = std::array::from_fn(|_| U32Wrapper::from(NoValue).guess(&mut context));
    build_balance_relation(&mut context, inputs, outputs, fee, carry_codes, binding);
    let mut context = context.finalize(false);
    add_zk_blinding(&mut context, [0; 32], BLINDING_ROWS);
    pad_context(&mut context);
    context
}

pub(crate) fn build_balance_relation<Value: IValue>(
    context: &mut Context<Value>,
    inputs: [[U16Wrapper<Var>; LIMBS]; 2],
    outputs: [[U16Wrapper<Var>; LIMBS]; 2],
    fee: [U16Wrapper<Var>; LIMBS],
    carry_codes: [U16Wrapper<Var>; LIMBS],
    binding: [U32Wrapper<Var>; N_RESERVED],
) {
    build_balance_constraints(context, inputs, outputs, fee, carry_codes);
    context.set_outputs(&binding.map(|word| *word.raw()));
}

/// The carry code of a limb without carry: codes `0..=3` stand for the carries `-2..=+1`.
pub(crate) const BALANCE_CARRY_ZERO: u16 = 2;

/// The carry codes of `inputs = outputs + fee`, limb by limb, or why there are none.
///
/// A limb holds two values on the left and three on the right, so its carry lies in `-2..=+1`:
/// the left side with its carry in is at most `2^17 - 1`, the right side below `3 * 2^16`.
pub(crate) fn balance_carry_codes(
    inputs: [[u16; LIMBS]; 2],
    outputs: [[u16; LIMBS]; 2],
    fee: [u16; LIMBS],
) -> Result<[u16; LIMBS], String> {
    let (mut codes, mut carry_in) = ([0; LIMBS], 0_i64);
    for (limb, code) in codes.iter_mut().enumerate() {
        let left = i64::from(inputs[0][limb]) + i64::from(inputs[1][limb]) + carry_in;
        let right =
            i64::from(outputs[0][limb]) + i64::from(outputs[1][limb]) + i64::from(fee[limb]);
        if (left - right).rem_euclid(1 << 16) != 0 {
            return Err("the inputs do not equal the outputs plus the fee".into());
        }
        carry_in = (left - right).div_euclid(1 << 16);
        *code = u16::try_from(carry_in + i64::from(BALANCE_CARRY_ZERO))
            .ok()
            .filter(|code| *code <= 3)
            .ok_or("a limb carry outside -2..=+1")?;
    }
    if carry_in != 0 {
        return Err("the inputs do not equal the outputs plus the fee".into());
    }
    Ok(codes)
}

pub(crate) fn build_balance_constraints<Value: IValue>(
    context: &mut Context<Value>,
    inputs: [[U16Wrapper<Var>; LIMBS]; 2],
    outputs: [[U16Wrapper<Var>; LIMBS]; 2],
    fee: [U16Wrapper<Var>; LIMBS],
    carry_codes: [U16Wrapper<Var>; LIMBS],
) {
    let zero = M31Wrapper::const_m31(context, M31::from(0));
    let one = M31Wrapper::const_m31(context, M31::from(1));
    let two = M31Wrapper::const_m31(context, M31::from(2));
    let three = M31Wrapper::const_m31(context, M31::from(3));
    let limb_base = M31Wrapper::const_m31(context, M31::from(1_u32 << 16));
    let mut carry_in = M31Wrapper::const_m31(context, M31::from(0));

    for limb in 0..LIMBS {
        let input_zero = M31Wrapper::new_unsafe(*inputs[0][limb].raw());
        let input_one = M31Wrapper::new_unsafe(*inputs[1][limb].raw());
        let output_zero = M31Wrapper::new_unsafe(*outputs[0][limb].raw());
        let output_one = M31Wrapper::new_unsafe(*outputs[1][limb].raw());
        let fee_limb = M31Wrapper::new_unsafe(*fee[limb].raw());
        let carry_code = M31Wrapper::new_unsafe(*carry_codes[limb].raw());
        let carry_out = eval!(context, (carry_code) - (two));
        let valid_carry = eval!(
            context,
            (((carry_code) * ((carry_code) - (one))) * ((carry_code) - (two)))
                * ((carry_code) - (three))
        );
        eq(context, *valid_carry.raw(), *zero.raw());

        let left = eval!(context, ((input_zero) + (input_one)) + (carry_in));
        let right = eval!(
            context,
            (((output_zero) + (output_one)) + (fee_limb)) + ((carry_out) * (limb_base))
        );
        eq(context, *left.raw(), *right.raw());
        carry_in = carry_out;
    }
    eq(context, *carry_in.raw(), *zero.raw());
}
