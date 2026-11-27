//! Fixed transaction wire fields and limits.

use crate::{CanonicalDecodeError, Decoder, Encoder};
use tenrai_auth::ML_DSA65_PUBLIC_KEY_BYTES;
use tenrai_primitives::{Hash384, SpendLock};
use thiserror::Error;

pub use tenrai_auth::ML_DSA65_SIGNATURE_BYTES as MLDSA65_SIGNATURE_BYTES;

pub const INLINE_WITNESS_BYTES: usize = 1 + ML_DSA65_PUBLIC_KEY_BYTES + MLDSA65_SIGNATURE_BYTES;
pub const REFERENCED_WITNESS_BYTES: usize = 1 + MLDSA65_SIGNATURE_BYTES;
pub const MIN_WITNESS_BYTES: usize = REFERENCED_WITNESS_BYTES;

/// Size of an inline ML-DSA witness.
pub const WITNESS_BYTES: usize = INLINE_WITNESS_BYTES;

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct OutPoint {
    pub transaction_id: Hash384,
    pub output_index: u32,
}

impl OutPoint {
    pub fn encode(&self, encoder: &mut Encoder) {
        encoder.hash384(self.transaction_id);
        encoder.u32(self.output_index);
    }

    pub fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CanonicalDecodeError> {
        Ok(Self {
            transaction_id: decoder.hash384()?,
            output_index: decoder.u32()?,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TxOutput {
    pub amount: u128,
    pub lock: SpendLock,
}

impl TxOutput {
    pub fn encode(&self, encoder: &mut Encoder) {
        encoder.u128(self.amount);
        encoder.bytes(self.lock.as_bytes());
    }

    pub fn decode(decoder: &mut Decoder<'_>) -> Result<Self, TransactionError> {
        let amount = decoder.u128()?;
        if amount == 0 {
            return Err(TransactionError::ZeroOutput);
        }
        let lock =
            SpendLock::from_bytes(decoder.fixed()?).map_err(|_| TransactionError::InvalidLock)?;
        Ok(Self { amount, lock })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransactionLimits {
    pub max_wire_bytes: usize,
    pub max_inputs: u32,
    pub max_outputs: u32,
    pub max_operation_bytes: usize,
    pub max_witnesses: u32,
    pub max_signature_checks: u32,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TransactionError {
    #[error("transaction exceeds the manifest byte limit")]
    WireTooLarge,
    #[error("transaction has too many inputs")]
    TooManyInputs,
    #[error("transaction has too many outputs")]
    TooManyOutputs,
    #[error("transaction operation exceeds the manifest byte limit")]
    OperationTooLarge,
    #[error("transaction payload exceeds the protocol byte limit")]
    PayloadTooLarge,
    #[error("transaction has too many witnesses")]
    TooManyWitnesses,
    #[error("transaction exceeds the signature verification limit")]
    TooManySignatureChecks,
    #[error("transaction must consume at least one input")]
    NoInputs,
    #[error("transaction validity interval is empty")]
    EmptyValidityInterval,
    #[error("transaction validity interval exceeds the protocol limit")]
    ValidityWindowTooLong,
    #[error("transaction repeats an input")]
    DuplicateInput,
    #[error("transaction inputs are not in canonical order")]
    InputOrder,
    #[error("transaction input index is out of range")]
    InvalidInputIndex,
    #[error("transaction creates a zero-value output")]
    ZeroOutput,
    #[error("transaction does not bind a ledger rules hash")]
    ZeroRulesHash,
    #[error("transaction contains an invalid lock")]
    InvalidLock,
    #[error("unsupported transaction type")]
    UnsupportedType,
    #[error("payment has non-empty operation data")]
    PaymentOperation,
    #[error("native operation transactions cannot carry an opaque payload")]
    NativePayload,
    #[error("native operation is missing or malformed")]
    InvalidOperation,
    #[error("transaction witness count does not match its authorities")]
    WitnessCount,
    #[error("unsupported witness profile")]
    UnsupportedWitnessProfile,
    #[error("threshold witness is not canonical")]
    InvalidThresholdWitness,
    #[error("native lock witness is not canonical")]
    InvalidNativeWitness,
    #[error("native locks require transaction protocol version 2 or later")]
    NativeLocksUnavailable,
    #[error("transaction encoding is not canonical")]
    NonCanonicalEncoding,
    #[error(transparent)]
    Decode(#[from] CanonicalDecodeError),
}
