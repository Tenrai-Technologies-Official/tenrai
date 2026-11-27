use crate::{ApiVersion, FinalizedCut, Hash384Hex};
use serde::{Deserialize, Deserializer, Serialize, de::Error as _};
use tenrai_wire::{TransactionError, TransactionLimits, WireTransaction};
use thiserror::Error;

/// The client-visible progress of a transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransactionLifecycle {
    Processing,
    Receiving,
    Registered,
    Finalized,
    Failed,
}

impl TransactionLifecycle {
    pub const fn is_finalized(self) -> bool {
        matches!(self, Self::Finalized)
    }

    pub const fn is_advisory(self) -> bool {
        matches!(self, Self::Processing | Self::Receiving | Self::Registered)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservedWork {
    pub block_id: Hash384Hex,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransactionFailure {
    Conflict,
    Invalid,
    Expired,
    Dropped,
    /// Deterministic execution completed without a state transition.
    NoEffect,
}

/// Status metadata kept outside canonical finalized state.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct TransactionStatus {
    pub api_version: ApiVersion,
    pub transaction_id: Hash384Hex,
    pub lifecycle: TransactionLifecycle,
    pub observed_work: Option<ObservedWork>,
    pub registered_cut: Option<FinalizedCut>,
    pub finalized_cut: Option<FinalizedCut>,
    pub failure: Option<TransactionFailure>,
}

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum TransactionStatusError {
    #[error("a processing transaction status cannot include work or cut metadata")]
    ProcessingHasProgress,
    #[error("a receiving transaction status requires observed work")]
    ReceivingMissingWork,
    #[error("a receiving transaction status cannot include cut metadata")]
    ReceivingHasCut,
    #[error("a registered transaction status requires observed work")]
    RegisteredMissingWork,
    #[error("a registered transaction status requires its registration cut")]
    RegisteredMissingCut,
    #[error("a registered transaction status cannot include a finalized cut")]
    RegisteredHasFinalizedCut,
    #[error("a non-failed transaction status cannot include a failure")]
    NonFailedHasFailure,
    #[error("a finalized transaction status requires its finalized cut")]
    FinalizedMissingCut,
    #[error("a finalized transaction status cannot include a failure")]
    FinalizedHasFailure,
    #[error("a failed transaction status requires its failure reason")]
    FailedMissingReason,
    #[error("a no-effect transaction result requires its execution cut")]
    NoEffectMissingCut,
    #[error("a conflict transaction result requires its execution cut")]
    ConflictMissingCut,
    #[error("a locally dropped transaction cannot include an execution cut")]
    DroppedHasCut,
    #[error("a locally invalid transaction cannot include an execution cut")]
    InvalidHasCut,
}

impl TransactionStatus {
    pub const fn is_finalized(&self) -> bool {
        self.lifecycle.is_finalized()
    }

    pub const fn is_advisory(&self) -> bool {
        !self.is_terminal()
    }

    pub const fn is_terminal(&self) -> bool {
        match self.lifecycle {
            TransactionLifecycle::Finalized => true,
            TransactionLifecycle::Failed => {
                self.finalized_cut.is_some()
                    && matches!(
                        self.failure,
                        Some(TransactionFailure::Conflict | TransactionFailure::Expired)
                    )
            }
            TransactionLifecycle::Processing
            | TransactionLifecycle::Receiving
            | TransactionLifecycle::Registered => false,
        }
    }

    pub fn validate(&self) -> Result<(), TransactionStatusError> {
        match self.lifecycle {
            TransactionLifecycle::Processing => {
                if self.observed_work.is_some()
                    || self.registered_cut.is_some()
                    || self.finalized_cut.is_some()
                {
                    return Err(TransactionStatusError::ProcessingHasProgress);
                }
                if self.failure.is_some() {
                    return Err(TransactionStatusError::NonFailedHasFailure);
                }
            }
            TransactionLifecycle::Receiving => {
                if self.observed_work.is_none() {
                    return Err(TransactionStatusError::ReceivingMissingWork);
                }
                if self.registered_cut.is_some() || self.finalized_cut.is_some() {
                    return Err(TransactionStatusError::ReceivingHasCut);
                }
                if self.failure.is_some() {
                    return Err(TransactionStatusError::NonFailedHasFailure);
                }
            }
            TransactionLifecycle::Registered => {
                if self.observed_work.is_none() {
                    return Err(TransactionStatusError::RegisteredMissingWork);
                }
                if self.registered_cut.is_none() {
                    return Err(TransactionStatusError::RegisteredMissingCut);
                }
                if self.finalized_cut.is_some() {
                    return Err(TransactionStatusError::RegisteredHasFinalizedCut);
                }
                if self.failure.is_some() {
                    return Err(TransactionStatusError::NonFailedHasFailure);
                }
            }
            TransactionLifecycle::Finalized => {
                if self.finalized_cut.is_none() {
                    return Err(TransactionStatusError::FinalizedMissingCut);
                }
                if self.failure.is_some() {
                    return Err(TransactionStatusError::FinalizedHasFailure);
                }
            }
            TransactionLifecycle::Failed => {
                let failure = self
                    .failure
                    .ok_or(TransactionStatusError::FailedMissingReason)?;
                match failure {
                    TransactionFailure::NoEffect if self.finalized_cut.is_none() => {
                        return Err(TransactionStatusError::NoEffectMissingCut);
                    }
                    TransactionFailure::Conflict if self.finalized_cut.is_none() => {
                        return Err(TransactionStatusError::ConflictMissingCut);
                    }
                    TransactionFailure::Dropped if self.finalized_cut.is_some() => {
                        return Err(TransactionStatusError::DroppedHasCut);
                    }
                    TransactionFailure::Invalid if self.finalized_cut.is_some() => {
                        return Err(TransactionStatusError::InvalidHasCut);
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TransactionStatusDocument {
    api_version: ApiVersion,
    transaction_id: Hash384Hex,
    lifecycle: TransactionLifecycle,
    observed_work: Option<ObservedWork>,
    registered_cut: Option<FinalizedCut>,
    finalized_cut: Option<FinalizedCut>,
    failure: Option<TransactionFailure>,
}

impl<'de> Deserialize<'de> for TransactionStatus {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let document = TransactionStatusDocument::deserialize(deserializer)?;
        let status = Self {
            api_version: document.api_version,
            transaction_id: document.transaction_id,
            lifecycle: document.lifecycle,
            observed_work: document.observed_work,
            registered_cut: document.registered_cut,
            finalized_cut: document.finalized_cut,
            failure: document.failure,
        };
        status.validate().map_err(D::Error::custom)?;
        Ok(status)
    }
}

pub const MAX_STATUS_BATCH: usize = 1_024;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransactionStatusBatchRequest {
    pub api_version: ApiVersion,
    pub transaction_ids: Vec<Hash384Hex>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransactionStatusBatch {
    pub api_version: ApiVersion,
    pub statuses: Vec<TransactionStatus>,
    pub unknown: Vec<Hash384Hex>,
}

/// A canonical hexadecimal wire transaction submitted to a node.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransactionSubmissionRequest {
    pub api_version: ApiVersion,
    pub wire_hex: String,
}

#[derive(Debug, Error)]
pub enum TransactionSubmissionError {
    #[error("transaction wire exceeds the manifest limit")]
    TooLarge,
    #[error("transaction wire is not valid hexadecimal")]
    InvalidHex,
    #[error("transaction wire must use canonical lowercase hexadecimal")]
    NonCanonicalHex,
    #[error("transaction wire is invalid: {0}")]
    Transaction(#[from] TransactionError),
}

impl TransactionSubmissionRequest {
    pub fn decode_wire(
        &self,
        limits: TransactionLimits,
    ) -> Result<WireTransaction, TransactionSubmissionError> {
        let max_hex_bytes = limits
            .max_wire_bytes
            .checked_mul(2)
            .ok_or(TransactionSubmissionError::TooLarge)?;
        if self.wire_hex.len() > max_hex_bytes {
            return Err(TransactionSubmissionError::TooLarge);
        }
        let bytes =
            hex::decode(&self.wire_hex).map_err(|_| TransactionSubmissionError::InvalidHex)?;
        if hex::encode(&bytes) != self.wire_hex {
            return Err(TransactionSubmissionError::NonCanonicalHex);
        }
        WireTransaction::from_bytes(&bytes, limits).map_err(Into::into)
    }
}

/// Receipt returned after a node accepts a transaction into its local tracker.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransactionSubmissionReceipt {
    pub api_version: ApiVersion,
    pub transaction_id: Hash384Hex,
    pub lifecycle: TransactionLifecycle,
}

#[cfg(test)]
#[path = "tests/transaction.rs"]
mod tests;
