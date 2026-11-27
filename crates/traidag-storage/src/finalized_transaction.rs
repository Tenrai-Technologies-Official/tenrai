use std::collections::BTreeMap;

use tenrai_primitives::{Hash384, sha384_domain_hash};
use tenrai_traidag::{
    CutStateReceipt, DecodedFinalizedHeadRecord, FinalizedHead, PaymentNoEffect, PaymentOutcome,
    StakeNoEffect, StakeOutcome, TransparentWorkReceipt,
};
use thiserror::Error;

pub const FINALIZED_TRANSACTION_LOCATION_VERSION: u16 = 1;
pub const FINALIZED_TRANSACTION_LOCATION_BYTES: usize = 267;
pub const FINALIZED_TRANSACTION_LOCATION_INDEX_BYTES: usize = 48;
pub const FINALIZED_TRANSACTION_LOCATION_INDEX_DOMAIN: &[u8] = b"TRAI_TX_LOCATION_INDEX_V1";

/// The certified cut and work block selected for a transaction status.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FinalizedTransactionLocation {
    finalized_height: u64,
    finalized_cut_id: Hash384,
    state_root: Hash384,
    validator_set_id: Hash384,
    work_id: Hash384,
}

impl FinalizedTransactionLocation {
    pub const fn new(
        finalized_height: u64,
        finalized_cut_id: Hash384,
        state_root: Hash384,
        validator_set_id: Hash384,
        work_id: Hash384,
    ) -> Self {
        Self {
            finalized_height,
            finalized_cut_id,
            state_root,
            validator_set_id,
            work_id,
        }
    }

    pub const fn from_finalized_head(finalized: FinalizedHead, work_id: Hash384) -> Self {
        Self::new(
            finalized.height(),
            finalized.cut_id(),
            finalized.state_root(),
            finalized.validator_set_id(),
            work_id,
        )
    }

    pub const fn finalized_height(self) -> u64 {
        self.finalized_height
    }

    pub const fn finalized_cut_id(self) -> Hash384 {
        self.finalized_cut_id
    }

    pub const fn state_root(self) -> Hash384 {
        self.state_root
    }

    pub const fn validator_set_id(self) -> Hash384 {
        self.validator_set_id
    }

    pub const fn work_id(self) -> Hash384 {
        self.work_id
    }

    pub(crate) fn matches_head(self, head: DecodedFinalizedHeadRecord) -> bool {
        self.finalized_height == head.height()
            && self.finalized_cut_id == head.cut_id()
            && self.state_root == head.state_root()
            && self.validator_set_id == head.validator_set_id()
    }
}

/// The terminal result from deterministic transparent execution.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum FinalizedTransactionOutcome {
    Applied = 0,
    Conflict = 1,
    Expired = 2,
    NoEffect = 3,
}

impl FinalizedTransactionOutcome {
    fn from_receipt(receipt: CutStateReceipt) -> Self {
        match receipt {
            CutStateReceipt::Payment(receipt) => match receipt.outcome() {
                PaymentOutcome::Applied(_) => Self::Applied,
                PaymentOutcome::NoEffect(PaymentNoEffect::DuplicateCanonical)
                | PaymentOutcome::NoEffect(PaymentNoEffect::InputUnavailable) => Self::Conflict,
                PaymentOutcome::NoEffect(PaymentNoEffect::OutsideValidityInterval) => Self::Expired,
            },
            CutStateReceipt::Stake(receipt) => match receipt.outcome() {
                StakeOutcome::Applied(_) => Self::Applied,
                StakeOutcome::NoEffect(StakeNoEffect::DuplicateCanonical)
                | StakeOutcome::NoEffect(StakeNoEffect::InputUnavailable) => Self::Conflict,
                StakeOutcome::NoEffect(
                    StakeNoEffect::OutsideValidityInterval | StakeNoEffect::EvidenceOutsideWindow,
                ) => Self::Expired,
                StakeOutcome::NoEffect(
                    StakeNoEffect::StateChanged | StakeNoEffect::EvidenceLimit,
                ) => Self::NoEffect,
            },
        }
    }

    pub(crate) const fn priority(self) -> u8 {
        match self {
            Self::Applied => 4,
            Self::Conflict => 3,
            Self::Expired => 2,
            Self::NoEffect => 1,
        }
    }

    fn from_byte(byte: u8) -> Result<Self, FinalizedTransactionRecordError> {
        match byte {
            0 => Ok(Self::Applied),
            1 => Ok(Self::Conflict),
            2 => Ok(Self::Expired),
            3 => Ok(Self::NoEffect),
            other => Err(FinalizedTransactionRecordError::Outcome(other)),
        }
    }
}

/// One durable, non-consensus result for a finalized transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FinalizedTransactionRecord {
    transaction_id: Hash384,
    location: FinalizedTransactionLocation,
    outcome: FinalizedTransactionOutcome,
    fee_atoms: u128,
}

impl FinalizedTransactionRecord {
    pub const fn new(
        transaction_id: Hash384,
        location: FinalizedTransactionLocation,
        outcome: FinalizedTransactionOutcome,
    ) -> Self {
        Self {
            transaction_id,
            location,
            outcome,
            fee_atoms: 0,
        }
    }

    /// The fee execution charged; only an applied transaction pays one.
    #[must_use]
    pub const fn with_fee(mut self, fee_atoms: u128) -> Self {
        self.fee_atoms = fee_atoms;
        self
    }

    /// Merges all receipts for a cut without depending on work arrival order.
    pub fn from_execution_receipts(
        finalized: FinalizedHead,
        receipts: &[TransparentWorkReceipt],
    ) -> Vec<Self> {
        let mut merged = BTreeMap::<Hash384, ReceiptChoice>::new();
        for work in receipts {
            for receipt in work.receipts() {
                let next = ReceiptChoice {
                    work_id: work.block_id(),
                    outcome: FinalizedTransactionOutcome::from_receipt(*receipt),
                    fee_atoms: receipt.effective_fee().map_or(0, |fee| fee.total_atoms()),
                };
                merged.entry(receipt.transaction_id()).or_insert(next);
            }
        }

        merged
            .into_iter()
            .map(|(transaction_id, choice)| {
                Self::new(
                    transaction_id,
                    FinalizedTransactionLocation::from_finalized_head(finalized, choice.work_id),
                    choice.outcome,
                )
                .with_fee(choice.fee_atoms)
            })
            .collect()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, FinalizedTransactionRecordError> {
        if bytes.len() != FINALIZED_TRANSACTION_LOCATION_BYTES {
            return Err(FinalizedTransactionRecordError::WrongLength);
        }
        let version = u16::from_be_bytes(
            bytes[0..2]
                .try_into()
                .expect("fixed transaction-location version"),
        );
        if version != FINALIZED_TRANSACTION_LOCATION_VERSION {
            return Err(FinalizedTransactionRecordError::UnsupportedVersion(version));
        }
        let outcome = FinalizedTransactionOutcome::from_byte(bytes[2])?;
        let transaction_id = Hash384(
            bytes[3..51]
                .try_into()
                .expect("fixed transaction-location transaction ID"),
        );
        let finalized_height = u64::from_be_bytes(
            bytes[51..59]
                .try_into()
                .expect("fixed transaction-location height"),
        );
        let finalized_cut_id = Hash384(
            bytes[59..107]
                .try_into()
                .expect("fixed transaction-location cut ID"),
        );
        let state_root = Hash384(
            bytes[107..155]
                .try_into()
                .expect("fixed transaction-location state root"),
        );
        let validator_set_id = Hash384(
            bytes[155..203]
                .try_into()
                .expect("fixed transaction-location validator set"),
        );
        let work_id = Hash384(
            bytes[203..251]
                .try_into()
                .expect("fixed transaction-location work ID"),
        );
        let fee_atoms = u128::from_be_bytes(
            bytes[251..267]
                .try_into()
                .expect("fixed transaction-location fee"),
        );
        Ok(Self::new(
            transaction_id,
            FinalizedTransactionLocation::new(
                finalized_height,
                finalized_cut_id,
                state_root,
                validator_set_id,
                work_id,
            ),
            outcome,
        )
        .with_fee(fee_atoms))
    }

    pub fn encode(self) -> [u8; FINALIZED_TRANSACTION_LOCATION_BYTES] {
        let mut bytes = [0_u8; FINALIZED_TRANSACTION_LOCATION_BYTES];
        bytes[0..2].copy_from_slice(&FINALIZED_TRANSACTION_LOCATION_VERSION.to_be_bytes());
        bytes[2] = self.outcome as u8;
        bytes[3..51].copy_from_slice(self.transaction_id.as_bytes());
        bytes[51..59].copy_from_slice(&self.location.finalized_height().to_be_bytes());
        bytes[59..107].copy_from_slice(self.location.finalized_cut_id().as_bytes());
        bytes[107..155].copy_from_slice(self.location.state_root().as_bytes());
        bytes[155..203].copy_from_slice(self.location.validator_set_id().as_bytes());
        bytes[203..251].copy_from_slice(self.location.work_id().as_bytes());
        bytes[251..267].copy_from_slice(&self.fee_atoms.to_be_bytes());
        bytes
    }

    pub fn index_value(self) -> Hash384 {
        let bytes = self.encode();
        sha384_domain_hash(FINALIZED_TRANSACTION_LOCATION_INDEX_DOMAIN, &[&bytes])
    }

    pub const fn transaction_id(self) -> Hash384 {
        self.transaction_id
    }

    pub const fn location(self) -> FinalizedTransactionLocation {
        self.location
    }

    pub const fn outcome(self) -> FinalizedTransactionOutcome {
        self.outcome
    }

    pub const fn fee_atoms(self) -> u128 {
        self.fee_atoms
    }
}

#[derive(Clone, Copy)]
struct ReceiptChoice {
    work_id: Hash384,
    outcome: FinalizedTransactionOutcome,
    fee_atoms: u128,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum FinalizedTransactionRecordError {
    #[error("finalized transaction-location record has an unsupported version {0}")]
    UnsupportedVersion(u16),
    #[error("finalized transaction-location record has the wrong length")]
    WrongLength,
    #[error("finalized transaction-location record has an unknown outcome {0}")]
    Outcome(u8),
}

#[cfg(test)]
#[path = "tests/finalized_transaction.rs"]
mod tests;
