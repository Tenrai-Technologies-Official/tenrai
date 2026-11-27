use crate::{OutPoint, RewardLock};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use thiserror::Error;

pub const PAID_WORK_RECEIPT_VERSION: u16 = 1;
pub const PAID_WORK_RECEIPT_DOMAIN: &[u8] = b"TRAI_PAID_WORK_RECEIPT_V1";
pub const PAID_WORK_RECEIPT_ACCUMULATOR_DOMAIN: &[u8] = b"TRAI_PAID_WORK_RECEIPT_ACCUMULATOR_V1";
pub const EMPTY_PAID_WORK_RECEIPT_ROOT: Hash384 = Hash384::ZERO;

/// One work-reward settlement committed by a finalized cut.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PaidWorkReceipt {
    settlement_height: u64,
    execution_height: u64,
    readiness_height: u64,
    block_id: Hash384,
    outpoint: OutPoint,
    amount: u128,
    fee_claim: u128,
    subsidy_claim: u128,
    reward_lock: RewardLock,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum PaidWorkReceiptError {
    #[error("a paid work receipt has height zero")]
    ZeroHeight,
    #[error("paid work receipt heights are out of order")]
    HeightOrder,
    #[error("a paid work receipt has an empty block identifier")]
    ZeroBlockId,
    #[error("a paid work receipt has an invalid reward lock")]
    RewardLock,
    #[error("a paid work receipt has an invalid deterministic outpoint")]
    Outpoint,
    #[error("a paid work receipt amount does not match its fee and subsidy claims")]
    ClaimMismatch,
    #[error("a paid work receipt identifier is empty")]
    ZeroReceiptId,
    #[error("paid work receipt count overflowed")]
    CountOverflow,
}

impl PaidWorkReceipt {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        chain_id: Hash384,
        settlement_height: u64,
        execution_height: u64,
        readiness_height: u64,
        block_id: Hash384,
        outpoint: OutPoint,
        amount: u128,
        fee_claim: u128,
        subsidy_claim: u128,
        reward_lock: RewardLock,
    ) -> Result<Self, PaidWorkReceiptError> {
        let receipt = Self {
            settlement_height,
            execution_height,
            readiness_height,
            block_id,
            outpoint,
            amount,
            fee_claim,
            subsidy_claim,
            reward_lock,
        };
        receipt.validate(chain_id)?;
        Ok(receipt)
    }

    pub const fn settlement_height(self) -> u64 {
        self.settlement_height
    }

    pub const fn execution_height(self) -> u64 {
        self.execution_height
    }

    pub const fn readiness_height(self) -> u64 {
        self.readiness_height
    }

    pub const fn block_id(self) -> Hash384 {
        self.block_id
    }

    pub const fn outpoint(self) -> OutPoint {
        self.outpoint
    }

    pub const fn amount(self) -> u128 {
        self.amount
    }

    pub const fn fee_claim(self) -> u128 {
        self.fee_claim
    }

    pub const fn subsidy_claim(self) -> u128 {
        self.subsidy_claim
    }

    pub const fn reward_lock(self) -> RewardLock {
        self.reward_lock
    }

    /// The receipt identifier binds the payout fields to its chain.
    pub fn id(self, chain_id: Hash384) -> Hash384 {
        sha384_domain_hash(
            PAID_WORK_RECEIPT_DOMAIN,
            &[
                &PAID_WORK_RECEIPT_VERSION.to_be_bytes(),
                chain_id.as_bytes(),
                &self.settlement_height.to_be_bytes(),
                &self.execution_height.to_be_bytes(),
                &self.readiness_height.to_be_bytes(),
                self.block_id.as_bytes(),
                self.outpoint.transaction_id.as_bytes(),
                &self.outpoint.output_index.to_be_bytes(),
                &self.amount.to_be_bytes(),
                &self.fee_claim.to_be_bytes(),
                &self.subsidy_claim.to_be_bytes(),
                self.reward_lock.as_bytes(),
            ],
        )
    }

    pub fn validate(self, chain_id: Hash384) -> Result<(), PaidWorkReceiptError> {
        if self.settlement_height == 0 || self.execution_height == 0 || self.readiness_height == 0 {
            return Err(PaidWorkReceiptError::ZeroHeight);
        }
        if self.execution_height > self.readiness_height
            || self.readiness_height > self.settlement_height
        {
            return Err(PaidWorkReceiptError::HeightOrder);
        }
        if self.block_id == Hash384::ZERO {
            return Err(PaidWorkReceiptError::ZeroBlockId);
        }
        self.reward_lock
            .validate()
            .map_err(|_| PaidWorkReceiptError::RewardLock)?;
        if self.outpoint != crate::work_reward_outpoint(chain_id, self.block_id) {
            return Err(PaidWorkReceiptError::Outpoint);
        }
        if self
            .fee_claim
            .checked_add(self.subsidy_claim)
            .filter(|total| *total == self.amount)
            .is_none()
        {
            return Err(PaidWorkReceiptError::ClaimMismatch);
        }
        Ok(())
    }
}

/// Appends a canonical receipt to the compact, authenticated receipt history.
pub fn append_paid_work_receipt(
    previous_root: Hash384,
    previous_count: u64,
    receipt: PaidWorkReceipt,
    chain_id: Hash384,
) -> Result<(Hash384, u64), PaidWorkReceiptError> {
    receipt.validate(chain_id)?;
    append_paid_work_receipt_id(previous_root, previous_count, receipt.id(chain_id))
}

pub(crate) fn append_paid_work_receipt_id(
    previous_root: Hash384,
    previous_count: u64,
    receipt_id: Hash384,
) -> Result<(Hash384, u64), PaidWorkReceiptError> {
    if receipt_id == Hash384::ZERO {
        return Err(PaidWorkReceiptError::ZeroReceiptId);
    }
    let count = previous_count
        .checked_add(1)
        .ok_or(PaidWorkReceiptError::CountOverflow)?;
    let root = sha384_domain_hash(
        PAID_WORK_RECEIPT_ACCUMULATOR_DOMAIN,
        &[
            previous_root.as_bytes(),
            &count.to_be_bytes(),
            receipt_id.as_bytes(),
        ],
    );
    Ok((root, count))
}

#[cfg(test)]
#[path = "tests/receipt.rs"]
mod tests;
