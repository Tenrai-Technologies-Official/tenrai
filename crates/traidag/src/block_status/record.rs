use crate::{CanonicalDecodeError, Decoder, Encoder, RegisteredWork, RewardLock, WorkHeader};
#[cfg(test)]
use tenrai_primitives::SPEND_LOCK_COMMITMENT_BYTES;
use tenrai_primitives::{Hash384, SPEND_LOCK_BYTES};
use thiserror::Error;

pub const BLOCK_STATUS_RECORD_VERSION: u16 = 1;
pub const BLOCK_STATUS_RECORD_BYTES: usize =
    2 + 48 + 1 + 8 + SPEND_LOCK_BYTES + 4 + 16 + 16 + 1 + 8;

const REGISTERED_FLAG: u8 = 1;
const EXECUTED_FLAG: u8 = 1 << 1;
const ANCHOR_CLOSED_FLAG: u8 = 1 << 2;
const LIFECYCLE_FLAGS: u8 = REGISTERED_FLAG | EXECUTED_FLAG | ANCHOR_CLOSED_FLAG;
const PAYMENT_QUEUED_FLAG: u8 = 1;
const PAID_FLAG: u8 = 1 << 1;
const PAYMENT_FLAGS: u8 = PAYMENT_QUEUED_FLAG | PAID_FLAG;

const VERSION_OFFSET: usize = 0;
const BLOCK_ID_OFFSET: usize = VERSION_OFFSET + 2;
const LIFECYCLE_FLAGS_OFFSET: usize = BLOCK_ID_OFFSET + 48;
const EXECUTION_HEIGHT_OFFSET: usize = LIFECYCLE_FLAGS_OFFSET + 1;
const REWARD_LOCK_OFFSET: usize = EXECUTION_HEIGHT_OFFSET + 8;
const CLOSED_BUCKET_INDEX_OFFSET: usize = REWARD_LOCK_OFFSET + SPEND_LOCK_BYTES;
const WORK_SUBSIDY_CLAIM_OFFSET: usize = CLOSED_BUCKET_INDEX_OFFSET + 4;
const WORK_FEE_CLAIM_OFFSET: usize = WORK_SUBSIDY_CLAIM_OFFSET + 16;
const PAYMENT_FLAGS_OFFSET: usize = WORK_FEE_CLAIM_OFFSET + 16;
const READINESS_HEIGHT_OFFSET: usize = PAYMENT_FLAGS_OFFSET + 1;

const _: () = assert!(READINESS_HEIGHT_OFFSET + 8 == BLOCK_STATUS_RECORD_BYTES);

/// Active lifecycle state for one registered work block.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlockStatusRecord {
    block_id: Hash384,
    lifecycle_flags: u8,
    execution_height: u64,
    reward_lock: RewardLock,
    closed_bucket_index: u32,
    work_subsidy_claim: u128,
    work_fee_claim: u128,
    payment_flags: u8,
    readiness_height: u64,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum BlockStatusRecordError {
    #[error("block status record has the wrong length")]
    WrongLength,
    #[error("block status record has an unsupported version")]
    UnsupportedVersion,
    #[error("block status record has an invalid reward lock")]
    RewardLock,
    #[error("registered work does not match its reward header")]
    RegistrationHeaderMismatch,
    #[error("block status record has unknown lifecycle flags")]
    LifecycleFlags,
    #[error("block status record has unknown payment flags")]
    PaymentFlags,
    #[error("block status record is missing its registration marker")]
    MissingRegistration,
    #[error("an unexecuted block has an execution height")]
    UnexecutedHeight,
    #[error("an executed block has height zero")]
    ZeroExecutionHeight,
    #[error("an unexecuted block has a work-fee claim")]
    UnexecutedFeeClaim,
    #[error("an open anchor has a closed-bucket index")]
    OpenBucketIndex,
    #[error("an open anchor has a work-subsidy claim")]
    OpenWorkSubsidyClaim,
    #[error("the work subsidy and fee claims overflow")]
    WorkClaimOverflow,
    #[error("an unqueued payment has a readiness height")]
    UnqueuedReadiness,
    #[error("a payment was queued before the block became ready")]
    QueueBeforeReady,
    #[error("a queued payment has height zero")]
    ZeroReadinessHeight,
    #[error("a payment readiness height precedes execution")]
    ReadinessBeforeExecution,
    #[error("a paid block was never queued for payment")]
    PaidWithoutQueue,
    #[error("block execution was already recorded")]
    AlreadyExecuted,
    #[error("the block's anchor bucket was already closed")]
    AlreadyClosed,
    #[error("the block payment is already queued")]
    AlreadyQueued,
    #[error("the block payment is already settled")]
    AlreadyPaid,
    #[error("the block has not executed")]
    NotExecuted,
    #[error("the block's anchor bucket is still open")]
    AnchorOpen,
    #[error("the block payment is not queued")]
    PaymentNotQueued,
    #[error(transparent)]
    Decode(#[from] CanonicalDecodeError),
}

impl BlockStatusRecord {
    /// Binds the reward destination from the admitted work header.
    pub(crate) fn registered(
        work: RegisteredWork,
        header: &WorkHeader,
    ) -> Result<Self, BlockStatusRecordError> {
        if header.block_id() != work.block_id() || header.work_ref() != work.work_ref() {
            return Err(BlockStatusRecordError::RegistrationHeaderMismatch);
        }
        Self::registered_for(work.block_id(), header.reward_lock())
    }

    fn registered_for(
        block_id: Hash384,
        reward_lock: RewardLock,
    ) -> Result<Self, BlockStatusRecordError> {
        let record = Self {
            block_id,
            lifecycle_flags: REGISTERED_FLAG,
            execution_height: 0,
            reward_lock,
            closed_bucket_index: 0,
            work_subsidy_claim: 0,
            work_fee_claim: 0,
            payment_flags: 0,
            readiness_height: 0,
        };
        record.validate()?;
        Ok(record)
    }

    #[cfg(test)]
    pub(crate) fn test_registered(marker: u8) -> Self {
        Self::registered_for(
            Hash384([marker; 48]),
            RewardLock::key_mldsa65([marker; SPEND_LOCK_COMMITMENT_BYTES]).unwrap(),
        )
        .unwrap()
    }

    #[cfg(test)]
    pub(crate) fn test_registered_with(block_id: Hash384, reward_lock: RewardLock) -> Self {
        Self::registered_for(block_id, reward_lock).unwrap()
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, BlockStatusRecordError> {
        let bytes: [u8; BLOCK_STATUS_RECORD_BYTES] = bytes
            .try_into()
            .map_err(|_| BlockStatusRecordError::WrongLength)?;
        let mut decoder = Decoder::new(&bytes);
        if decoder.u16()? != BLOCK_STATUS_RECORD_VERSION {
            return Err(BlockStatusRecordError::UnsupportedVersion);
        }
        let record = Self {
            block_id: decoder.hash384()?,
            lifecycle_flags: decoder.u8()?,
            execution_height: decoder.u64()?,
            reward_lock: RewardLock::from_bytes(decoder.fixed()?)
                .map_err(|_| BlockStatusRecordError::RewardLock)?,
            closed_bucket_index: decoder.u32()?,
            work_subsidy_claim: decoder.u128()?,
            work_fee_claim: decoder.u128()?,
            payment_flags: decoder.u8()?,
            readiness_height: decoder.u64()?,
        };
        decoder.ensure_finished()?;
        record.validate()?;
        Ok(record)
    }

    pub fn to_bytes(self) -> [u8; BLOCK_STATUS_RECORD_BYTES] {
        let mut encoder = Encoder::default();
        encoder.u16(BLOCK_STATUS_RECORD_VERSION);
        encoder.hash384(self.block_id);
        encoder.u8(self.lifecycle_flags);
        encoder.u64(self.execution_height);
        encoder.bytes(self.reward_lock.as_bytes());
        encoder.u32(self.closed_bucket_index);
        encoder.u128(self.work_subsidy_claim);
        encoder.u128(self.work_fee_claim);
        encoder.u8(self.payment_flags);
        encoder.u64(self.readiness_height);
        encoder
            .finish()
            .try_into()
            .expect("fixed block status record encoding length")
    }

    pub const fn block_id(self) -> Hash384 {
        self.block_id
    }

    pub const fn reward_lock(self) -> RewardLock {
        self.reward_lock
    }

    pub const fn is_registered(self) -> bool {
        self.lifecycle_flags & REGISTERED_FLAG != 0
    }

    pub const fn is_executed(self) -> bool {
        self.lifecycle_flags & EXECUTED_FLAG != 0
    }

    pub const fn execution_height(self) -> Option<u64> {
        if self.is_executed() {
            Some(self.execution_height)
        } else {
            None
        }
    }

    pub const fn is_anchor_closed(self) -> bool {
        self.lifecycle_flags & ANCHOR_CLOSED_FLAG != 0
    }

    pub const fn closed_bucket_index(self) -> Option<u32> {
        if self.is_anchor_closed() {
            Some(self.closed_bucket_index)
        } else {
            None
        }
    }

    pub const fn work_fee_claim(self) -> u128 {
        self.work_fee_claim
    }

    pub const fn work_subsidy_claim(self) -> u128 {
        self.work_subsidy_claim
    }

    pub fn total_work_claim(self) -> Result<u128, BlockStatusRecordError> {
        self.work_subsidy_claim
            .checked_add(self.work_fee_claim)
            .ok_or(BlockStatusRecordError::WorkClaimOverflow)
    }

    pub const fn is_payment_queued(self) -> bool {
        self.payment_flags & PAYMENT_QUEUED_FLAG != 0
    }

    pub const fn is_paid(self) -> bool {
        self.payment_flags & PAID_FLAG != 0
    }

    /// A ready claim has both prerequisites and has not settled.
    pub const fn is_ready(self) -> bool {
        self.is_executed() && self.is_anchor_closed() && !self.is_paid()
    }

    pub const fn readiness_height(self) -> Option<u64> {
        if self.is_payment_queued() {
            Some(self.readiness_height)
        } else {
            None
        }
    }

    pub fn mark_executed(
        self,
        execution_height: u64,
        work_fee_claim: u128,
    ) -> Result<Self, BlockStatusRecordError> {
        if self.is_executed() {
            return Err(BlockStatusRecordError::AlreadyExecuted);
        }
        if execution_height == 0 {
            return Err(BlockStatusRecordError::ZeroExecutionHeight);
        }
        let next = Self {
            lifecycle_flags: self.lifecycle_flags | EXECUTED_FLAG,
            execution_height,
            work_fee_claim,
            ..self
        };
        next.validate()?;
        Ok(next)
    }

    pub fn mark_anchor_closed(
        self,
        closed_bucket_index: u32,
        work_subsidy_claim: u128,
    ) -> Result<Self, BlockStatusRecordError> {
        if self.is_anchor_closed() {
            return Err(BlockStatusRecordError::AlreadyClosed);
        }
        let next = Self {
            lifecycle_flags: self.lifecycle_flags | ANCHOR_CLOSED_FLAG,
            closed_bucket_index,
            work_subsidy_claim,
            ..self
        };
        next.validate()?;
        Ok(next)
    }

    pub fn enqueue_payment(self, readiness_height: u64) -> Result<Self, BlockStatusRecordError> {
        if self.is_paid() {
            return Err(BlockStatusRecordError::AlreadyPaid);
        }
        if self.is_payment_queued() {
            return Err(BlockStatusRecordError::AlreadyQueued);
        }
        if !self.is_executed() {
            return Err(BlockStatusRecordError::NotExecuted);
        }
        if !self.is_anchor_closed() {
            return Err(BlockStatusRecordError::AnchorOpen);
        }
        if readiness_height == 0 {
            return Err(BlockStatusRecordError::ZeroReadinessHeight);
        }
        if readiness_height < self.execution_height {
            return Err(BlockStatusRecordError::ReadinessBeforeExecution);
        }
        let next = Self {
            payment_flags: self.payment_flags | PAYMENT_QUEUED_FLAG,
            readiness_height,
            ..self
        };
        next.validate()?;
        Ok(next)
    }

    pub fn mark_paid(self) -> Result<Self, BlockStatusRecordError> {
        if self.is_paid() {
            return Err(BlockStatusRecordError::AlreadyPaid);
        }
        if !self.is_payment_queued() {
            return Err(BlockStatusRecordError::PaymentNotQueued);
        }
        let next = Self {
            payment_flags: self.payment_flags | PAID_FLAG,
            ..self
        };
        next.validate()?;
        Ok(next)
    }

    pub fn validate(&self) -> Result<(), BlockStatusRecordError> {
        self.reward_lock
            .validate()
            .map_err(|_| BlockStatusRecordError::RewardLock)?;
        if self.lifecycle_flags & !LIFECYCLE_FLAGS != 0 {
            return Err(BlockStatusRecordError::LifecycleFlags);
        }
        if self.payment_flags & !PAYMENT_FLAGS != 0 {
            return Err(BlockStatusRecordError::PaymentFlags);
        }
        if !self.is_registered() {
            return Err(BlockStatusRecordError::MissingRegistration);
        }
        if self.is_executed() {
            if self.execution_height == 0 {
                return Err(BlockStatusRecordError::ZeroExecutionHeight);
            }
        } else {
            if self.execution_height != 0 {
                return Err(BlockStatusRecordError::UnexecutedHeight);
            }
            if self.work_fee_claim != 0 {
                return Err(BlockStatusRecordError::UnexecutedFeeClaim);
            }
        }
        if !self.is_anchor_closed() {
            if self.closed_bucket_index != 0 {
                return Err(BlockStatusRecordError::OpenBucketIndex);
            }
            if self.work_subsidy_claim != 0 {
                return Err(BlockStatusRecordError::OpenWorkSubsidyClaim);
            }
        }
        self.total_work_claim()?;
        if self.is_payment_queued() {
            if !self.is_executed() || !self.is_anchor_closed() {
                return Err(BlockStatusRecordError::QueueBeforeReady);
            }
            if self.readiness_height == 0 {
                return Err(BlockStatusRecordError::ZeroReadinessHeight);
            }
            if self.readiness_height < self.execution_height {
                return Err(BlockStatusRecordError::ReadinessBeforeExecution);
            }
        } else if self.readiness_height != 0 {
            return Err(BlockStatusRecordError::UnqueuedReadiness);
        }
        if self.is_paid() && !self.is_payment_queued() {
            return Err(BlockStatusRecordError::PaidWithoutQueue);
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "tests/record.rs"]
mod tests;
