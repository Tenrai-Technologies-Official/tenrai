use super::{TraiDagStore, schema};
use crate::StoreError;
use rocksdb::WriteBatch;
use std::{collections::BTreeSet, mem::size_of};
use tenrai_primitives::Hash384;
use thiserror::Error;

pub const CUT_SUMMARY_VERSION: u16 = 1;
const HEADER_BYTES: usize = 14;
const WORK_REWARD_BYTES: usize = 164;
const STAKE_PAYOUT_BYTES: usize = 116;
const STAKE_HEADER_BYTES: usize = 20;
const WORK_REWARD_INDEX_PREFIX: &[u8] = b"work-reward/";
pub(crate) const WORK_REWARD_INDEX_KEY_BYTES: usize =
    WORK_REWARD_INDEX_PREFIX.len() + size_of::<Hash384>();
pub(crate) const WORK_REWARD_INDEX_VALUE_BYTES: usize = size_of::<u64>();

/// Local commit time, paid work rewards, the staking pool's income and the stake payouts of a cut.
/// Not consensus data.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CutSummaryRecord {
    finalized_at_millis: u64,
    rewards: Vec<CutReward>,
    stake_rewards: u128,
    stake_payouts: Vec<StakePayout>,
}

/// One position's share of a closed staking pool, paid in this cut.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StakePayout {
    pub position_id: Hash384,
    pub transaction_id: Hash384,
    pub output_index: u32,
    pub amount: u128,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CutReward {
    pub block_id: Hash384,
    pub transaction_id: Hash384,
    pub output_index: u32,
    pub amount: u128,
    pub fee_claim: u128,
    pub subsidy_claim: u128,
    pub execution_height: u64,
    pub payable_from_height: u64,
}

/// One paid work reward located through its finalized cut summary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StoredWorkReward {
    settlement_height: u64,
    reward: CutReward,
}

impl StoredWorkReward {
    pub const fn settlement_height(self) -> u64 {
        self.settlement_height
    }

    pub const fn reward(self) -> CutReward {
        self.reward
    }
}

#[derive(Debug, Error)]
pub enum CutSummaryError {
    #[error("cut summary record has an unsupported version {0}")]
    UnsupportedVersion(u16),
    #[error("cut summary record is malformed")]
    Malformed,
    #[error("cut summary reward entries are invalid")]
    Reward,
    #[error("cut summary repeats a work reward block")]
    DuplicateReward,
    #[error("stored work-reward index is malformed")]
    RewardIndexMalformed,
    #[error("stored work-reward index has no matching cut summary")]
    RewardIndexSummaryMissing,
    #[error("stored work-reward index does not match its cut summary")]
    RewardIndexMismatch,
    #[error("stored work-reward index conflicts with a different settlement")]
    RewardIndexConflict,
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl CutSummaryRecord {
    pub fn new(
        finalized_at_millis: u64,
        rewards: Vec<CutReward>,
        stake_rewards: u128,
        stake_payouts: Vec<StakePayout>,
    ) -> Self {
        Self {
            finalized_at_millis,
            rewards,
            stake_rewards,
            stake_payouts,
        }
    }

    pub const fn finalized_at_millis(&self) -> u64 {
        self.finalized_at_millis
    }

    pub fn rewards(&self) -> &[CutReward] {
        &self.rewards
    }

    pub const fn stake_rewards(&self) -> u128 {
        self.stake_rewards
    }

    pub fn stake_payouts(&self) -> &[StakePayout] {
        &self.stake_payouts
    }

    pub fn reward(&self, block_id: Hash384) -> Option<CutReward> {
        self.rewards
            .iter()
            .copied()
            .find(|reward| reward.block_id == block_id)
    }

    /// Exact byte count of the serialized record.
    pub fn encoded_len(&self) -> usize {
        HEADER_BYTES
            + self.rewards.len() * WORK_REWARD_BYTES
            + STAKE_HEADER_BYTES
            + self.stake_payouts.len() * STAKE_PAYOUT_BYTES
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(self.encoded_len());
        bytes.extend_from_slice(&CUT_SUMMARY_VERSION.to_be_bytes());
        bytes.extend_from_slice(&self.finalized_at_millis.to_be_bytes());
        let count = u32::try_from(self.rewards.len()).expect("a cut pays fewer than 2^32 rewards");
        bytes.extend_from_slice(&count.to_be_bytes());
        for reward in &self.rewards {
            bytes.extend_from_slice(reward.block_id.as_bytes());
            bytes.extend_from_slice(reward.transaction_id.as_bytes());
            bytes.extend_from_slice(&reward.output_index.to_be_bytes());
            bytes.extend_from_slice(&reward.amount.to_be_bytes());
            bytes.extend_from_slice(&reward.fee_claim.to_be_bytes());
            bytes.extend_from_slice(&reward.subsidy_claim.to_be_bytes());
            bytes.extend_from_slice(&reward.execution_height.to_be_bytes());
            bytes.extend_from_slice(&reward.payable_from_height.to_be_bytes());
        }
        bytes.extend_from_slice(&self.stake_rewards.to_be_bytes());
        let count =
            u32::try_from(self.stake_payouts.len()).expect("a cut pays fewer than 2^32 positions");
        bytes.extend_from_slice(&count.to_be_bytes());
        for payout in &self.stake_payouts {
            bytes.extend_from_slice(payout.position_id.as_bytes());
            bytes.extend_from_slice(payout.transaction_id.as_bytes());
            bytes.extend_from_slice(&payout.output_index.to_be_bytes());
            bytes.extend_from_slice(&payout.amount.to_be_bytes());
        }
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CutSummaryError> {
        let header = bytes
            .get(..HEADER_BYTES)
            .ok_or(CutSummaryError::Malformed)?;
        let version = u16::from_be_bytes([header[0], header[1]]);
        if version != CUT_SUMMARY_VERSION {
            return Err(CutSummaryError::UnsupportedVersion(version));
        }
        let finalized_at_millis = u64::from_be_bytes(header[2..10].try_into().expect("8 bytes"));
        let count = u32::from_be_bytes(header[10..14].try_into().expect("4 bytes")) as usize;
        let rewards_bytes = count
            .checked_mul(WORK_REWARD_BYTES)
            .ok_or(CutSummaryError::Malformed)?;
        let (body, stake) = bytes[HEADER_BYTES..]
            .split_at_checked(rewards_bytes)
            .ok_or(CutSummaryError::Malformed)?;
        let (stake_header, payouts) = stake
            .split_at_checked(STAKE_HEADER_BYTES)
            .ok_or(CutSummaryError::Malformed)?;
        let payout_count =
            u32::from_be_bytes(stake_header[16..20].try_into().expect("4 bytes")) as usize;
        if Some(payouts.len()) != payout_count.checked_mul(STAKE_PAYOUT_BYTES) {
            return Err(CutSummaryError::Malformed);
        }
        let stake_rewards = u128::from_be_bytes(stake_header[..16].try_into().expect("16 bytes"));
        let stake_payouts = payouts
            .as_chunks::<STAKE_PAYOUT_BYTES>()
            .0
            .iter()
            .map(|chunk| StakePayout {
                position_id: Hash384(chunk[..48].try_into().expect("48 bytes")),
                transaction_id: Hash384(chunk[48..96].try_into().expect("48 bytes")),
                output_index: u32::from_be_bytes(chunk[96..100].try_into().expect("4 bytes")),
                amount: u128::from_be_bytes(chunk[100..116].try_into().expect("16 bytes")),
            })
            .collect();
        let rewards = body
            .as_chunks::<WORK_REWARD_BYTES>()
            .0
            .iter()
            .map(|chunk| CutReward {
                block_id: Hash384(chunk[..48].try_into().expect("48 bytes")),
                transaction_id: Hash384(chunk[48..96].try_into().expect("48 bytes")),
                output_index: u32::from_be_bytes(chunk[96..100].try_into().expect("4 bytes")),
                amount: u128::from_be_bytes(chunk[100..116].try_into().expect("16 bytes")),
                fee_claim: u128::from_be_bytes(chunk[116..132].try_into().expect("16 bytes")),
                subsidy_claim: u128::from_be_bytes(chunk[132..148].try_into().expect("16 bytes")),
                execution_height: u64::from_be_bytes(chunk[148..156].try_into().expect("8 bytes")),
                payable_from_height: u64::from_be_bytes(
                    chunk[156..164].try_into().expect("8 bytes"),
                ),
            })
            .collect();
        let record = Self {
            finalized_at_millis,
            rewards,
            stake_rewards,
            stake_payouts,
        };
        record.validate()?;
        Ok(record)
    }

    fn validate(&self) -> Result<(), CutSummaryError> {
        let mut seen = BTreeSet::new();
        for reward in &self.rewards {
            if reward.block_id == Hash384::ZERO
                || reward.transaction_id == Hash384::ZERO
                || reward.execution_height == 0
                || reward.payable_from_height < reward.execution_height
                || reward
                    .fee_claim
                    .checked_add(reward.subsidy_claim)
                    .filter(|total| *total == reward.amount)
                    .is_none()
            {
                return Err(CutSummaryError::Reward);
            }
            if !seen.insert(reward.block_id) {
                return Err(CutSummaryError::DuplicateReward);
            }
        }
        Ok(())
    }
}

impl TraiDagStore {
    pub fn cut_summary(&self, height: u64) -> Result<Option<CutSummaryRecord>, CutSummaryError> {
        self.db
            .get_cf(&self.cf(schema::CF_CUT_SUMMARY)?, height.to_be_bytes())
            .map_err(StoreError::from)?
            .map(|bytes| CutSummaryRecord::decode(&bytes))
            .transpose()
    }

    pub fn paid_work_reward(
        &self,
        block_id: Hash384,
    ) -> Result<Option<StoredWorkReward>, CutSummaryError> {
        let index = self.cf(schema::CF_CUT_SUMMARY)?;
        let Some(bytes) = self
            .db
            .get_cf(&index, work_reward_index_key(block_id))
            .map_err(StoreError::from)?
        else {
            return Ok(None);
        };
        let index_bytes: &[u8] = bytes.as_ref();
        let height: [u8; WORK_REWARD_INDEX_VALUE_BYTES] = index_bytes
            .try_into()
            .map_err(|_| CutSummaryError::RewardIndexMalformed)?;
        let settlement_height = u64::from_be_bytes(height);
        let summary = self
            .cut_summary(settlement_height)?
            .ok_or(CutSummaryError::RewardIndexSummaryMissing)?;
        let reward = summary
            .reward(block_id)
            .ok_or(CutSummaryError::RewardIndexMismatch)?;
        Ok(Some(StoredWorkReward {
            settlement_height,
            reward,
        }))
    }

    pub(crate) fn stage_cut_summary(
        &self,
        batch: &mut WriteBatch,
        height: u64,
        summary: &CutSummaryRecord,
    ) -> Result<(), CutSummaryError> {
        summary.validate()?;
        let index = self.cf(schema::CF_CUT_SUMMARY)?;
        let height_bytes = height.to_be_bytes();
        for reward in summary.rewards() {
            let key = work_reward_index_key(reward.block_id);
            if self
                .db
                .get_cf(&index, &key)
                .map_err(StoreError::from)?
                .is_some()
            {
                return Err(CutSummaryError::RewardIndexConflict);
            }
            batch.put_cf(&index, key, height_bytes);
        }
        batch.put_cf(&index, height_bytes, summary.encode());
        Ok(())
    }
}

pub(super) fn work_reward_index_key(block_id: Hash384) -> Vec<u8> {
    let mut key = Vec::with_capacity(WORK_REWARD_INDEX_KEY_BYTES);
    key.extend_from_slice(WORK_REWARD_INDEX_PREFIX);
    key.extend_from_slice(block_id.as_bytes());
    key
}

#[cfg(test)]
#[path = "tests/history/cut_summary.rs"]
mod tests;
