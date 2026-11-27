use super::bootstrap::ChainStore;
use tenrai_client_api::{
    AtomAmount, FinalizedCut, Hash384Hex, RewardReference, StakePayoutReference,
};
use tenrai_traidag::{FinalizedHead, PaidStake, PaidWork};
use tenrai_traidag_storage::{CutReward, StakePayout};

pub use tenrai_client_api::{
    CutFinalizedEvent, EventCheckpoint, EventResyncReason, NODE_EVENT_PROTOCOL, NodeEvent,
    ResyncRequiredEvent,
};

pub const EVENT_PROTOCOL: &str = NODE_EVENT_PROTOCOL;

pub(crate) fn finalized_cut(head: FinalizedHead) -> FinalizedCut {
    FinalizedCut {
        height: head.height(),
        cut_id: Hash384Hex::new(head.cut_id()),
        state_root: Hash384Hex::new(head.state_root()),
        validator_set_id: Hash384Hex::new(head.validator_set_id()),
    }
}

pub(crate) fn checkpoint(head: FinalizedHead) -> EventCheckpoint {
    EventCheckpoint {
        api_version: tenrai_client_api::ApiVersion::V1,
        finalized: finalized_cut(head),
    }
}

/// The local commit time, the work this cut paid and the staking income, stored with the cut itself.
pub(crate) fn cut_summary(
    paid: &[PaidWork],
    stake_income: u128,
    paid_stake: &[PaidStake],
) -> tenrai_traidag_storage::CutSummaryRecord {
    let observed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
        });
    tenrai_traidag_storage::CutSummaryRecord::new(
        observed,
        paid.iter()
            .map(|paid| tenrai_traidag_storage::CutReward {
                block_id: paid.block_id,
                transaction_id: paid.outpoint.transaction_id,
                output_index: paid.outpoint.output_index,
                amount: paid.amount,
                fee_claim: paid.fee_claim,
                subsidy_claim: paid.subsidy_claim,
                execution_height: paid.execution_height,
                payable_from_height: paid.payable_from_height,
            })
            .collect(),
        stake_income,
        paid_stake
            .iter()
            .map(|paid| tenrai_traidag_storage::StakePayout {
                position_id: paid.position_id,
                transaction_id: paid.outpoint.transaction_id,
                output_index: paid.outpoint.output_index,
                amount: paid.amount,
            })
            .collect(),
    )
}

pub(crate) fn reward_reference(paid: &PaidWork) -> RewardReference {
    RewardReference {
        block_id: Hash384Hex::new(paid.block_id),
        transaction_id: Hash384Hex::new(paid.outpoint.transaction_id),
        output_index: paid.outpoint.output_index,
        amount: AtomAmount::new(paid.amount),
    }
}

pub(crate) fn stake_payout_reference(paid: &PaidStake) -> StakePayoutReference {
    StakePayoutReference {
        position_id: Hash384Hex::new(paid.position_id),
        transaction_id: Hash384Hex::new(paid.outpoint.transaction_id),
        output_index: paid.outpoint.output_index,
        amount: AtomAmount::new(paid.amount),
    }
}

pub(crate) fn stored_stake_payout(payout: &StakePayout) -> StakePayoutReference {
    StakePayoutReference {
        position_id: Hash384Hex::new(payout.position_id),
        transaction_id: Hash384Hex::new(payout.transaction_id),
        output_index: payout.output_index,
        amount: AtomAmount::new(payout.amount),
    }
}

pub(crate) fn stored_reward(reward: &CutReward) -> RewardReference {
    RewardReference {
        block_id: Hash384Hex::new(reward.block_id),
        transaction_id: Hash384Hex::new(reward.transaction_id),
        output_index: reward.output_index,
        amount: AtomAmount::new(reward.amount),
    }
}

pub(crate) fn stored_event(chain: &ChainStore, height: u64) -> Option<CutFinalizedEvent> {
    let store = chain.store();
    let cut = store
        .historical_cut(chain.genesis(), chain.rules(), height)
        .ok()??;
    let executed = store
        .executed_work_at(height)
        .ok()?
        .map_or(0, |work| work.len());
    let summary = store.cut_summary(height).ok()??;
    Some(CutFinalizedEvent {
        api_version: tenrai_client_api::ApiVersion::V1,
        cut: finalized_cut(FinalizedHead::from_candidate(cut.candidate)),
        registered_work: u32::try_from(cut.registrations.len()).unwrap_or(u32::MAX),
        executed_work: u32::try_from(executed).unwrap_or(u32::MAX),
        rewards: summary.rewards().iter().map(stored_reward).collect(),
        stake_rewards: Some(AtomAmount::new(summary.stake_rewards())),
        stake_payouts: summary
            .stake_payouts()
            .iter()
            .map(stored_stake_payout)
            .collect(),
    })
}

#[cfg(test)]
#[path = "tests/events.rs"]
mod tests;
