mod distribution;
mod forfeiture;
mod layout;
mod limits;
mod memory;
mod payout;
mod pool;
mod receipt;
mod record;
mod state;
mod state_record;
mod types;
mod validation;
mod work_nodes;
pub use work_nodes::WorkIndexCache;
pub(crate) use work_nodes::work_index;

#[cfg(test)]
#[path = "tests/state.rs"]
mod state_tests;

pub use distribution::{DistributionError, cumulative_floor_split, mul_div_floor};
pub use forfeiture::{
    SLASH_FORFEITURE_RECORD_BYTES, SLASH_FORFEITURE_RECORD_VERSION, SlashForfeitureRecord,
    SlashForfeitureRecordError,
};
pub use layout::{
    READY_PAYMENT_KEY_BYTES, SETTLEMENT_ANCHOR_KEY_DOMAIN, SETTLEMENT_ANCHOR_MAP_DOMAIN,
    SETTLEMENT_MEMBER_INDEX_DOMAIN, SETTLEMENT_READY_INDEX_DOMAIN,
    SETTLEMENT_SLASH_FORFEITURE_EXPIRY_INDEX_DOMAIN, SETTLEMENT_SLASH_FORFEITURE_KEY_DOMAIN,
    SETTLEMENT_SLASH_FORFEITURE_MAP_DOMAIN, SETTLEMENT_STAKE_POOL_KEY_DOMAIN,
    SETTLEMENT_STAKE_POOL_MAP_DOMAIN, SETTLEMENT_STAKE_REWARD_DOMAIN,
    SETTLEMENT_WORK_BUDGET_DOMAIN, SLASH_FORFEITURE_EXPIRY_KEY_BYTES, anchor_map_key,
    ready_payment_key, slash_forfeiture_expiry_key, slash_forfeiture_key, stake_pool_map_key,
    stake_pool_map_value,
};
pub(crate) use limits::stake_payout_drain_cuts;
pub use limits::{
    MAX_ACTIVE_SLASH_FORFEITURES, MAX_OPEN_SETTLEMENT_ANCHORS, SETTLEMENT_LIMITS_DOMAIN,
    SETTLEMENT_LIMITS_VERSION, SETTLEMENT_RULES_VERSION, SettlementLimits, SettlementLimitsError,
    slash_forfeiture_retention_cuts, slash_forfeiture_retention_cuts_with_rules,
};
pub use memory::SettlementMemoryNodeStore;
pub(crate) use payout::apply_stake_share_commissions_with_rules;
pub use payout::{
    StakePayoutError, StakePositionShare, StakeRewardEligibility, StakeShare,
    apply_delegator_commissions, apply_delegator_commissions_with_rules, distribute_stake_rewards,
    distribute_stake_rewards_with_rules, eligible_weight,
};
pub use pool::{
    MAX_STAKE_PAYOUT_RECORDS, STAKE_POOL_RECORD_BYTES, STAKE_POOL_RECORD_VERSION,
    StakeAccountingPool, StakePoolError, StakePoolLifecycle,
};
pub use receipt::{
    EMPTY_PAID_WORK_RECEIPT_ROOT, PAID_WORK_RECEIPT_ACCUMULATOR_DOMAIN, PAID_WORK_RECEIPT_DOMAIN,
    PAID_WORK_RECEIPT_VERSION, PaidWorkReceipt, PaidWorkReceiptError, append_paid_work_receipt,
};
pub use record::{
    ANCHOR_SETTLEMENT_RECORD_BYTES, ANCHOR_SETTLEMENT_RECORD_DOMAIN,
    ANCHOR_SETTLEMENT_RECORD_VERSION, AnchorSettlementRecord, AnchorSettlementRecordError,
};
pub use state::{
    MAX_SLASH_FORFEITURE_RETIREMENTS_PER_CUT, SettlementError, SettlementNodeReader,
    SettlementState,
};
pub use state_record::{
    SETTLEMENT_STATE_DOMAIN, SETTLEMENT_STATE_RECORD_BYTES, SETTLEMENT_STATE_RECORD_VERSION,
    SettlementStateRecord, SettlementStateRecordError,
};
pub use types::{
    ClosedAnchorSettlement, ReadyPayment, ReadyPaymentBatch, SettlementUpdate,
    SlashForfeitureRetirement, WorkSubsidyClaim,
};
