use crate::{ApiVersion, AtomAmount};
use serde::{Deserialize, Serialize};

/// Supply split by where the value currently sits.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoinSupply {
    pub api_version: ApiVersion,
    pub finalized_height: u64,
    pub max_supply: AtomAmount,
    pub total_supply: AtomAmount,
    pub circulating_supply: AtomAmount,
    pub bonded: AtomAmount,
    pub unbonding: AtomAmount,
    /// Value held in private notes, as one total: no note's amount.
    pub private_supply: AtomAmount,
    pub minted: AtomAmount,
    pub burned: AtomAmount,
    pub work_reserve: AtomAmount,
    pub stake_reserve: AtomAmount,
    pub unscheduled_emission: AtomAmount,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmissionSchedule {
    pub api_version: ApiVersion,
    pub finalized_height: u64,
    pub interval: u64,
    pub reduction_interval_cuts: u64,
    pub reduction_numerator: u64,
    pub reduction_denominator: u64,
    pub cut_subsidy: AtomAmount,
    pub cut_work_subsidy: AtomAmount,
    pub cut_stake_subsidy: AtomAmount,
    pub interval_subsidy: AtomAmount,
    pub cuts_until_reduction: u64,
    pub estimated_millis_until_reduction: u64,
    pub next_cut_subsidy: AtomAmount,
    pub next_interval_subsidy: AtomAmount,
}

/// Expected work reward for a given hash rate at current difficulty.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MiningEstimate {
    pub api_version: ApiVersion,
    pub finalized_height: u64,
    pub hashes_per_second: f64,
    pub network_hashes_per_second: f64,
    pub network_share: f64,
    pub expected_blocks_per_day: f64,
    pub work_subsidy_per_day: AtomAmount,
    pub expected_reward_per_day: AtomAmount,
}

/// Expected stake reward for a given bond at the current bonded total.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StakingEstimate {
    pub api_version: ApiVersion,
    pub finalized_height: u64,
    pub amount: AtomAmount,
    pub total_bonded: AtomAmount,
    pub stake_subsidy_per_day: AtomAmount,
    pub expected_reward_per_day: AtomAmount,
    pub annual_percentage_rate: f64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeePriority {
    Minimum,
    Normal,
    Priority,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeeSuggestion {
    pub priority: FeePriority,
    pub fee_per_mass: AtomAmount,
    pub mass_ahead: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeeEstimate {
    pub api_version: ApiVersion,
    pub finalized_height: u64,
    pub minimum_fee_per_mass: AtomAmount,
    pub max_transaction_mass: u64,
    pub pooled_mass: u64,
    pub suggestions: Vec<FeeSuggestion>,
}
