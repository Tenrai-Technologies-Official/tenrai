use super::live::fee_per_mass;
use tenrai_client_api::{AtomAmount, FeePriority, FeeSuggestion};

const SECONDS_PER_DAY: f64 = 86_400.0;
const DAYS_PER_YEAR: f64 = 365.0;
const MAX_HASHES_PER_SECOND: f64 = 1e30;

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct MiningOutlook {
    pub(crate) network_share: f64,
    pub(crate) expected_blocks_per_day: f64,
    pub(crate) expected_reward_per_day: u128,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct StakingOutlook {
    pub(crate) expected_reward_per_day: u128,
    pub(crate) annual_percentage_rate: f64,
}

pub(crate) fn valid_hash_rate(hashes_per_second: f64) -> bool {
    hashes_per_second.is_finite() && (0.0..=MAX_HASHES_PER_SECOND).contains(&hashes_per_second)
}

/// The share assumes the given rate joins the network rather than being part of it already.
/// Below the target block rate the difficulty does not rise, so blocks come at the miner's own pace.
pub(crate) fn mining(
    hashes_per_second: f64,
    network_hashes_per_second: f64,
    target_blocks_per_second: u32,
    expected_hashes_per_block: f64,
    work_subsidy_per_day: u128,
) -> MiningOutlook {
    let combined = network_hashes_per_second.max(0.0) + hashes_per_second;
    let share = if combined > 0.0 {
        hashes_per_second / combined
    } else {
        0.0
    };
    let at_target = share * f64::from(target_blocks_per_second) * SECONDS_PER_DAY;
    let at_difficulty = if expected_hashes_per_block > 0.0 {
        hashes_per_second / expected_hashes_per_block * SECONDS_PER_DAY
    } else {
        at_target
    };
    MiningOutlook {
        network_share: share,
        expected_blocks_per_day: at_target.min(at_difficulty),
        expected_reward_per_day: scale(work_subsidy_per_day, share),
    }
}

/// Stake subsidy is shared in proportion to bonded principal.
pub(crate) fn staking(
    amount: u128,
    total_bonded: u128,
    stake_subsidy_per_day: u128,
) -> StakingOutlook {
    let combined = total_bonded.saturating_add(amount);
    if amount == 0 || combined == 0 {
        return StakingOutlook {
            expected_reward_per_day: 0,
            annual_percentage_rate: 0.0,
        };
    }
    let share = amount as f64 / combined as f64;
    let reward = scale(stake_subsidy_per_day, share);
    StakingOutlook {
        expected_reward_per_day: reward,
        annual_percentage_rate: reward as f64 * DAYS_PER_YEAR / amount as f64 * 100.0,
    }
}

/// `entries` are (fee_atoms, mass) in template priority order.
pub(crate) fn fee_suggestions(
    entries: &[(u128, u64)],
    minimum_fee_per_mass: u128,
    mass_per_cut: u64,
) -> Vec<FeeSuggestion> {
    let normal = clearing_rate(entries, mass_per_cut, minimum_fee_per_mass);
    let priority = clearing_rate(entries, mass_per_cut / 4, minimum_fee_per_mass).max(normal);
    [
        (FeePriority::Minimum, minimum_fee_per_mass),
        (FeePriority::Normal, normal),
        (FeePriority::Priority, priority),
    ]
    .into_iter()
    .map(|(level, rate)| FeeSuggestion {
        priority: level,
        fee_per_mass: AtomAmount::new(rate),
        mass_ahead: mass_at_or_above(entries, rate),
    })
    .collect()
}

/// The rate that outbids everything beyond `capacity` mass of better-paying transactions.
fn clearing_rate(entries: &[(u128, u64)], capacity: u64, minimum: u128) -> u128 {
    let mut mass = 0_u64;
    for (fee, entry_mass) in entries {
        mass = mass.saturating_add(*entry_mass);
        if mass > capacity {
            return fee_per_mass(*fee, *entry_mass)
                .saturating_add(1)
                .max(minimum);
        }
    }
    minimum
}

fn mass_at_or_above(entries: &[(u128, u64)], rate: u128) -> u64 {
    entries
        .iter()
        .filter(|(fee, mass)| fee_per_mass(*fee, *mass) >= rate)
        .fold(0_u64, |total, (_, mass)| total.saturating_add(*mass))
}

fn scale(amount: u128, share: f64) -> u128 {
    if !(share.is_finite() && share > 0.0) {
        return 0;
    }
    (amount as f64 * share.min(1.0)) as u128
}
