use super::distribution::{DistributionError, mul_div_floor};
use crate::{
    AttendanceError, CommitteeError, StakePositionKind, StakePositionRecord, ValidatorRecord,
};
use std::collections::{BTreeMap, BTreeSet};
use tenrai_primitives::{Hash384, SpendLock, params::rule_set::RuleSetParameters};
use thiserror::Error;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StakePositionShare {
    pub validator_id: Hash384,
    pub position_id: Hash384,
    pub reward_lock: SpendLock,
    pub principal_atoms: u128,
    pub atoms: u128,
    /// The source validator's rate, frozen with this accounting source.
    pub commission_bps: u16,
    /// The validator's own bond receives the aggregate delegated commission.
    pub is_self_bond: bool,
    commission_enabled: bool,
    total_weight: u128,
    validator_weight_before: u128,
    validator_weight: u128,
    position_weight_before: u128,
}

/// One source-frozen stake payout after its exit and slash checks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StakeShare {
    pub validator_id: Hash384,
    pub position_id: Hash384,
    pub reward_lock: SpendLock,
    pub atoms: u128,
    commission_bps: u16,
    is_self_bond: bool,
    commission_enabled: bool,
}

/// The QC-qualified validators entitled to one frozen stake-reward source.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StakeRewardEligibility {
    participation_epoch: u64,
    qualified_validator_ids: BTreeSet<Hash384>,
}

impl StakeRewardEligibility {
    pub fn from_qualified_members(
        participation_epoch: u64,
        qualified_validator_ids: impl IntoIterator<Item = Hash384>,
    ) -> Result<Self, StakePayoutError> {
        let mut qualified = BTreeSet::new();
        for validator_id in qualified_validator_ids {
            if validator_id == Hash384::ZERO {
                return Err(StakePayoutError::ZeroEligibleValidator);
            }
            if !qualified.insert(validator_id) {
                return Err(StakePayoutError::DuplicateEligibleValidator);
            }
        }
        Ok(Self {
            participation_epoch,
            qualified_validator_ids: qualified,
        })
    }

    pub const fn participation_epoch(&self) -> u64 {
        self.participation_epoch
    }

    fn allows(&self, validator: &ValidatorRecord) -> bool {
        validator.is_eligible()
            && validator.eligible_after_epoch() <= self.participation_epoch
            && self
                .qualified_validator_ids
                .contains(&validator.validator_id())
    }
}

impl StakePositionShare {
    /// Rebuilds this position's share at an earlier pool balance.
    pub fn atoms_at(self, pool_atoms: u128) -> Result<u128, StakePayoutError> {
        let validator_end = self
            .validator_weight_before
            .checked_add(self.validator_weight)
            .ok_or(DistributionError::WeightOverflow)?;
        let validator_share = cumulative_share(
            pool_atoms,
            self.validator_weight_before,
            validator_end,
            self.total_weight,
        )?;
        let position_end = self
            .position_weight_before
            .checked_add(self.principal_atoms)
            .ok_or(DistributionError::WeightOverflow)?;
        Ok(cumulative_share(
            validator_share,
            self.position_weight_before,
            position_end,
            self.validator_weight,
        )?)
    }

    pub fn at_pool_balance(self, pool_atoms: u128) -> Result<Self, StakePayoutError> {
        Ok(Self {
            atoms: self.atoms_at(pool_atoms)?,
            ..self
        })
    }

    pub const fn total_weight(self) -> u128 {
        self.total_weight
    }

    pub fn into_payout_share(self) -> StakeShare {
        StakeShare::new(
            self.validator_id,
            self.position_id,
            self.reward_lock,
            self.atoms,
            self.commission_bps,
            self.is_self_bond,
        )
    }
}

impl StakeShare {
    pub const fn new(
        validator_id: Hash384,
        position_id: Hash384,
        reward_lock: SpendLock,
        atoms: u128,
        commission_bps: u16,
        is_self_bond: bool,
    ) -> Self {
        Self {
            validator_id,
            position_id,
            reward_lock,
            atoms,
            commission_bps,
            is_self_bond,
            commission_enabled: true,
        }
    }

    pub(crate) fn suppress_commission(&mut self) {
        self.commission_enabled = false;
    }
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum StakePayoutError {
    #[error("a stake accounting source carries no eligible principal")]
    NoEligibleStake,
    #[error("a stake position names a validator the source state does not hold")]
    UnknownValidator,
    #[error("a stake reward allocation has inconsistent weights")]
    AllocationWeights,
    #[error("a stake reward checkpoint does not bind the accounting pool")]
    CheckpointPool,
    #[error("a stake payout position is absent from finalized state")]
    MissingCurrentPosition,
    #[error("a stake accounting source does not match finalized state")]
    SourceState,
    #[error("a stake attendance source does not match its finalized committee")]
    AttendanceSource,
    #[error("a stake attendance source has an invalid epoch schedule")]
    AttendanceSchedule,
    #[error("a stake reward eligibility set contains a zero validator identifier")]
    ZeroEligibleValidator,
    #[error("a stake reward eligibility set repeats a validator identifier")]
    DuplicateEligibleValidator,
    #[error("the stake source position count exceeds its consensus bound")]
    PositionCount,
    #[error("a stake reward source has an invalid validator commission")]
    CommissionRate,
    #[error("a stake reward source has an invalid self-bond position")]
    SelfBondPosition,
    #[error("a stake reward source is not grouped canonically by validator")]
    ValidatorGrouping,
    #[error("a validator stake group exceeds one payout step")]
    PayoutGroupTooLarge,
    #[error("stake commission arithmetic overflowed")]
    CommissionArithmetic,
    #[error("a stake reward checkpoint height is outside its accounting interval")]
    CheckpointHeight,
    #[error(transparent)]
    Attendance(#[from] AttendanceError),
    #[error(transparent)]
    Committee(#[from] CommitteeError),
    #[error(transparent)]
    Distribution(#[from] DistributionError),
}

/// Splits by validator, then by position; shares keep their cumulative bounds for exit checkpoints.
pub fn distribute_stake_rewards(
    amount: u128,
    eligibility: &StakeRewardEligibility,
    validators: &[ValidatorRecord],
    positions: &[StakePositionRecord],
) -> Result<Vec<StakePositionShare>, StakePayoutError> {
    distribute_stake_rewards_with_rules(
        amount,
        eligibility,
        validators,
        positions,
        RuleSetParameters::v1(),
    )
}

pub fn distribute_stake_rewards_with_rules(
    amount: u128,
    eligibility: &StakeRewardEligibility,
    validators: &[ValidatorRecord],
    positions: &[StakePositionRecord],
    rule_set: RuleSetParameters,
) -> Result<Vec<StakePositionShare>, StakePayoutError> {
    let eligible = eligible_validator_ids(eligibility, validators);
    let validator_records: BTreeMap<_, _> = validators
        .iter()
        .filter(|validator| eligible.contains(&validator.validator_id()))
        .map(|validator| (validator.validator_id(), validator))
        .collect();

    let mut by_validator: BTreeMap<Hash384, Vec<StakePositionRecord>> = BTreeMap::new();
    for position in positions {
        if !position.is_bonded_for_new_snapshot() || position.principal_atoms() == 0 {
            continue;
        }
        if !eligible.contains(&position.validator_id()) {
            continue;
        }
        by_validator
            .entry(position.validator_id())
            .or_default()
            .push(*position);
    }
    if by_validator.is_empty() {
        return Err(StakePayoutError::NoEligibleStake);
    }

    let validator_ids: Vec<_> = by_validator.keys().copied().collect();
    let validator_weights: Vec<u128> = validator_ids
        .iter()
        .map(|id| {
            by_validator[id].iter().try_fold(0_u128, |sum, position| {
                sum.checked_add(position.principal_atoms())
                    .ok_or(DistributionError::WeightOverflow)
            })
        })
        .collect::<Result<_, _>>()?;
    let total_weight = validator_weights.iter().try_fold(0_u128, |sum, weight| {
        sum.checked_add(*weight)
            .ok_or(DistributionError::WeightOverflow)
    })?;
    if total_weight == 0 {
        return Err(StakePayoutError::NoEligibleStake);
    }

    let mut shares = Vec::new();
    let mut validator_weight_before = 0_u128;
    for (index, validator_id) in validator_ids.into_iter().enumerate() {
        let validator = validator_records
            .get(&validator_id)
            .ok_or(StakePayoutError::UnknownValidator)?;
        let commission_bps = validator.commission_bps();
        if !rule_set.valid_validator_commission_bps(commission_bps) {
            return Err(StakePayoutError::CommissionRate);
        }
        let mut held = by_validator.remove(&validator_id).unwrap_or_default();
        held.sort_unstable_by_key(|position| position.position_id());
        let validator_weight = validator_weights[index];
        let mut position_weight_before = 0_u128;
        let mut self_bond_count = 0_u8;
        for position in held {
            let is_self_bond = position.position_id() == validator.self_bond_position_id();
            if is_self_bond != (position.kind() == StakePositionKind::SelfBond) {
                return Err(StakePayoutError::SelfBondPosition);
            }
            if is_self_bond {
                self_bond_count = self_bond_count
                    .checked_add(1)
                    .ok_or(StakePayoutError::SelfBondPosition)?;
            }
            let mut share = StakePositionShare {
                validator_id,
                position_id: position.position_id(),
                reward_lock: position.reward_lock(),
                principal_atoms: position.principal_atoms(),
                atoms: 0,
                commission_bps,
                is_self_bond,
                commission_enabled: true,
                total_weight,
                validator_weight_before,
                validator_weight,
                position_weight_before,
            };
            share = share.at_pool_balance(amount)?;
            shares.push(share);
            position_weight_before = position_weight_before
                .checked_add(position.principal_atoms())
                .ok_or(DistributionError::WeightOverflow)?;
        }
        if self_bond_count != 1 {
            return Err(StakePayoutError::SelfBondPosition);
        }
        if position_weight_before != validator_weight {
            return Err(StakePayoutError::AllocationWeights);
        }
        validator_weight_before = validator_weight_before
            .checked_add(validator_weight)
            .ok_or(DistributionError::WeightOverflow)?;
    }
    if validator_weight_before != total_weight {
        return Err(StakePayoutError::AllocationWeights);
    }
    Ok(shares)
}

/// Applies a source-frozen validator commission after exit checkpoints have fixed each gross share.
pub fn apply_delegator_commissions(
    shares: &mut [StakePositionShare],
) -> Result<(), StakePayoutError> {
    apply_delegator_commissions_with_rules(shares, RuleSetParameters::v1())
}

pub fn apply_delegator_commissions_with_rules(
    shares: &mut [StakePositionShare],
    rule_set: RuleSetParameters,
) -> Result<(), StakePayoutError> {
    apply_commissions(shares, rule_set)
}

pub(crate) fn apply_stake_share_commissions_with_rules(
    shares: &mut [StakeShare],
    rule_set: RuleSetParameters,
) -> Result<(), StakePayoutError> {
    apply_commissions(shares, rule_set)
}

trait CommissionShare {
    fn validator_id(&self) -> Hash384;
    fn position_id(&self) -> Hash384;
    fn commission_bps(&self) -> u16;
    fn is_self_bond(&self) -> bool;
    fn commission_enabled(&self) -> bool;
    fn atoms(&self) -> u128;
    fn set_atoms(&mut self, atoms: u128);
}

impl CommissionShare for StakePositionShare {
    fn validator_id(&self) -> Hash384 {
        self.validator_id
    }

    fn position_id(&self) -> Hash384 {
        self.position_id
    }

    fn commission_bps(&self) -> u16 {
        self.commission_bps
    }

    fn is_self_bond(&self) -> bool {
        self.is_self_bond
    }

    fn commission_enabled(&self) -> bool {
        self.commission_enabled
    }

    fn atoms(&self) -> u128 {
        self.atoms
    }

    fn set_atoms(&mut self, atoms: u128) {
        self.atoms = atoms;
    }
}

impl CommissionShare for StakeShare {
    fn validator_id(&self) -> Hash384 {
        self.validator_id
    }

    fn position_id(&self) -> Hash384 {
        self.position_id
    }

    fn commission_bps(&self) -> u16 {
        self.commission_bps
    }

    fn is_self_bond(&self) -> bool {
        self.is_self_bond
    }

    fn commission_enabled(&self) -> bool {
        self.commission_enabled
    }

    fn atoms(&self) -> u128 {
        self.atoms
    }

    fn set_atoms(&mut self, atoms: u128) {
        self.atoms = atoms;
    }
}

fn apply_commissions<T: CommissionShare>(
    shares: &mut [T],
    rule_set: RuleSetParameters,
) -> Result<(), StakePayoutError> {
    let mut group_start = 0;
    let mut seen = BTreeSet::new();

    while group_start < shares.len() {
        let validator_id = shares[group_start].validator_id();
        if !seen.insert(validator_id) {
            return Err(StakePayoutError::ValidatorGrouping);
        }
        let commission_bps = shares[group_start].commission_bps();
        let commission_enabled = shares[group_start].commission_enabled();
        if !rule_set.valid_validator_commission_bps(commission_bps) {
            return Err(StakePayoutError::CommissionRate);
        }

        let mut group_end = group_start + 1;
        while group_end < shares.len() && shares[group_end].validator_id() == validator_id {
            if shares[group_end].commission_bps() != commission_bps
                || shares[group_end].commission_enabled() != commission_enabled
            {
                return Err(StakePayoutError::ValidatorGrouping);
            }
            group_end += 1;
        }

        if group_end - group_start > rule_set.max_stake_payout_records() as usize {
            return Err(StakePayoutError::PayoutGroupTooLarge);
        }
        let mut self_index = None;
        for (index, share) in shares.iter().enumerate().take(group_end).skip(group_start) {
            if share.is_self_bond() && self_index.replace(index).is_some() {
                return Err(StakePayoutError::SelfBondPosition);
            }
        }
        let self_index = self_index.ok_or(StakePayoutError::SelfBondPosition)?;

        if !commission_enabled {
            group_start = group_end;
            continue;
        }

        let mut gross_atoms = 0_u128;
        let mut delegated = Vec::new();
        for (index, share) in shares.iter().enumerate().take(group_end).skip(group_start) {
            gross_atoms = gross_atoms
                .checked_add(share.atoms())
                .ok_or(StakePayoutError::CommissionArithmetic)?;
            if !share.is_self_bond() {
                delegated.push(index);
            }
        }

        // Position identifiers fix rounding independently of how a delegator split its stake.
        delegated.sort_unstable_by_key(|index| shares[*index].position_id());
        let delegated_atoms = delegated.iter().try_fold(0_u128, |total, index| {
            total
                .checked_add(shares[*index].atoms())
                .ok_or(StakePayoutError::CommissionArithmetic)
        })?;
        let commission_atoms = mul_div_floor(delegated_atoms, u128::from(commission_bps), 10_000)
            .ok_or(StakePayoutError::CommissionArithmetic)?;
        let mut delegated_before = 0_u128;
        let mut fee_before = 0_u128;
        let mut previous_position = None;
        for index in delegated {
            let position_id = shares[index].position_id();
            if previous_position == Some(position_id) {
                return Err(StakePayoutError::ValidatorGrouping);
            }
            previous_position = Some(position_id);
            let delegated_after = delegated_before
                .checked_add(shares[index].atoms())
                .ok_or(StakePayoutError::CommissionArithmetic)?;
            let fee_after = mul_div_floor(delegated_after, u128::from(commission_bps), 10_000)
                .ok_or(StakePayoutError::CommissionArithmetic)?;
            let fee = fee_after
                .checked_sub(fee_before)
                .ok_or(StakePayoutError::CommissionArithmetic)?;
            let atoms = shares[index]
                .atoms()
                .checked_sub(fee)
                .ok_or(StakePayoutError::CommissionArithmetic)?;
            shares[index].set_atoms(atoms);
            delegated_before = delegated_after;
            fee_before = fee_after;
        }
        if fee_before != commission_atoms {
            return Err(StakePayoutError::CommissionArithmetic);
        }
        let atoms = shares[self_index]
            .atoms()
            .checked_add(commission_atoms)
            .ok_or(StakePayoutError::CommissionArithmetic)?;
        shares[self_index].set_atoms(atoms);

        let net_atoms = shares[group_start..group_end]
            .iter()
            .try_fold(0_u128, |total, share| total.checked_add(share.atoms()))
            .ok_or(StakePayoutError::CommissionArithmetic)?;
        if net_atoms != gross_atoms {
            return Err(StakePayoutError::CommissionArithmetic);
        }
        group_start = group_end;
    }
    Ok(())
}

fn cumulative_share(
    amount: u128,
    previous_weight: u128,
    cumulative_weight: u128,
    total_weight: u128,
) -> Result<u128, DistributionError> {
    if total_weight == 0 || previous_weight > cumulative_weight || cumulative_weight > total_weight
    {
        return Err(DistributionError::ZeroWeight);
    }
    let upper = mul_div_floor(amount, cumulative_weight, total_weight)
        .ok_or(DistributionError::ShareOverflow)?;
    let lower = mul_div_floor(amount, previous_weight, total_weight)
        .ok_or(DistributionError::ShareOverflow)?;
    upper
        .checked_sub(lower)
        .ok_or(DistributionError::ShareOverflow)
}

pub fn eligible_weight(
    eligibility: &StakeRewardEligibility,
    validators: &[ValidatorRecord],
    positions: &[StakePositionRecord],
) -> Result<u128, StakePayoutError> {
    let eligible = eligible_validator_ids(eligibility, validators);
    let total = positions
        .iter()
        .filter(|position| {
            position.is_bonded_for_new_snapshot() && eligible.contains(&position.validator_id())
        })
        .try_fold(0_u128, |sum, position| {
            sum.checked_add(position.principal_atoms())
        })
        .ok_or(DistributionError::WeightOverflow)?;
    if total == 0 {
        return Err(StakePayoutError::NoEligibleStake);
    }
    Ok(total)
}

fn eligible_validator_ids(
    eligibility: &StakeRewardEligibility,
    validators: &[ValidatorRecord],
) -> BTreeSet<Hash384> {
    validators
        .iter()
        .filter(|validator| eligibility.allows(validator))
        .map(ValidatorRecord::validator_id)
        .collect()
}

#[cfg(test)]
#[path = "tests/payout.rs"]
mod tests;
