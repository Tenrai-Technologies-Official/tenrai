use super::{DayAnchor, DayCalendar};
use tenrai_primitives::params::rule_set::RuleSetParameters;
use thiserror::Error;

/// Finalized-cut schedule for validator snapshots and key activation. An epoch is one day of the
/// chain's calendar, so every question about a height is answered for the rules of that height.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EpochRules {
    key_rotation_delay_epochs: u64,
    commission_change_delay_epochs: u64,
    validator_activation_delay_epochs: u64,
    days: DayCalendar,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum EpochRulesError {
    #[error("an epoch must contain at least one finalized cut")]
    ZeroEpochLength,
    #[error("an epoch must leave room to freeze its next committee")]
    EpochTooShort,
    #[error("validator key activation must be delayed by at least one epoch")]
    ZeroKeyRotationDelay,
    #[error("validator commission changes must be delayed by at least one epoch")]
    ZeroCommissionChangeDelay,
    #[error("validator activation must be delayed by at least one epoch")]
    ZeroValidatorActivationDelay,
    #[error("validator activation epoch overflowed")]
    ActivationEpochOverflow,
    #[error("the initial epoch requires its genesis committee")]
    SnapshotBootstrap,
    #[error("epoch snapshot source height overflowed")]
    SnapshotHeightOverflow,
}

/// Manifest limits for a complete epoch-state scan.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EpochSnapshotLimits {
    max_validator_records: u32,
    max_stake_positions: u32,
    max_nodes_per_map: u32,
    max_stake_releases_per_cut: u32,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum EpochSnapshotLimitsError {
    #[error("epoch snapshots require a positive validator-record limit")]
    ZeroValidatorLimit,
    #[error("epoch snapshots require a positive stake-position limit")]
    ZeroPositionLimit,
    #[error("epoch snapshots require a positive node limit")]
    ZeroNodeLimit,
    #[error("epoch snapshot node limit cannot be below either record limit")]
    NodeLimit,
    #[error("epoch snapshots need at least one stake position per validator")]
    PositionCapacity,
    #[error("the per-cut stake release budget must be positive")]
    ZeroReleaseBudget,
}

impl EpochRules {
    pub fn new(
        cuts_per_epoch: u64,
        key_rotation_delay_epochs: u64,
    ) -> Result<Self, EpochRulesError> {
        let rules = RuleSetParameters::v1();
        Self::new_with_activation_delays(
            cuts_per_epoch,
            key_rotation_delay_epochs,
            rules.commission_change_delay_epochs(),
            rules.validator_activation_delay_epochs(),
        )
    }

    pub fn new_with_activation_delays(
        cuts_per_epoch: u64,
        key_rotation_delay_epochs: u64,
        commission_change_delay_epochs: u64,
        validator_activation_delay_epochs: u64,
    ) -> Result<Self, EpochRulesError> {
        if cuts_per_epoch == 0 {
            return Err(EpochRulesError::ZeroEpochLength);
        }
        if cuts_per_epoch < 3 {
            return Err(EpochRulesError::EpochTooShort);
        }
        if key_rotation_delay_epochs == 0 {
            return Err(EpochRulesError::ZeroKeyRotationDelay);
        }
        if commission_change_delay_epochs == 0 {
            return Err(EpochRulesError::ZeroCommissionChangeDelay);
        }
        if validator_activation_delay_epochs == 0 {
            return Err(EpochRulesError::ZeroValidatorActivationDelay);
        }
        Ok(Self {
            key_rotation_delay_epochs,
            commission_change_delay_epochs,
            validator_activation_delay_epochs,
            days: DayCalendar::from_genesis(cuts_per_epoch),
        })
    }

    /// The same rules as one rule set of a schedule, counting epochs on the chain's calendar.
    pub(crate) const fn in_schedule(self, own: DayAnchor, all: &'static [DayAnchor]) -> Self {
        Self {
            days: DayCalendar::in_schedule(own, all),
            ..self
        }
    }

    pub fn tenrai_daily(cuts_per_day: u64) -> Result<Self, EpochRulesError> {
        let rules = RuleSetParameters::v1();
        Self::new_with_activation_delays(
            cuts_per_day,
            rules.key_rotation_delay_epochs(),
            rules.commission_change_delay_epochs(),
            rules.validator_activation_delay_epochs(),
        )
    }

    pub const fn days(self) -> DayCalendar {
        self.days
    }

    /// The length these rules give their own epochs. The epoch in progress when they take over
    /// keeps the length it began with.
    pub const fn cuts_per_epoch(self) -> u64 {
        self.days.own().cuts_per_day()
    }

    /// Where these rules' own epochs begin: epoch `first_epoch` at `first_height`.
    pub const fn first_height(self) -> u64 {
        self.days.own().first_height()
    }

    pub const fn first_epoch(self) -> u64 {
        self.days.own().first_day()
    }

    pub const fn key_rotation_delay_epochs(self) -> u64 {
        self.key_rotation_delay_epochs
    }

    pub const fn commission_change_delay_epochs(self) -> u64 {
        self.commission_change_delay_epochs
    }

    pub const fn validator_activation_delay_epochs(self) -> u64 {
        self.validator_activation_delay_epochs
    }

    pub fn epoch_at_finalized_height(self, finalized_height: u64) -> u64 {
        self.days.day_at(finalized_height)
    }

    /// Cuts since the epoch of `finalized_height` began.
    pub fn offset_in_epoch(self, finalized_height: u64) -> u64 {
        self.days.offset_in_day(finalized_height)
    }

    /// The genesis state has no predecessor transition to apply.
    pub fn is_epoch_activation_boundary(self, finalized_height: u64) -> bool {
        self.days.starts_day(finalized_height)
    }

    /// The first finalized height of `epoch`.
    pub fn epoch_start_height(self, epoch: u64) -> Result<u64, EpochRulesError> {
        self.days
            .day_start(epoch)
            .ok_or(EpochRulesError::SnapshotHeightOverflow)
    }

    /// How many cuts `epoch` has.
    pub fn epoch_length(self, epoch: u64) -> Result<u64, EpochRulesError> {
        self.days
            .day_length(epoch)
            .ok_or(EpochRulesError::SnapshotHeightOverflow)
    }

    pub fn rotation_activation_epoch(self, finalized_height: u64) -> Result<u64, EpochRulesError> {
        self.epoch_at_finalized_height(finalized_height)
            .checked_add(self.key_rotation_delay_epochs)
            .ok_or(EpochRulesError::ActivationEpochOverflow)
    }

    pub fn commission_activation_epoch(
        self,
        finalized_height: u64,
    ) -> Result<u64, EpochRulesError> {
        self.epoch_at_finalized_height(finalized_height)
            .checked_add(self.commission_change_delay_epochs)
            .ok_or(EpochRulesError::ActivationEpochOverflow)
    }

    pub fn validator_activation_epoch(self, finalized_height: u64) -> Result<u64, EpochRulesError> {
        self.epoch_at_finalized_height(finalized_height)
            .checked_add(self.validator_activation_delay_epochs)
            .ok_or(EpochRulesError::ActivationEpochOverflow)
    }

    /// Returns the finalized height from which epoch `epoch` is frozen.
    pub fn snapshot_source_height(self, epoch: u64) -> Result<u64, EpochRulesError> {
        if epoch == 0 {
            return Err(EpochRulesError::SnapshotBootstrap);
        }
        self.epoch_start_height(epoch)?
            .checked_sub(2)
            .ok_or(EpochRulesError::SnapshotHeightOverflow)
    }
}

impl EpochSnapshotLimits {
    pub fn new(
        max_validator_records: u32,
        max_stake_positions: u32,
        max_nodes_per_map: u32,
        max_stake_releases_per_cut: u32,
    ) -> Result<Self, EpochSnapshotLimitsError> {
        if max_stake_releases_per_cut == 0 {
            return Err(EpochSnapshotLimitsError::ZeroReleaseBudget);
        }
        if max_validator_records == 0 {
            return Err(EpochSnapshotLimitsError::ZeroValidatorLimit);
        }
        if max_stake_positions == 0 {
            return Err(EpochSnapshotLimitsError::ZeroPositionLimit);
        }
        if max_nodes_per_map == 0 {
            return Err(EpochSnapshotLimitsError::ZeroNodeLimit);
        }
        if max_nodes_per_map < max_validator_records || max_nodes_per_map < max_stake_positions {
            return Err(EpochSnapshotLimitsError::NodeLimit);
        }
        if max_stake_positions < max_validator_records {
            return Err(EpochSnapshotLimitsError::PositionCapacity);
        }
        Ok(Self {
            max_validator_records,
            max_stake_positions,
            max_nodes_per_map,
            max_stake_releases_per_cut,
        })
    }

    pub fn from_rule_set(rules: RuleSetParameters) -> Result<Self, EpochSnapshotLimitsError> {
        Self::new(
            rules.max_validator_records(),
            rules.max_stake_positions(),
            rules.max_epoch_state_nodes(),
            rules.max_stake_releases_per_cut(),
        )
    }

    pub const fn tenrai() -> Self {
        Self {
            max_validator_records: 256,
            max_stake_positions: 65_536,
            max_nodes_per_map: 262_146,
            max_stake_releases_per_cut: 256,
        }
    }

    pub const fn max_stake_releases_per_cut(self) -> u32 {
        self.max_stake_releases_per_cut
    }

    pub const fn max_validator_records(self) -> u32 {
        self.max_validator_records
    }

    pub const fn max_stake_positions(self) -> u32 {
        self.max_stake_positions
    }

    /// Every registered validator owns one self-bond position.
    pub const fn max_positions_per_validator(self) -> u32 {
        self.max_stake_positions / self.max_validator_records
    }

    pub const fn max_nodes_per_map(self) -> u32 {
        self.max_nodes_per_map
    }
}

#[cfg(test)]
#[path = "tests/epoch.rs"]
mod tests;
