use tenrai_primitives::params::{
    consensus::DAY_MILLIS,
    node::{DEFAULT_PRUNE_DAYS, MAX_PRUNE_DAYS, MIN_PRUNE_DAYS},
};
use thiserror::Error;

/// Local storage role selected at node startup.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RetentionMode {
    Archive,
    Pruned(PruningPolicy),
}

/// Body-history target in heights; live consensus obligations always win over it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PruningPolicy {
    days: u16,
    retained_cuts: u64,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum PruningPolicyError {
    #[error("pruning retention must be between {MIN_PRUNE_DAYS} and {MAX_PRUNE_DAYS} days")]
    DayRange,
    #[error("target cut cadence must be positive")]
    ZeroCadence,
    #[error("pruning horizon exceeds the protocol counter range")]
    Arithmetic,
}

impl RetentionMode {
    pub const fn archive() -> Self {
        Self::Archive
    }

    pub fn pruned(days: u16, target_cut_interval_millis: u32) -> Result<Self, PruningPolicyError> {
        Ok(Self::Pruned(PruningPolicy::new(
            days,
            target_cut_interval_millis,
        )?))
    }
}

impl PruningPolicy {
    pub fn default_for_cadence(
        target_cut_interval_millis: u32,
    ) -> Result<Self, PruningPolicyError> {
        Self::new(DEFAULT_PRUNE_DAYS, target_cut_interval_millis)
    }

    pub fn new(days: u16, target_cut_interval_millis: u32) -> Result<Self, PruningPolicyError> {
        if !(MIN_PRUNE_DAYS..=MAX_PRUNE_DAYS).contains(&days) {
            return Err(PruningPolicyError::DayRange);
        }
        let cadence = u64::from(target_cut_interval_millis);
        if cadence == 0 {
            return Err(PruningPolicyError::ZeroCadence);
        }
        let cuts_per_day = DAY_MILLIS
            .checked_add(cadence - 1)
            .ok_or(PruningPolicyError::Arithmetic)?
            / cadence;
        let retained_cuts = cuts_per_day
            .checked_mul(u64::from(days))
            .ok_or(PruningPolicyError::Arithmetic)?;
        Ok(Self {
            days,
            retained_cuts,
        })
    }

    pub const fn days(self) -> u16 {
        self.days
    }

    pub const fn retained_cuts(self) -> u64 {
        self.retained_cuts
    }

    /// Returns the earliest height in the local target horizon at `tip`.
    pub const fn target_floor(self, tip: u64) -> u64 {
        tip.saturating_sub(self.retained_cuts.saturating_sub(1))
    }
}

#[cfg(test)]
#[path = "tests/retention.rs"]
mod tests;
