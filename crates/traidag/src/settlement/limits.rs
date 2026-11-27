use crate::ConsensusProfile;
use crate::ordered_index::ORDERED_INDEX_MAX_PREFIX_ITEMS;
use tenrai_primitives::{Hash384, params::rule_set::RuleSetParameters, sha384_domain_hash};
use thiserror::Error;

pub const SETTLEMENT_LIMITS_DOMAIN: &[u8] = b"TRAI_SETTLEMENT_LIMITS_V1";
pub const SETTLEMENT_LIMITS_VERSION: u16 = 1;
pub const SETTLEMENT_RULES_VERSION: u16 = 3;
pub const MAX_OPEN_SETTLEMENT_ANCHORS: u64 = 256;
pub const MAX_ACTIVE_SLASH_FORFEITURES: u32 = 65_536;

/// Immutable settlement throughput bounds derived from the active profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SettlementLimits {
    max_open_anchors: u64,
    max_members_per_anchor: u32,
    max_payouts_per_cut: u32,
    max_ready_queue_entries: u32,
    rule_set: RuleSetParameters,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum SettlementLimitsError {
    #[error("settlement limits must be positive")]
    ZeroLimit,
    #[error("settlement open-anchor limit exceeds the fixed validation bound")]
    OpenAnchorLimit,
    #[error("settlement member, payout, or ready-queue limit exceeds the fixed index page bound")]
    IndexPageLimit,
    #[error("settlement payout capacity cannot drain one closed anchor")]
    PayoutCapacity,
    #[error("settlement ready queue cannot hold one closed anchor")]
    ReadyQueueCapacity,
    #[error("slash-forfeiture retention exceeds the authenticated capacity")]
    SlashForfeitureCapacity,
    #[error("slash-forfeiture retention arithmetic overflowed")]
    SlashForfeitureArithmetic,
}

impl SettlementLimits {
    pub fn new(
        max_open_anchors: u64,
        max_members_per_anchor: u32,
        max_payouts_per_cut: u32,
        max_ready_queue_entries: u32,
    ) -> Result<Self, SettlementLimitsError> {
        Self::new_with_rule_set(
            max_open_anchors,
            max_members_per_anchor,
            max_payouts_per_cut,
            max_ready_queue_entries,
            RuleSetParameters::v1(),
        )
    }

    pub fn new_with_rule_set(
        max_open_anchors: u64,
        max_members_per_anchor: u32,
        max_payouts_per_cut: u32,
        max_ready_queue_entries: u32,
        rule_set: RuleSetParameters,
    ) -> Result<Self, SettlementLimitsError> {
        let limits = Self {
            max_open_anchors,
            max_members_per_anchor,
            max_payouts_per_cut,
            max_ready_queue_entries,
            rule_set,
        };
        limits.validate()?;
        Ok(limits)
    }

    pub fn from_profile(profile: ConsensusProfile) -> Result<Self, SettlementLimitsError> {
        let members = profile.admission().registration_limits().blocks;
        let payouts = profile.execution_limits().max_blocks;
        let limits = Self::new_with_rule_set(
            profile.operating_work().registration_window_heights(),
            members,
            payouts,
            ready_queue_capacity(profile.queue_limits().max_entries, members, payouts)?,
            profile.rule_set_parameters(),
        )?;
        slash_forfeiture_retention_cuts_with_rules(
            profile.operating_work().accounting_interval_cuts(),
            profile.epoch_snapshot_limits().max_stake_positions(),
            profile
                .epoch_snapshot_limits()
                .max_positions_per_validator(),
            profile.rule_set_parameters(),
        )?;
        Ok(limits)
    }

    pub const fn max_open_anchors(self) -> u64 {
        self.max_open_anchors
    }

    pub const fn max_members_per_anchor(self) -> u32 {
        self.max_members_per_anchor
    }

    pub const fn max_payouts_per_cut(self) -> u32 {
        self.max_payouts_per_cut
    }

    pub const fn max_ready_queue_entries(self) -> u32 {
        self.max_ready_queue_entries
    }

    pub const fn max_active_slash_forfeitures(self) -> u32 {
        self.rule_set.max_active_slash_forfeitures()
    }

    pub fn id(self) -> Hash384 {
        self.id_with_rules(
            self.rule_set.settlement_rules_version(),
            self.rule_set.max_stake_payout_records(),
        )
    }

    fn id_with_rules(
        self,
        settlement_rules_version: u16,
        max_stake_payout_records: u32,
    ) -> Hash384 {
        sha384_domain_hash(
            SETTLEMENT_LIMITS_DOMAIN,
            &[
                &self.rule_set.settlement_limits_version().to_be_bytes(),
                &settlement_rules_version.to_be_bytes(),
                &max_stake_payout_records.to_be_bytes(),
                &self.max_open_anchors.to_be_bytes(),
                &self.max_members_per_anchor.to_be_bytes(),
                &self.max_payouts_per_cut.to_be_bytes(),
                &self.max_ready_queue_entries.to_be_bytes(),
                &self.rule_set.max_active_slash_forfeitures().to_be_bytes(),
            ],
        )
    }

    pub fn validate(self) -> Result<(), SettlementLimitsError> {
        if self.max_open_anchors == 0
            || self.max_members_per_anchor == 0
            || self.max_payouts_per_cut == 0
            || self.max_ready_queue_entries == 0
        {
            return Err(SettlementLimitsError::ZeroLimit);
        }
        if self.max_open_anchors > self.rule_set.max_open_settlement_anchors() {
            return Err(SettlementLimitsError::OpenAnchorLimit);
        }
        let page_limit = ORDERED_INDEX_MAX_PREFIX_ITEMS as u32;
        if self.max_members_per_anchor > page_limit || self.max_payouts_per_cut > page_limit {
            return Err(SettlementLimitsError::IndexPageLimit);
        }
        if self.max_payouts_per_cut < self.max_members_per_anchor {
            return Err(SettlementLimitsError::PayoutCapacity);
        }
        if self.max_ready_queue_entries < self.max_members_per_anchor {
            return Err(SettlementLimitsError::ReadyQueueCapacity);
        }
        Ok(())
    }
}

pub fn ready_queue_capacity(
    queue_entries: u32,
    members: u32,
    payouts: u32,
) -> Result<u32, SettlementLimitsError> {
    if members > payouts {
        return Err(SettlementLimitsError::PayoutCapacity);
    }
    queue_entries
        .checked_add(payouts)
        .ok_or(SettlementLimitsError::ReadyQueueCapacity)
}

/// Conservative cut bound for sequential payout prefixes that preserve validator groups.
pub(crate) fn stake_payout_drain_cuts(
    max_stake_positions: u32,
    max_positions_per_validator: u32,
    max_stake_payout_records: u32,
) -> Result<u64, SettlementLimitsError> {
    if max_stake_positions == 0
        || max_positions_per_validator == 0
        || max_positions_per_validator > max_stake_payout_records
    {
        return Err(SettlementLimitsError::PayoutCapacity);
    }

    // A nonfinal prefix leaves less than the next validator group available.
    let minimum_positions_per_cut =
        u64::from(max_stake_payout_records - max_positions_per_validator + 1);
    Ok(u64::from(max_stake_positions).div_ceil(minimum_positions_per_cut))
}

/// Covers one accounting interval, bounded payout drain, and a cut boundary.
pub fn slash_forfeiture_retention_cuts(
    accounting_interval_cuts: u64,
    max_stake_positions: u32,
    max_positions_per_validator: u32,
) -> Result<u64, SettlementLimitsError> {
    slash_forfeiture_retention_cuts_with_rules(
        accounting_interval_cuts,
        max_stake_positions,
        max_positions_per_validator,
        RuleSetParameters::v1(),
    )
}

pub fn slash_forfeiture_retention_cuts_with_rules(
    accounting_interval_cuts: u64,
    max_stake_positions: u32,
    max_positions_per_validator: u32,
    rule_set: RuleSetParameters,
) -> Result<u64, SettlementLimitsError> {
    if accounting_interval_cuts == 0 {
        return Err(SettlementLimitsError::SlashForfeitureCapacity);
    }
    let payout_cuts = stake_payout_drain_cuts(
        max_stake_positions,
        max_positions_per_validator,
        rule_set.max_stake_payout_records(),
    )?;
    let retention = accounting_interval_cuts
        .checked_add(payout_cuts)
        .and_then(|cuts| cuts.checked_add(rule_set.slash_forfeiture_retention_margin_cuts()))
        .ok_or(SettlementLimitsError::SlashForfeitureArithmetic)?;
    if retention > u64::from(rule_set.max_active_slash_forfeitures()) {
        return Err(SettlementLimitsError::SlashForfeitureCapacity);
    }
    Ok(retention)
}

#[cfg(test)]
#[path = "tests/limits.rs"]
mod tests;
