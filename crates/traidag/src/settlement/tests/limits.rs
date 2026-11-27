use super::*;
use crate::settlement::pool::MAX_STAKE_PAYOUT_RECORDS;

#[test]
fn public_profiles_retain_for_one_interval_and_a_full_payout_drain() {
    assert_eq!(
        slash_forfeiture_retention_cuts(34_560, 65_536, 256),
        Ok(34_818)
    );
    assert_eq!(
        slash_forfeiture_retention_cuts(57_600, 65_536, 256),
        Ok(57_858)
    );
}

#[test]
fn grouped_payout_bound_does_not_assume_full_record_packing() {
    // Three validator groups of 333 do not fit two-at-a-time in a 512-record prefix.
    assert_eq!(stake_payout_drain_cuts(999, 333, 512), Ok(6));
}

#[test]
fn settlement_identity_binds_payout_rules_and_group_cap() {
    let limits = SettlementLimits::new(1, 1, 1, 1).unwrap();
    assert_ne!(
        limits.id(),
        limits.id_with_rules(SETTLEMENT_RULES_VERSION - 1, MAX_STAKE_PAYOUT_RECORDS)
    );
    assert_ne!(
        limits.id(),
        limits.id_with_rules(SETTLEMENT_RULES_VERSION, MAX_STAKE_PAYOUT_RECORDS - 1)
    );
}

#[test]
fn retention_rejects_unbounded_or_overflowing_profiles() {
    assert_eq!(
        slash_forfeiture_retention_cuts(0, 1, 1),
        Err(SettlementLimitsError::SlashForfeitureCapacity)
    );
    assert_eq!(
        slash_forfeiture_retention_cuts(u64::MAX, 1, 1),
        Err(SettlementLimitsError::SlashForfeitureArithmetic)
    );
    assert_eq!(
        slash_forfeiture_retention_cuts(u64::from(MAX_ACTIVE_SLASH_FORFEITURES), 1, 1),
        Err(SettlementLimitsError::SlashForfeitureCapacity)
    );
    assert_eq!(
        stake_payout_drain_cuts(1, MAX_STAKE_PAYOUT_RECORDS + 1, MAX_STAKE_PAYOUT_RECORDS),
        Err(SettlementLimitsError::PayoutCapacity)
    );
}
