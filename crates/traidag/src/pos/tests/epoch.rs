use super::*;
use tenrai_primitives::params::staking::MAX_VALIDATOR_RECORDS;

#[test]
fn rotation_activation_uses_finalized_height_only() {
    let rules = EpochRules::new(10, 2).unwrap();

    assert_eq!(rules.epoch_at_finalized_height(0), 0);
    assert_eq!(rules.epoch_at_finalized_height(9), 0);
    assert_eq!(rules.epoch_at_finalized_height(10), 1);
    assert!(!rules.is_epoch_activation_boundary(0));
    assert!(!rules.is_epoch_activation_boundary(9));
    assert!(rules.is_epoch_activation_boundary(10));
    assert_eq!(rules.rotation_activation_epoch(9), Ok(2));
    assert_eq!(rules.rotation_activation_epoch(10), Ok(3));
    assert_eq!(rules.commission_activation_epoch(9), Ok(14));
    assert_eq!(rules.commission_activation_epoch(10), Ok(15));
    assert_eq!(rules.validator_activation_epoch(9), Ok(2));
    assert_eq!(rules.validator_activation_epoch(10), Ok(3));
}

#[test]
fn zero_rules_and_epoch_overflow_fail_closed() {
    assert_eq!(EpochRules::new(0, 1), Err(EpochRulesError::ZeroEpochLength));
    assert_eq!(EpochRules::new(1, 1), Err(EpochRulesError::EpochTooShort));
    assert_eq!(
        EpochRules::new(3, 0),
        Err(EpochRulesError::ZeroKeyRotationDelay)
    );
    assert_eq!(
        EpochRules::new(3, u64::MAX)
            .unwrap()
            .rotation_activation_epoch(3),
        Err(EpochRulesError::ActivationEpochOverflow)
    );
    let rules = EpochRules::new(10, 2).unwrap();
    assert_eq!(
        rules.snapshot_source_height(0),
        Err(EpochRulesError::SnapshotBootstrap)
    );
    assert_eq!(rules.snapshot_source_height(1), Ok(8));
}

#[test]
fn snapshot_limits_have_a_single_profiled_bound() {
    assert_eq!(
        EpochSnapshotLimits::new(0, 1, 1, 1),
        Err(EpochSnapshotLimitsError::ZeroValidatorLimit)
    );
    assert_eq!(
        EpochSnapshotLimits::new(1, 0, 1, 1),
        Err(EpochSnapshotLimitsError::ZeroPositionLimit)
    );
    assert_eq!(
        EpochSnapshotLimits::new(1, 1, 0, 1),
        Err(EpochSnapshotLimitsError::ZeroNodeLimit)
    );
    assert_eq!(
        EpochSnapshotLimits::new(2, 3, 2, 1),
        Err(EpochSnapshotLimitsError::NodeLimit)
    );
    assert_eq!(
        EpochSnapshotLimits::new(2, 1, 2, 1),
        Err(EpochSnapshotLimitsError::PositionCapacity)
    );
    assert_eq!(
        EpochSnapshotLimits::tenrai().max_validator_records(),
        MAX_VALIDATOR_RECORDS
    );
    assert_eq!(
        EpochSnapshotLimits::tenrai().max_positions_per_validator(),
        256
    );
}

#[test]
fn tenrai_node_budget_covers_the_position_counter() {
    let limits = EpochSnapshotLimits::tenrai();
    assert_eq!(
        u64::from(limits.max_nodes_per_map()),
        4 * (u64::from(limits.max_stake_positions()) + 1) - 2
    );
}
