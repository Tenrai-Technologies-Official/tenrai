use super::*;

#[test]
fn v1_literals_validate() {
    assert_eq!(RuleSetParameters::v1().validate(), Ok(()));
}

#[test]
fn v1_literals_match_the_original_primitives() {
    use crate::params::{economics, staking};

    let rules = RuleSetParameters::v1();
    assert_eq!(
        rules.minimum_self_bond_atoms(),
        staking::MIN_VALIDATOR_SELF_BOND_ATOMS
    );
    assert_eq!(
        rules.minimum_delegation_atoms(),
        staking::MIN_DELEGATION_ATOMS
    );
    assert_eq!(rules.unbonding_days(), staking::UNBONDING_DAYS);
    assert_eq!(
        rules.key_rotation_delay_epochs(),
        staking::KEY_ROTATION_DELAY_EPOCHS
    );
    assert_eq!(
        rules.commission_change_delay_epochs(),
        staking::COMMISSION_CHANGE_DELAY_EPOCHS
    );
    assert_eq!(
        rules.minimum_validator_commission_bps(),
        staking::MIN_VALIDATOR_COMMISSION_BPS
    );
    assert_eq!(
        rules.maximum_validator_commission_bps(),
        staking::MAX_VALIDATOR_COMMISSION_BPS
    );
    assert_eq!(
        rules.validator_commission_step_bps(),
        staking::VALIDATOR_COMMISSION_STEP_BPS
    );
    assert_eq!(
        rules.delegator_equivocation_slash_bps(),
        staking::DELEGATOR_EQUIVOCATION_SLASH_BPS
    );
    assert_eq!(
        rules.max_validator_records(),
        staking::MAX_VALIDATOR_RECORDS
    );
    assert_eq!(rules.max_stake_positions(), staking::MAX_STAKE_POSITIONS);
    assert_eq!(
        rules.max_epoch_state_nodes(),
        staking::MAX_EPOCH_STATE_NODES
    );
    assert_eq!(
        rules.max_stake_releases_per_cut(),
        staking::MAX_STAKE_RELEASES_PER_CUT
    );
    assert_eq!(rules.total_supply_atoms(), economics::TOTAL_SUPPLY_ATOMS);
    assert_eq!(
        rules.developer_allocation_atoms(),
        economics::DEVELOPER_ALLOCATION_ATOMS
    );
    assert_eq!(
        rules.emission_budget_atoms(),
        economics::EMISSION_BUDGET_ATOMS
    );
    assert_eq!(rules.reduction_numerator(), economics::REDUCTION_NUMERATOR);
    assert_eq!(
        rules.reduction_denominator(),
        economics::REDUCTION_DENOMINATOR
    );
    assert_eq!(
        rules.work_share_numerator(),
        economics::WORK_SHARE_NUMERATOR
    );
    assert_eq!(
        rules.stake_share_numerator(),
        economics::STAKE_SHARE_NUMERATOR
    );
    assert_eq!(rules.share_denominator(), economics::SHARE_DENOMINATOR);
}

#[test]
fn every_v1_rule_mutation_is_rejected() {
    macro_rules! rejected {
        ($field:ident, $value:expr) => {{
            let mut changed = RuleSetParameters::v1();
            changed.$field = $value;
            assert!(changed.validate().is_err(), stringify!($field));
        }};
    }

    rejected!(pos_rules_version, 4);
    rejected!(attendance_rules_version, 2);
    rejected!(commission_rules_version, 2);
    rejected!(settlement_rules_version, 4);
    rejected!(settlement_limits_version, 2);
    rejected!(evidence_window_enforcement, 2);
    rejected!(minimum_self_bond_atoms, 1);
    rejected!(minimum_delegation_atoms, 1);
    rejected!(unbonding_days, 11);
    rejected!(key_rotation_delay_epochs, 3);
    rejected!(commission_change_delay_epochs, 15);
    rejected!(validator_activation_delay_epochs, 3);
    rejected!(validator_heartbeat_grace_epochs, 3);
    rejected!(validator_jail_epochs, 3);
    rejected!(minimum_validator_commission_bps, 1);
    rejected!(maximum_validator_commission_bps, 999);
    rejected!(validator_commission_step_bps, 1);
    rejected!(delegator_equivocation_slash_bps, 999);
    rejected!(max_validator_records, 257);
    rejected!(max_stake_positions, 65_537);
    rejected!(max_epoch_state_nodes, 262_147);
    rejected!(max_stake_releases_per_cut, 257);
    rejected!(max_stake_payout_records, 513);
    rejected!(max_open_settlement_anchors, 257);
    rejected!(max_active_slash_forfeitures, 65_537);
    rejected!(max_slash_forfeiture_retirements_per_cut, 9);
    rejected!(slash_forfeiture_retention_margin_cuts, 3);
    rejected!(max_equivocation_evidence_per_cut, 2);
    rejected!(attendance_slots_per_epoch, 13);
    rejected!(minimum_attendance_slots_per_epoch, 10);
    rejected!(maximum_attendance_members, 63);
    rejected!(total_supply_atoms, 20_000_000_000_000_001);
    rejected!(developer_allocation_atoms, 2_000_000_000_000_001);
    rejected!(emission_budget_atoms, 18_000_000_000_000_001);
    rejected!(reduction_numerator, 996);
    rejected!(reduction_denominator, 999);
    rejected!(work_share_numerator, 2);
    rejected!(stake_share_numerator, 2);
    rejected!(share_denominator, 3);
}

#[test]
fn validator_commission_grid_allows_zero_and_tenths_only() {
    let rules = RuleSetParameters::v1();
    for commission_bps in [0, 10, 260, 1_000] {
        assert!(rules.valid_validator_commission_bps(commission_bps));
    }
    for commission_bps in [1, 99, 1_001] {
        assert!(!rules.valid_validator_commission_bps(commission_bps));
    }
}
