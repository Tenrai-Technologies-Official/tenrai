use super::*;

#[test]
fn tenrai_floors_use_exact_atomic_amounts() {
    let policy = StakeAdmissionPolicy::tenrai();
    assert_eq!(policy.minimum_self_bond_atoms(), 10_000_000_000_000);
    assert_eq!(policy.minimum_delegation_atoms(), 100_000_000_000);
    assert!(!policy.meets_self_bond_minimum(9_999_999_999_999));
    assert!(policy.meets_self_bond_minimum(10_000_000_000_000));
    assert!(!policy.meets_delegation_minimum(99_999_999_999));
    assert!(policy.meets_delegation_minimum(100_000_000_000));
    assert!(policy.valid_validator_commission_bps(0));
    assert!(policy.valid_validator_commission_bps(10));
    assert!(policy.valid_validator_commission_bps(260));
    assert!(policy.valid_validator_commission_bps(1_000));
    assert!(!policy.valid_validator_commission_bps(1));
    assert!(!policy.valid_validator_commission_bps(99));
    assert!(!policy.valid_validator_commission_bps(1_001));
}

#[test]
fn stake_floors_must_be_positive() {
    assert_eq!(
        StakeAdmissionPolicy::new(0, 1, 0, 10_000, 1),
        Err(StakeAdmissionPolicyError::ZeroSelfBond)
    );
    assert_eq!(
        StakeAdmissionPolicy::new(1, 0, 0, 10_000, 1),
        Err(StakeAdmissionPolicyError::ZeroDelegation)
    );
    assert_eq!(
        StakeAdmissionPolicy::new(1, 1, 1_001, 1_000, 1),
        Err(StakeAdmissionPolicyError::CommissionRange)
    );
    assert_eq!(
        StakeAdmissionPolicy::new(1, 1, 0, 1_000, 0),
        Err(StakeAdmissionPolicyError::CommissionStep)
    );
    assert_eq!(
        StakeAdmissionPolicy::new(1, 1, 0, 1_000, 3),
        Err(StakeAdmissionPolicyError::CommissionStep)
    );
}
