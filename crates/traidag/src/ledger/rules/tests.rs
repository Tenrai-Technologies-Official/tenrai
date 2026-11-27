use super::*;

fn limits() -> TransactionLimits {
    TransactionLimits {
        max_wire_bytes: 20_000,
        max_inputs: 8,
        max_outputs: 8,
        max_operation_bytes: 10_000,
        max_witnesses: 10,
        max_signature_checks: 10,
    }
}

fn mass_rules() -> TransactionMassRules {
    TransactionMassRules {
        wire_byte_mass: 1,
        input_mass: 2,
        output_mass: 3,
        witness_mass: 4,
        operation_byte_mass: 5,
        payload_byte_mass: 6,
    }
}

#[test]
fn rules_reject_zero_costs_and_commit_every_field() {
    let mut invalid_limits = limits();
    invalid_limits.max_signature_checks = 0;
    assert_eq!(
        LedgerRules::new(
            invalid_limits,
            mass_rules(),
            FeeRules {
                minimum_fee_per_mass: 1,
            },
        ),
        Err(LedgerRulesError::InvalidLimits)
    );

    assert_eq!(
        LedgerRules::new(
            limits(),
            mass_rules(),
            FeeRules {
                minimum_fee_per_mass: 0,
            },
        ),
        Err(LedgerRulesError::InvalidFeeRules)
    );

    let first = LedgerRules::new(
        limits(),
        mass_rules(),
        FeeRules {
            minimum_fee_per_mass: 1,
        },
    )
    .unwrap();
    let second = LedgerRules::new(
        limits(),
        mass_rules(),
        FeeRules {
            minimum_fee_per_mass: 2,
        },
    )
    .unwrap();
    let mut payload_mass_rules = mass_rules();
    payload_mass_rules.payload_byte_mass = 7;
    let payload_changed = LedgerRules::new(
        limits(),
        payload_mass_rules,
        FeeRules {
            minimum_fee_per_mass: 1,
        },
    )
    .unwrap();
    assert_ne!(first.hash(), second.hash());
    assert_ne!(first.hash(), payload_changed.hash());

    let mut signature_limits = limits();
    signature_limits.max_signature_checks = 9;
    let signature_changed = LedgerRules::new(
        signature_limits,
        mass_rules(),
        FeeRules {
            minimum_fee_per_mass: 1,
        },
    )
    .unwrap();
    assert_ne!(first.hash(), signature_changed.hash());
}
