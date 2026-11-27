use super::*;
use crate::{FeeRules, LedgerRules, TransactionLimits, TransactionMassRules};

fn ledger() -> LedgerRules {
    LedgerRules::new(
        TransactionLimits {
            max_wire_bytes: 20_000,
            max_inputs: 8,
            max_outputs: 8,
            max_operation_bytes: 10_000,
            max_witnesses: 10,
            max_signature_checks: 10,
        },
        TransactionMassRules {
            wire_byte_mass: 1,
            input_mass: 2,
            output_mass: 3,
            witness_mass: 4,
            operation_byte_mass: 5,
            payload_byte_mass: 6,
        },
        FeeRules {
            minimum_fee_per_mass: 1,
        },
    )
    .unwrap()
}

fn rules(network: Network, profile: TenQProfile) -> ExecutionRules {
    let ledger = ledger();
    ExecutionRules::new(
        ExecutionIdentity::new(
            network,
            Hash384([1; 48]),
            GENESIS_PROTOCOL_VERSION,
            profile,
            Hash384([2; 48]),
        ),
        ledger,
        WorkBodyLimits {
            max_body_bytes: 40_000,
            max_transactions: 8,
            max_authorizations: 80,
            max_transparent_payload_bytes: 8_192,
            transaction_limits: ledger.transaction_limits(),
        },
        WorkMassRules {
            base_body_mass: 1,
            parent_mass: 2,
            max_payload_mass: 100_000,
            transaction: ledger.mass_rules(),
        },
    )
    .unwrap()
}

#[test]
fn public_networks_reject_small_tenq_profiles() {
    for network in [Network::Testnet, Network::Testnet100, Network::Mainnet] {
        let ledger = ledger();
        assert_eq!(
            ExecutionRules::new(
                ExecutionIdentity::new(
                    network,
                    Hash384([1; 48]),
                    GENESIS_PROTOCOL_VERSION,
                    TenQProfile::Test,
                    Hash384([2; 48]),
                ),
                ledger,
                WorkBodyLimits {
                    max_body_bytes: 40_000,
                    max_transactions: 8,
                    max_authorizations: 80,
                    max_transparent_payload_bytes: 8_192,
                    transaction_limits: ledger.transaction_limits(),
                },
                WorkMassRules {
                    base_body_mass: 1,
                    parent_mass: 2,
                    max_payload_mass: 100_000,
                    transaction: ledger.mass_rules(),
                },
            ),
            Err(ExecutionRulesError::NonProductionTenQ)
        );
    }

    assert_eq!(
        rules(Network::Testnet100, TenQProfile::Production2GiB).network(),
        Network::Testnet100
    );
}

#[test]
fn network_wire_values_are_stable() {
    assert_eq!(Network::Development as u8, 0);
    assert_eq!(Network::Testnet as u8, 1);
    assert_eq!(Network::Mainnet as u8, 2);
    assert_eq!(Network::Testnet100 as u8, 3);
}

#[test]
fn rules_require_a_committed_work_profile() {
    let ledger = ledger();
    assert_eq!(
        ExecutionRules::new(
            ExecutionIdentity::new(
                Network::Development,
                Hash384([1; 48]),
                GENESIS_PROTOCOL_VERSION,
                TenQProfile::Test,
                Hash384::ZERO,
            ),
            ledger,
            WorkBodyLimits {
                max_body_bytes: 40_000,
                max_transactions: 8,
                max_authorizations: 80,
                max_transparent_payload_bytes: 8_192,
                transaction_limits: ledger.transaction_limits(),
            },
            WorkMassRules {
                base_body_mass: 1,
                parent_mass: 2,
                max_payload_mass: 100_000,
                transaction: ledger.mass_rules(),
            },
        ),
        Err(ExecutionRulesError::ZeroWorkProfile)
    );
}

#[test]
fn configuration_fingerprint_binds_the_active_profile() {
    let first = rules(Network::Development, TenQProfile::Test);
    let second = rules(Network::Development, TenQProfile::Bench);
    assert_ne!(
        first.configuration_fingerprint(),
        second.configuration_fingerprint()
    );
    assert_eq!(first.work_profile_id(), Hash384([2; 48]));
}

#[test]
fn aggregate_work_limits_are_committed_and_nonzero() {
    let first = rules(Network::Development, TenQProfile::Test);
    let mut changed_authorizations = first.work_body();
    changed_authorizations.max_authorizations += 1;
    let changed_authorizations = ExecutionRules::new(
        first.identity(),
        first.ledger(),
        changed_authorizations,
        first.work_mass(),
    )
    .unwrap();
    assert_ne!(
        first.configuration_fingerprint(),
        changed_authorizations.configuration_fingerprint()
    );

    let mut changed_payload = first.work_body();
    changed_payload.max_transparent_payload_bytes += 1;
    let changed_payload = ExecutionRules::new(
        first.identity(),
        first.ledger(),
        changed_payload,
        first.work_mass(),
    )
    .unwrap();
    assert_ne!(
        first.configuration_fingerprint(),
        changed_payload.configuration_fingerprint()
    );

    let mut zero_authorizations = first.work_body();
    zero_authorizations.max_authorizations = 0;
    assert_eq!(
        ExecutionRules::new(
            first.identity(),
            first.ledger(),
            zero_authorizations,
            first.work_mass(),
        ),
        Err(ExecutionRulesError::InvalidWorkLimits)
    );

    let mut zero_payload = first.work_body();
    zero_payload.max_transparent_payload_bytes = 0;
    assert_eq!(
        ExecutionRules::new(
            first.identity(),
            first.ledger(),
            zero_payload,
            first.work_mass(),
        ),
        Err(ExecutionRulesError::InvalidWorkLimits)
    );
}
