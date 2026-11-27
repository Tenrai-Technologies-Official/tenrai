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

fn mass() -> TransactionMassRules {
    TransactionMassRules {
        wire_byte_mass: 1,
        input_mass: 2,
        output_mass: 3,
        witness_mass: 4,
        operation_byte_mass: 5,
        payload_byte_mass: 6,
    }
}

fn validate(
    network: Network,
    ledger: LedgerRules,
    maximum_mass: u64,
) -> Result<LedgerRules, ClientRulesError> {
    validate_client_ledger_rules(ClientLedgerManifest {
        network,
        chain_id: Hash384([1; 48]),
        limits: ledger.transaction_limits(),
        mass: ledger.mass_rules(),
        minimum_fee_per_mass: ledger.fee_rules().minimum_fee_per_mass,
        ledger_rules_hash: ledger.hash(),
        max_transaction_mass: maximum_mass,
        max_transparent_payload_bytes: u32::try_from(MAX_TRANSPARENT_PAYLOAD_BYTES).unwrap(),
        max_validity_cuts: MAX_TRANSACTION_VALIDITY_CUTS,
    })
}

#[test]
fn development_can_use_a_self_consistent_ledger_profile() {
    let ledger = LedgerRules::new(
        limits(),
        mass(),
        FeeRules {
            minimum_fee_per_mass: 2,
        },
    )
    .unwrap();
    assert_eq!(validate(Network::Development, ledger, 10_000), Ok(ledger));
}

#[test]
fn public_networks_require_the_pinned_profile() {
    let ledger = LedgerRules::new(
        limits(),
        mass(),
        FeeRules {
            minimum_fee_per_mass: 2,
        },
    )
    .unwrap();
    assert_eq!(
        validate(Network::Testnet, ledger, 10_000),
        Err(ClientRulesError::PublicLedger)
    );
    let canonical = canonical::ledger().unwrap();
    assert_eq!(
        validate(
            Network::Testnet,
            canonical,
            canonical::maximum_transaction_mass() - 1
        ),
        Err(ClientRulesError::TransactionMass)
    );
    assert_eq!(
        validate(
            Network::Testnet100,
            canonical,
            canonical::maximum_transaction_mass()
        ),
        Ok(canonical)
    );
}

#[test]
fn a_node_cannot_poison_a_public_fee_floor_even_with_a_matching_forged_ledger_hash() {
    let canonical = canonical::ledger().unwrap();
    let poisoned = LedgerRules::new(
        canonical.transaction_limits(),
        canonical.mass_rules(),
        FeeRules {
            minimum_fee_per_mass: u128::MAX,
        },
    )
    .unwrap();
    assert_eq!(
        validate(
            Network::Testnet,
            poisoned,
            canonical::maximum_transaction_mass()
        ),
        Err(ClientRulesError::PublicLedger)
    );
    let mut altered = ClientLedgerManifest {
        network: Network::Testnet,
        chain_id: Hash384([1; 48]),
        limits: canonical.transaction_limits(),
        mass: canonical.mass_rules(),
        minimum_fee_per_mass: u128::MAX,
        ledger_rules_hash: canonical.hash(),
        max_transaction_mass: canonical::maximum_transaction_mass(),
        max_transparent_payload_bytes: MAX_TRANSPARENT_PAYLOAD_BYTES as u32,
        max_validity_cuts: MAX_TRANSACTION_VALIDITY_CUTS,
    };
    assert_eq!(
        validate_client_ledger_rules(altered),
        Err(ClientRulesError::LedgerHash)
    );
    altered.minimum_fee_per_mass = canonical.fee_rules().minimum_fee_per_mass;
    assert_eq!(validate_client_ledger_rules(altered), Ok(canonical));
    for field in 0..6 {
        let mut mass = canonical.mass_rules();
        match field {
            0 => mass.wire_byte_mass = u64::MAX,
            1 => mass.input_mass = u64::MAX,
            2 => mass.output_mass = u64::MAX,
            3 => mass.witness_mass = u64::MAX,
            4 => mass.operation_byte_mass = u64::MAX,
            _ => mass.payload_byte_mass = u64::MAX,
        }
        let poisoned =
            LedgerRules::new(canonical.transaction_limits(), mass, canonical.fee_rules()).unwrap();
        assert_eq!(
            validate(
                Network::Testnet,
                poisoned,
                canonical::maximum_transaction_mass()
            ),
            Err(ClientRulesError::PublicLedger)
        );
    }
}
