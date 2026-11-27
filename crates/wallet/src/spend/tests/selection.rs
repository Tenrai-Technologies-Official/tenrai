use super::*;

#[test]
fn local_rules_come_from_the_verified_consensus_profile() {
    let mut initial = [0_u8; 32];
    initial[31] = 1;
    let mut limit = [0_u8; 32];
    limit[31] = 2;
    let profile = tenrai_traidag::ConsensusProfile::for_network(
        tenrai_traidag::Network::Development,
        tenrai_traidag::consensus_profile::canonical::NetworkIdentity {
            chain_id: Hash384([1; 48]),
            work_profile_id: Hash384([2; 48]),
            registration_profile_id: Hash384([3; 48]),
            controller_segment_id: Hash384([4; 48]),
            initial_target: tenrai_traidag::Target::from_be_bytes(initial).unwrap(),
            pow_limit: tenrai_traidag::Target::from_be_bytes(limit).unwrap(),
        },
    )
    .unwrap();

    let local = Rules::from_profile(profile, 41).unwrap();
    let execution = profile.execution_rules();
    assert_eq!(local.chain_id(), execution.chain_id());
    assert_eq!(local.protocol_version(), execution.protocol_version());
    assert_eq!(local.rules_hash(), execution.ledger().hash());
    assert_eq!(local.finalized_height, 41);
}

#[test]
fn manifest_rules_are_committed_before_the_wallet_uses_them() {
    let mut manifest = manifest();
    manifest.minimum_fee_per_mass = tenrai_client_api::AtomAmount::new(3);
    assert!(matches!(
        Rules::from_manifest(&manifest),
        Err(SpendError::Manifest)
    ));
}

#[test]
fn public_networks_reject_noncanonical_ledger_rules() {
    let mut manifest = manifest();
    manifest.network = tenrai_client_api::Network::Testnet;
    manifest.ledger_rules_hash =
        tenrai_client_api::Hash384Hex::new(Rules::expected_ledger_rules_hash(&manifest).unwrap());
    assert!(matches!(
        Rules::from_manifest(&manifest),
        Err(SpendError::Manifest)
    ));
}

#[test]
fn public_networks_accept_the_compiled_ledger_profile() {
    let mut manifest = manifest();
    let ledger = tenrai_traidag::consensus_profile::canonical::ledger().unwrap();
    manifest.network = tenrai_client_api::Network::Testnet;
    manifest.transaction_limits =
        tenrai_client_api::TransactionLimitsDto::try_from_wire(ledger.transaction_limits())
            .unwrap();
    manifest.transaction_mass_rules =
        tenrai_client_api::TransactionMassRulesDto::from_wire(ledger.mass_rules());
    manifest.minimum_fee_per_mass =
        tenrai_client_api::AtomAmount::new(ledger.fee_rules().minimum_fee_per_mass);
    manifest.max_transaction_mass =
        tenrai_traidag::consensus_profile::canonical::maximum_transaction_mass();
    manifest.ledger_rules_hash =
        tenrai_client_api::Hash384Hex::new(Rules::expected_ledger_rules_hash(&manifest).unwrap());
    assert!(Rules::from_manifest(&manifest).is_ok());
}

#[test]
fn a_mainnet_manifest_must_name_the_compiled_chain() {
    let mut manifest = manifest();
    let ledger = tenrai_traidag::consensus_profile::canonical::ledger().unwrap();
    manifest.network = tenrai_client_api::Network::Mainnet;
    manifest.transaction_limits =
        tenrai_client_api::TransactionLimitsDto::try_from_wire(ledger.transaction_limits())
            .unwrap();
    manifest.transaction_mass_rules =
        tenrai_client_api::TransactionMassRulesDto::from_wire(ledger.mass_rules());
    manifest.minimum_fee_per_mass =
        tenrai_client_api::AtomAmount::new(ledger.fee_rules().minimum_fee_per_mass);
    manifest.max_transaction_mass =
        tenrai_traidag::consensus_profile::canonical::maximum_transaction_mass();
    manifest.ledger_rules_hash =
        tenrai_client_api::Hash384Hex::new(Rules::expected_ledger_rules_hash(&manifest).unwrap());
    assert!(matches!(
        Rules::from_manifest(&manifest),
        Err(SpendError::MainnetAnchor(
            tenrai_traidag::MainnetAnchorError::Mismatch {
                kind: tenrai_traidag::MainnetAnchorKind::ChainId
            }
        ))
    ));
    manifest.chain_id = tenrai_client_api::Hash384Hex::new(
        Hash384::from_hex(tenrai_primitives::params::network::MAINNET_CHAIN_ID).unwrap(),
    );
    manifest.ledger_rules_hash =
        tenrai_client_api::Hash384Hex::new(Rules::expected_ledger_rules_hash(&manifest).unwrap());
    assert!(Rules::from_manifest(&manifest).is_ok());
}

#[test]
fn a_payment_balances_signs_and_verifies() {
    let fixture = fixture();
    let wallet = &fixture.wallet;
    let rules = rules();
    let coins = [coin(wallet, 0x11, 500_000), coin(wallet, 0x12, 70_000)];
    let bob = lock(wallet, AddressBranch::Receive, 5);
    let mut payment = request(&coins, lock(wallet, AddressBranch::Change, 0));
    payment.payments = vec![TxOutput {
        amount: 120_000,
        lock: bob,
    }];
    let planned = plan(&rules, &payment).unwrap();
    assert_eq!(planned.inputs.len(), 1);
    assert_eq!(balance(&planned), planned.fee);
    assert!(planned.fee >= u128::from(planned.mass) * 2);
    assert_eq!(planned.body.outputs().len(), 2);
    let signed = sign(&rules, &planned, wallet, None).unwrap();
    assert_eq!(signed.mass, planned.mass);
    assert_eq!(signed.id, signed.transaction.transaction_id());
    assert_eq!(
        signed.transaction.body().valid_until_height(),
        40 + tenrai_primitives::params::consensus::MAX_TRANSACTION_VALIDITY_CUTS
    );
}

#[test]
fn a_payment_rejects_an_unrepresentable_validity_window() {
    let fixture = fixture();
    let wallet = &fixture.wallet;
    let coins = [coin(wallet, 0x19, 500_000)];
    let mut payment = request(&coins, lock(wallet, AddressBranch::Change, 0));
    payment.valid_from = u64::MAX;
    payment.payments = vec![TxOutput {
        amount: 120_000,
        lock: lock(wallet, AddressBranch::Receive, 5),
    }];

    assert!(matches!(
        plan(&rules(), &payment),
        Err(SpendError::Arithmetic)
    ));
}

#[test]
fn the_most_a_wallet_can_send_goes_out_without_change() {
    let fixture = fixture();
    let wallet = &fixture.wallet;
    let rules = rules();
    let coins = [coin(wallet, 0x13, 500_000), coin(wallet, 0x14, 70_000)];
    let bob = lock(wallet, AddressBranch::Receive, 5);
    let mut sweep = request(&coins, lock(wallet, AddressBranch::Change, 0));
    sweep.sweep = Some(bob);
    let swept = plan(&rules, &sweep).unwrap();
    let most = swept.body.outputs()[0].amount;

    let mut payment = request(&coins, lock(wallet, AddressBranch::Change, 0));
    payment.payments = vec![TxOutput {
        amount: most,
        lock: bob,
    }];
    let planned = plan(&rules, &payment).unwrap();
    assert_eq!(planned.body.outputs().len(), 1);
    assert_eq!(planned.fee, swept.fee);
    assert_eq!(balance(&planned), planned.fee);
    sign(&rules, &planned, wallet, None).unwrap();

    payment.payments[0].amount = most + 1;
    assert!(matches!(
        plan(&rules, &payment),
        Err(SpendError::Insufficient { .. })
    ));
}

#[test]
fn the_most_from_more_coins_than_one_transaction_carries_goes_out_without_change() {
    let fixture = fixture();
    let wallet = &fixture.wallet;
    let rules = rules();
    let coins = (0x20..0x31)
        .map(|marker| coin(wallet, marker, 100_000))
        .collect::<Vec<_>>();
    let bob = lock(wallet, AddressBranch::Receive, 5);
    let mut sweep = request(&coins, lock(wallet, AddressBranch::Change, 0));
    sweep.sweep = Some(bob);
    let swept = plan(&rules, &sweep).unwrap();
    assert_eq!(swept.inputs.len(), coins.len() - 1);

    let mut payment = request(&coins, lock(wallet, AddressBranch::Change, 0));
    payment.payments = vec![TxOutput {
        amount: swept.body.outputs()[0].amount,
        lock: bob,
    }];
    let planned = plan(&rules, &payment).unwrap();
    assert_eq!(planned.body.outputs().len(), 1);
    assert_eq!(planned.fee, swept.fee);
}

#[test]
fn the_payments_can_carry_the_fee_in_equal_shares() {
    let fixture = fixture();
    let wallet = &fixture.wallet;
    let rules = rules();
    let coins = [coin(wallet, 0x11, 500_000), coin(wallet, 0x12, 70_000)];
    let (bob, carol) = (
        lock(wallet, AddressBranch::Receive, 5),
        lock(wallet, AddressBranch::Receive, 6),
    );
    let change = lock(wallet, AddressBranch::Change, 0);
    let mut payment = request(&coins, change);
    payment.payments = vec![
        TxOutput {
            amount: 60_001,
            lock: bob,
        },
        TxOutput {
            amount: 60_000,
            lock: carol,
        },
    ];
    let normal = plan(&rules, &payment).unwrap();
    payment.subtract_fee = true;
    let planned = plan(&rules, &payment).unwrap();
    assert_eq!(balance(&planned), planned.fee);
    assert_eq!(planned.fee, normal.fee);
    let paid = |lock| {
        planned
            .body
            .outputs()
            .iter()
            .find(|output| output.lock == lock)
            .unwrap()
            .amount
    };
    let (share, odd) = (planned.fee / 2, planned.fee % 2);
    assert_eq!(paid(bob), 60_001 - share - odd);
    assert_eq!(paid(carol), 60_000 - share);
    let inputs = planned.inputs.iter().map(|coin| coin.amount).sum::<u128>();
    assert_eq!(paid(change), inputs - 120_001);
    sign(&rules, &planned, wallet, None).unwrap();
}

#[test]
fn a_payment_too_small_for_its_share_of_the_fee_is_refused() {
    let fixture = fixture();
    let wallet = &fixture.wallet;
    let rules = rules();
    let coins = [coin(wallet, 0x11, 500_000)];
    let mut payment = request(&coins, lock(wallet, AddressBranch::Change, 0));
    payment.payments = vec![TxOutput {
        amount: 10,
        lock: lock(wallet, AddressBranch::Receive, 5),
    }];
    payment.subtract_fee = true;
    assert!(matches!(
        plan(&rules, &payment),
        Err(SpendError::FeeAbovePayment)
    ));
}

#[test]
fn a_finalized_key_reference_reduces_mass_without_changing_authorization() {
    let fixture = fixture();
    let wallet = &fixture.wallet;
    let rules = rules();
    let coins = [coin(wallet, 0x11, 500_000)];
    let mut payment = request(&coins, lock(wallet, AddressBranch::Change, 0));
    payment.payments = vec![TxOutput {
        amount: 120_000,
        lock: lock(wallet, AddressBranch::Receive, 5),
    }];

    let inline = plan(&rules, &payment).unwrap();
    let registered = BTreeSet::from([coins[0].lock]);
    let referenced = plan_with_registered_locks(&rules, &payment, &registered).unwrap();

    assert_eq!(inline.input_witness_profiles(), &[WitnessProfile::Inline]);
    assert_eq!(
        referenced.input_witness_profiles(),
        &[WitnessProfile::Referenced]
    );
    assert_eq!(referenced.referenced_input_count(), 1);
    assert_eq!(
        inline.mass - referenced.mass,
        MLDSA65_PUBLIC_KEY_BYTES as u64
    );

    let signed = sign(&rules, &referenced, wallet, None).unwrap();
    assert!(signed.transaction.witnesses()[0].is_referenced());
    assert_eq!(signed.mass, referenced.mass);
}

#[test]
fn reference_profiles_follow_the_canonical_input_order() {
    let fixture = fixture();
    let wallet = &fixture.wallet;
    let rules = rules();
    let first = coin_at(wallet, 0x12, 250_000, AddressBranch::Receive, 1);
    let second = coin_at(wallet, 0x11, 250_000, AddressBranch::Receive, 0);
    let coins = [first, second];
    let mut payment = request(&coins, lock(wallet, AddressBranch::Change, 0));
    payment.payments = vec![TxOutput {
        amount: 400_000,
        lock: lock(wallet, AddressBranch::Receive, 5),
    }];
    let registered = BTreeSet::from([first.lock]);

    let planned = plan_with_registered_locks(&rules, &payment, &registered).unwrap();
    assert_eq!(planned.inputs[0].outpoint, second.outpoint);
    assert_eq!(
        planned.input_witness_profiles(),
        &[WitnessProfile::Inline, WitnessProfile::Referenced]
    );
    let signed = sign(&rules, &planned, wallet, None).unwrap();
    assert!(!signed.transaction.witnesses()[0].is_referenced());
    assert!(signed.transaction.witnesses()[1].is_referenced());
}

#[test]
fn signing_rejects_a_plan_whose_inputs_were_changed_after_planning() {
    let fixture = fixture();
    let wallet = &fixture.wallet;
    let rules = rules();
    let coins = [coin(wallet, 0x11, 250_000), coin(wallet, 0x12, 250_000)];
    let mut payment = request(&coins, lock(wallet, AddressBranch::Change, 0));
    payment.payments = vec![TxOutput {
        amount: 400_000,
        lock: lock(wallet, AddressBranch::Receive, 5),
    }];
    let mut planned = plan(&rules, &payment).unwrap();
    planned.inputs.swap(0, 1);

    assert!(matches!(
        sign(&rules, &planned, wallet, None),
        Err(SpendError::Verification)
    ));
}

#[test]
fn absent_finalized_registration_keeps_the_witness_inline() {
    let fixture = fixture();
    let wallet = &fixture.wallet;
    let rules = rules();
    let coins = [coin(wallet, 0x11, 500_000)];
    let mut payment = request(&coins, lock(wallet, AddressBranch::Change, 0));
    payment.payments = vec![TxOutput {
        amount: 120_000,
        lock: lock(wallet, AddressBranch::Receive, 5),
    }];
    let unrelated = BTreeSet::from([lock(wallet, AddressBranch::Receive, 5)]);

    let planned = plan_with_registered_locks(&rules, &payment, &unrelated).unwrap();
    assert_eq!(planned.input_witness_profiles(), &[WitnessProfile::Inline]);
    assert!(
        !sign(&rules, &planned, wallet, None)
            .unwrap()
            .transaction
            .witnesses()[0]
            .is_referenced()
    );
}

#[test]
fn a_manual_fee_below_the_minimum_is_refused() {
    let fixture = fixture();
    let wallet = &fixture.wallet;
    let coins = [coin(wallet, 0x11, 500_000)];
    let mut payment = request(&coins, lock(wallet, AddressBranch::Change, 0));
    payment.payments = vec![TxOutput {
        amount: 1_000,
        lock: lock(wallet, AddressBranch::Receive, 5),
    }];
    payment.policy = FeePolicy::Total(10);
    assert!(matches!(
        plan(&rules(), &payment),
        Err(SpendError::FeeTooLow { .. })
    ));
}

#[test]
fn overflowing_payment_values_are_refused() {
    let fixture = fixture();
    let wallet = &fixture.wallet;
    let coins = [coin(wallet, 0x11, u128::MAX)];
    let recipient = lock(wallet, AddressBranch::Receive, 5);
    let mut payment = request(&coins, lock(wallet, AddressBranch::Change, 0));
    payment.payments = vec![
        TxOutput {
            amount: u128::MAX,
            lock: recipient,
        },
        TxOutput {
            amount: 1,
            lock: recipient,
        },
    ];
    assert!(matches!(
        plan(&rules(), &payment),
        Err(SpendError::Arithmetic)
    ));
}

#[test]
fn overflowing_fee_rate_is_refused() {
    let fixture = fixture();
    let wallet = &fixture.wallet;
    let coins = [coin(wallet, 0x11, 500_000)];
    let mut payment = request(&coins, lock(wallet, AddressBranch::Change, 0));
    payment.payments = vec![TxOutput {
        amount: 1_000,
        lock: lock(wallet, AddressBranch::Receive, 5),
    }];
    payment.policy = FeePolicy::PerMass(u128::MAX);
    assert!(matches!(
        plan(&rules(), &payment),
        Err(SpendError::Arithmetic)
    ));
}

#[test]
fn missing_funds_and_too_many_small_coins_are_told_apart() {
    let fixture = fixture();
    let wallet = &fixture.wallet;
    let rules = rules();
    let few = [coin(wallet, 0x11, 50_000)];
    let mut payment = request(&few, lock(wallet, AddressBranch::Change, 0));
    payment.payments = vec![TxOutput {
        amount: 60_000,
        lock: lock(wallet, AddressBranch::Receive, 5),
    }];
    assert!(matches!(
        plan(&rules, &payment),
        Err(SpendError::Insufficient { .. })
    ));
    let many = (0..40)
        .map(|marker| coin(wallet, marker, 40_000))
        .collect::<Vec<_>>();
    let mut payment = request(&many, lock(wallet, AddressBranch::Change, 0));
    payment.payments = vec![TxOutput {
        amount: 1_000_000,
        lock: lock(wallet, AddressBranch::Receive, 5),
    }];
    assert!(matches!(
        plan(&rules, &payment),
        Err(SpendError::CompoundNeeded)
    ));
}

#[test]
fn equal_value_selection_uses_outpoints_as_a_tie_break() {
    let fixture = fixture();
    let wallet = &fixture.wallet;
    let change = lock(wallet, AddressBranch::Change, 0);
    let recipient = lock(wallet, AddressBranch::Receive, 5);
    let first = [
        coin(wallet, 0x12, 1_000_000),
        coin(wallet, 0x10, 1_000_000),
        coin(wallet, 0x11, 1_000_000),
    ];
    let second = [
        coin(wallet, 0x10, 1_000_000),
        coin(wallet, 0x11, 1_000_000),
        coin(wallet, 0x12, 1_000_000),
    ];
    let mut left = request(&first, change);
    left.payments = vec![TxOutput {
        amount: 1_500_000,
        lock: recipient,
    }];
    let mut right = request(&second, change);
    right.payments = left.payments.clone();

    let left = plan(&rules(), &left).unwrap();
    let right = plan(&rules(), &right).unwrap();
    let selected = |plan: &Plan| {
        plan.inputs
            .iter()
            .map(|coin| coin.outpoint)
            .collect::<Vec<_>>()
    };
    assert_eq!(selected(&left), selected(&right));
    assert_eq!(
        selected(&left),
        vec![
            OutPoint {
                transaction_id: Hash384([0x10; 48]),
                output_index: 0,
            },
            OutPoint {
                transaction_id: Hash384([0x11; 48]),
                output_index: 0,
            },
        ]
    );
}
