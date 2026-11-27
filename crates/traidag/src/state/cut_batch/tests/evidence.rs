use super::*;

pub(super) fn signed_evidence(
    rules: crate::PaymentRules,
    input_key: &MlDsa65KeygenSeed,
    input: crate::UtxoRecord,
    evidence: crate::transaction::EquivocationEvidence,
    marker: u8,
) -> WireTransaction {
    let operation = NativeOperation::Evidence { evidence };
    let body = TransactionBody::new(
        rules.protocol_version(),
        rules.chain_id(),
        rules.ledger().hash(),
        operation.transaction_type(),
        1,
        20,
        vec![input.outpoint()],
        vec![output(80_000, input_key)],
        Some(operation),
        limits(),
    )
    .unwrap();
    let input_signature = input_key
        .sign(
            body.spend_message(0, input.amount(), input.lock())
                .unwrap()
                .as_bytes(),
            SPEND_CONTEXT,
            [marker; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
        )
        .unwrap();
    WireTransaction::new(
        body,
        vec![Witness::inline(
            input_key.public_key().to_bytes(),
            input_signature.to_bytes(),
        )],
        limits(),
    )
    .unwrap()
}

#[allow(clippy::too_many_arguments)]
pub(super) fn register_evidence(
    transaction: WireTransaction,
    rules: crate::PaymentRules,
    anchor: StakeAnchor,
    utxos: &crate::UtxoMap,
    keys: &KeyRegistry,
    stakes: &PosState,
    utxo_store: &UtxoMemoryNodeStore,
    key_store: &KeyRegistryMemoryNodeStore,
    stake_store: &PosMemoryNodeStore,
) -> crate::StakeRegistration {
    crate::register_stake_operation_with_evidence_and_policy(
        transaction,
        rules,
        crate::StakeAdmissionPolicy::permissive_for_test(),
        anchor,
        utxos,
        stakes,
        utxo_store,
        keys,
        key_store,
        stake_store.validator_reader(),
        stake_store.position_reader(),
        Some(EvidenceAdmission::Deferred),
    )
    .unwrap()
}

pub(super) fn verified_evidence(
    rules: crate::PaymentRules,
    validator_id: Hash384,
    marker: u8,
) -> VerifiedEquivocation {
    let key = MlDsa65KeygenSeed::from_bytes([marker; 32]);
    let committee = ActiveCommittee::new(
        rules.chain_id(),
        rules.protocol_version(),
        100,
        vec![ActiveValidator {
            validator_id,
            consensus_public_key: key.public_key().to_bytes(),
            endpoint: crate::test_support::validator_endpoint(marker),
            weight: 100,
        }],
        CommitteeLimits {
            max_active_validators: 1,
            required_coverage_bps: 10_000,
        },
    )
    .unwrap();
    let first = Vote::sign(
        VoteBody::new(
            rules.chain_id(),
            rules.protocol_version(),
            committee.validator_set_id(),
            4,
            2,
            VotePhase::Precommit,
            Hash384([marker.wrapping_add(1); 48]),
        ),
        0,
        &key,
        [marker.wrapping_add(2); ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap()
    .encode();
    let second = Vote::sign(
        VoteBody::new(
            rules.chain_id(),
            rules.protocol_version(),
            committee.validator_set_id(),
            4,
            2,
            VotePhase::Precommit,
            Hash384([marker.wrapping_add(3); 48]),
        ),
        0,
        &key,
        [marker.wrapping_add(4); ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap()
    .encode();
    let evidence = if first < second {
        crate::transaction::EquivocationEvidence::vote(first, second)
    } else {
        crate::transaction::EquivocationEvidence::vote(second, first)
    };
    verified_for_test(rules, evidence, committee).unwrap()
}

pub(super) fn indexed_evidence_state() -> (PosState, PosMemoryNodeStore, Hash384) {
    let validator_id = Hash384([231; 48]);
    let position_id = Hash384([232; 48]);
    let owner = SpendLock::key_mldsa65([233; 40]).unwrap();
    let mut store = PosMemoryNodeStore::default();
    let index_update = ValidatorPositionIndex::empty(validator_id)
        .insert(store.position_reader(), position_id, 4)
        .unwrap();
    let validator = ValidatorRecord::new_with_position_index(
        validator_id,
        owner,
        0,
        0,
        [234; MLDSA65_PUBLIC_KEY_BYTES],
        crate::test_support::validator_endpoint(234),
        position_id,
        index_update.root(),
        ValidatorLifecycle::Eligible,
        0,
        None,
    )
    .unwrap();
    let position = StakePositionRecord::new(
        position_id,
        owner,
        owner,
        validator_id,
        0,
        10_000,
        0,
        StakePositionKind::SelfBond,
        StakePositionLifecycle::Bonded,
    )
    .unwrap();
    let state = PosState::empty();
    let mut overlay = state.overlay(
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
    );
    overlay.insert_validator(validator).unwrap();
    overlay
        .insert_position(
            position,
            tenrai_primitives::params::staking::MAX_STAKE_POSITIONS,
        )
        .unwrap();
    let update = overlay
        .finish()
        .unwrap()
        .with_validator_position_updates(vec![ValidatorPositionIndexUpdate::new(
            validator_id,
            index_update,
        )]);
    let state = state.apply_to_memory_store(&mut store, &update).unwrap();
    (state, store, validator_id)
}

#[test]
fn stale_lower_priority_evidence_leaves_the_slot_for_a_later_proof() {
    let rules = rules(1);
    let funding = MlDsa65KeygenSeed::from_bytes([235; 32]);
    let (stakes, stake_store, active_validator) = indexed_evidence_state();
    let stale_proof = verified_evidence(rules, Hash384([236; 48]), 237);
    let effective_proof = verified_evidence(rules, active_validator, 238);
    let effective_input = record(250, 100_000, &funding);
    let effective_transaction = signed_evidence(
        rules,
        &funding,
        effective_input,
        effective_proof.evidence().clone(),
        239,
    );
    let (stale_input, stale_transaction) = (1_u8..250)
        .map(|marker| {
            let input = record(marker, 100_000, &funding);
            let transaction = signed_evidence(
                rules,
                &funding,
                input,
                stale_proof.evidence().clone(),
                marker,
            );
            (input, transaction)
        })
        .find(|(_, transaction)| {
            transaction.transaction_id() < effective_transaction.transaction_id()
        })
        .expect("fixed test transactions include a lower-priority stale proof");
    assert!(stale_transaction.transaction_id() < effective_transaction.transaction_id());

    let (utxos, utxo_store) = map_with(&[stale_input, effective_input]);
    let (keys, key_store) = empty_key_registry();
    let anchor = stake_anchor(&utxos, &keys, &stakes, 240);
    let stale = register_evidence(
        stale_transaction,
        rules,
        anchor,
        &utxos,
        &keys,
        &stakes,
        &utxo_store,
        &key_store,
        &stake_store,
    )
    .with_candidate_for_test(&stale_proof);
    let effective = register_evidence(
        effective_transaction,
        rules,
        anchor,
        &utxos,
        &keys,
        &stakes,
        &utxo_store,
        &key_store,
        &stake_store,
    )
    .with_verified_equivocation_for_test(effective_proof);
    let mut batch = CutStateBatch::new(
        context(rules, 7, 4),
        utxos,
        keys,
        stakes,
        &utxo_store,
        &key_store,
        stake_store.validator_reader(),
        stake_store.position_reader(),
        stake_store.pending_exit_reader(),
    );

    assert!(!batch.evidence_candidate_ready(&stale).unwrap());
    assert_eq!(
        batch
            .execute_stake(&stale, anchor.payment().resolved())
            .unwrap()
            .outcome(),
        StakeOutcome::NoEffect(StakeNoEffect::StateChanged)
    );
    assert!(matches!(
        batch.execute_stake(&effective, anchor.payment().resolved()),
        Ok(receipt) if matches!(receipt.outcome(), StakeOutcome::Applied(_))
    ));
}

#[test]
fn outside_window_evidence_leaves_the_slot_for_an_eligible_proof() {
    let rules = rules(1);
    let funding = MlDsa65KeygenSeed::from_bytes([241; 32]);
    let (stakes, stake_store, active_validator) = indexed_evidence_state();
    let proof = verified_evidence(rules, active_validator, 242);
    let outside_input = record(243, 100_000, &funding);
    let eligible_input = record(244, 100_000, &funding);
    let (utxos, utxo_store) = map_with(&[outside_input, eligible_input]);
    let (keys, key_store) = empty_key_registry();
    let anchor = stake_anchor(&utxos, &keys, &stakes, 245);
    let outside = register_evidence(
        signed_evidence(
            rules,
            &funding,
            outside_input,
            proof.evidence().clone(),
            246,
        ),
        rules,
        anchor,
        &utxos,
        &keys,
        &stakes,
        &utxo_store,
        &key_store,
        &stake_store,
    )
    .with_outside_window_for_test();
    let eligible = register_evidence(
        signed_evidence(
            rules,
            &funding,
            eligible_input,
            proof.evidence().clone(),
            247,
        ),
        rules,
        anchor,
        &utxos,
        &keys,
        &stakes,
        &utxo_store,
        &key_store,
        &stake_store,
    )
    .with_verified_equivocation_for_test(proof);
    let mut batch = CutStateBatch::new(
        context(rules, 7, 4),
        utxos,
        keys,
        stakes,
        &utxo_store,
        &key_store,
        stake_store.validator_reader(),
        stake_store.position_reader(),
        stake_store.pending_exit_reader(),
    );

    assert_eq!(
        batch
            .execute_stake(&outside, anchor.payment().resolved())
            .unwrap()
            .outcome(),
        StakeOutcome::NoEffect(StakeNoEffect::EvidenceOutsideWindow)
    );
    assert!(matches!(
        batch.execute_stake(&eligible, anchor.payment().resolved()),
        Ok(receipt) if matches!(receipt.outcome(), StakeOutcome::Applied(_))
    ));
}

#[test]
fn shared_utxo_stage_allows_only_the_first_canonical_spend() {
    let rules = rules(1);
    let funding = MlDsa65KeygenSeed::from_bytes([1; 32]);
    let owner = MlDsa65KeygenSeed::from_bytes([2; 32]);
    let reward = MlDsa65KeygenSeed::from_bytes([3; 32]);
    let consensus = MlDsa65KeygenSeed::from_bytes([4; 32]);
    let recipient = MlDsa65KeygenSeed::from_bytes([5; 32]);
    let input = record(6, 100_000, &funding);
    let (utxos, utxo_store) = map_with(&[input]);
    let (keys, key_store) = empty_key_registry();
    let stakes = PosState::empty();
    let stake_store = PosMemoryNodeStore::default();
    let payment_anchor = anchor_for(&utxos, &keys, 7);
    let payment = crate::register_payment(
        signed_payment(
            rules,
            &[(&funding, input)],
            output(90_000, &recipient),
            1,
            20,
            8,
        ),
        rules,
        payment_anchor,
        &utxos,
        &utxo_store,
        &keys,
        &key_store,
    )
    .unwrap();
    let stake_anchor = stake_anchor(&utxos, &keys, &stakes, 7);
    let stake = register_stake(
        signed_register(
            rules, &funding, input, &owner, &reward, &consensus, false, 9,
        ),
        rules,
        stake_anchor,
        &utxos,
        &keys,
        &stakes,
        &utxo_store,
        &key_store,
        &stake_store,
    );
    let mut batch = CutStateBatch::new(
        context(rules, 7, 4),
        utxos.clone(),
        keys.clone(),
        stakes.clone(),
        &utxo_store,
        &key_store,
        stake_store.validator_reader(),
        stake_store.position_reader(),
        stake_store.pending_exit_reader(),
    );

    let receipts = batch
        .execute_ordered([
            CutStateOperation::Payment {
                registration: &payment,
                expected_anchor: payment_anchor.resolved(),
            },
            CutStateOperation::Stake {
                registration: &stake,
                expected_anchor: stake_anchor.payment().resolved(),
            },
        ])
        .unwrap();
    assert!(matches!(
        receipts[0],
        CutStateReceipt::Payment(receipt) if matches!(receipt.outcome(), PaymentOutcome::Applied(_))
    ));
    assert!(matches!(
        receipts[1],
        CutStateReceipt::Stake(receipt) if receipt.outcome() == StakeOutcome::NoEffect(StakeNoEffect::InputUnavailable)
    ));
    assert_eq!(receipts[0].effective_fee(), Some(payment.fee()));
    assert_eq!(receipts[1].effective_fee(), None);
    assert_eq!(
        batch.validator_registry_root(),
        stakes.validator_registry_root()
    );
    assert_eq!(batch.stake_state_root(), stakes.stake_state_root());
}

#[test]
fn an_output_to_the_burn_lock_leaves_the_supply() {
    let rules = rules(1);
    let funding = MlDsa65KeygenSeed::from_bytes([1; 32]);
    let recipient = MlDsa65KeygenSeed::from_bytes([5; 32]);
    let input = record(6, 100_000, &funding);
    let (utxos, mut utxo_store) = map_with(&[input]);
    let (keys, mut key_store) = empty_key_registry();
    let stakes = PosState::empty();
    let mut stake_store = PosMemoryNodeStore::default();
    let anchor = anchor_for(&utxos, &keys, 7);
    let burned = crate::TxOutput {
        amount: 30_000,
        lock: SpendLock::BURN,
    };
    let payment = crate::register_payment(
        signed_payment_outputs(
            rules,
            &[(&funding, input)],
            vec![burned, output(60_000, &recipient)],
            1,
            20,
            8,
        ),
        rules,
        anchor,
        &utxos,
        &utxo_store,
        &keys,
        &key_store,
    )
    .unwrap();
    let transaction_id = payment.transaction().transaction_id();
    let mut batch = CutStateBatch::new(
        context(rules, 7, 4),
        utxos.clone(),
        keys.clone(),
        stakes.clone(),
        &utxo_store,
        &key_store,
        stake_store.validator_reader(),
        stake_store.position_reader(),
        stake_store.pending_exit_reader(),
    );
    let receipts = batch
        .execute_ordered([CutStateOperation::Payment {
            registration: &payment,
            expected_anchor: anchor.resolved(),
        }])
        .unwrap();
    assert_eq!(receipts[0].effective_fee(), Some(payment.fee()));
    let update = batch.finish().unwrap();
    assert_eq!(update.burned_outputs(), 30_000);

    let (next_utxos, _, _) = update
        .apply_to_memory_stores(
            &utxos,
            &keys,
            &stakes,
            &mut utxo_store,
            &mut key_store,
            &mut stake_store,
        )
        .unwrap();
    let outpoint = |output_index| crate::OutPoint {
        transaction_id,
        output_index,
    };
    assert_eq!(next_utxos.get(&utxo_store, outpoint(0)).unwrap(), None);
    let kept = next_utxos.get(&utxo_store, outpoint(1)).unwrap().unwrap();
    assert_eq!(kept.amount(), 60_000);
    assert_eq!(next_utxos.total(&utxo_store).unwrap(), 60_000);
}

#[test]
fn ordered_execution_leaves_the_batch_unchanged_on_error() {
    let rules = rules(1);
    let sender = MlDsa65KeygenSeed::from_bytes([11; 32]);
    let recipient = MlDsa65KeygenSeed::from_bytes([12; 32]);
    let input = record(13, 100_000, &sender);
    let (utxos, utxo_store) = map_with(&[input]);
    let (keys, key_store) = empty_key_registry();
    let stakes = PosState::empty();
    let stake_store = PosMemoryNodeStore::default();
    let anchor = anchor_for(&utxos, &keys, 14);
    let other_anchor = anchor_for(&utxos, &keys, 15);
    let registration = crate::register_payment(
        signed_payment(
            rules,
            &[(&sender, input)],
            output(90_000, &recipient),
            1,
            20,
            16,
        ),
        rules,
        anchor,
        &utxos,
        &utxo_store,
        &keys,
        &key_store,
    )
    .unwrap();
    let mut batch = CutStateBatch::new(
        context(rules, 7, 4),
        utxos,
        keys,
        stakes,
        &utxo_store,
        &key_store,
        stake_store.validator_reader(),
        stake_store.position_reader(),
        stake_store.pending_exit_reader(),
    );
    let before = batch.clone().finish().unwrap();

    assert!(matches!(
        batch.execute_ordered([
            CutStateOperation::Payment {
                registration: &registration,
                expected_anchor: anchor.resolved(),
            },
            CutStateOperation::Payment {
                registration: &registration,
                expected_anchor: other_anchor.resolved(),
            },
        ]),
        Err(CutStateError::Payment(crate::PaymentError::AnchorMismatch))
    ));

    assert_eq!(batch.finish().unwrap(), before);
}

#[test]
fn canonical_order_is_reproducible_and_commits_every_state_root() {
    let rules = rules(1);
    let funding = MlDsa65KeygenSeed::from_bytes([11; 32]);
    let reward = MlDsa65KeygenSeed::from_bytes([13; 32]);
    let consensus = MlDsa65KeygenSeed::from_bytes([14; 32]);
    let input = record(15, 100_000, &funding);
    let (utxos, mut utxo_store) = map_with(&[input]);
    let (keys, mut key_store) = empty_key_registry();
    let stakes = PosState::empty();
    let mut stake_store = PosMemoryNodeStore::default();
    let anchor = stake_anchor(&utxos, &keys, &stakes, 16);
    let registration = register_stake(
        signed_register(
            rules, &funding, input, &funding, &reward, &consensus, true, 17,
        ),
        rules,
        anchor,
        &utxos,
        &keys,
        &stakes,
        &utxo_store,
        &key_store,
        &stake_store,
    );
    let mut first = CutStateBatch::new(
        context(rules, 7, 4),
        utxos.clone(),
        keys.clone(),
        stakes.clone(),
        &utxo_store,
        &key_store,
        stake_store.validator_reader(),
        stake_store.position_reader(),
        stake_store.pending_exit_reader(),
    );
    let first_receipts = first
        .execute_ordered([CutStateOperation::Stake {
            registration: &registration,
            expected_anchor: anchor.payment().resolved(),
        }])
        .unwrap();
    let first_update = first.finish().unwrap();

    let second_store = utxo_store.clone();
    let second_key_store = key_store.clone();
    let second_stake_store = stake_store.clone();
    let mut second = CutStateBatch::new(
        context(rules, 7, 4),
        utxos.clone(),
        keys.clone(),
        stakes.clone(),
        &second_store,
        &second_key_store,
        second_stake_store.validator_reader(),
        second_stake_store.position_reader(),
        second_stake_store.pending_exit_reader(),
    );
    let second_receipts = second
        .execute_ordered([CutStateOperation::Stake {
            registration: &registration,
            expected_anchor: anchor.payment().resolved(),
        }])
        .unwrap();
    let second_update = second.finish().unwrap();

    assert_eq!(first_receipts, second_receipts);
    assert_eq!(first_update, second_update);
    assert_ne!(first_update.utxo_root(), utxos.root());
    assert_ne!(first_update.key_registry_root(), keys.root());
    assert_ne!(
        first_update.validator_registry_root(),
        stakes.validator_registry_root()
    );
    assert_ne!(first_update.stake_state_root(), stakes.stake_state_root());

    let (next_utxos, next_keys, next_stakes) = first_update
        .apply_to_memory_stores(
            &utxos,
            &keys,
            &stakes,
            &mut utxo_store,
            &mut key_store,
            &mut stake_store,
        )
        .unwrap();
    assert_eq!(next_utxos.root(), first_update.utxo_root());
    assert_eq!(next_keys.root(), first_update.key_registry_root());
    assert_eq!(
        next_stakes.validator_registry_root(),
        first_update.validator_registry_root()
    );
    assert_eq!(
        next_stakes.stake_state_root(),
        first_update.stake_state_root()
    );
    assert!(!first_update.state_nodes().unwrap().is_empty());
}
