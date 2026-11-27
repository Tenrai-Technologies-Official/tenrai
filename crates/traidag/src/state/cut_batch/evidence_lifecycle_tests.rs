use super::*;

fn delegation_context(rules: crate::PaymentRules, height: u64) -> StakeExecutionContext {
    StakeExecutionContext::for_test(
        rules,
        height,
        UnbondingPolicy::new(2, 1).unwrap(),
        EpochRules::new(3, 2).unwrap(),
        EpochSnapshotLimits::new(1, 4, 4, 4).unwrap(),
    )
    .unwrap()
}

fn signed_bond(
    rules: crate::PaymentRules,
    owner: &MlDsa65KeygenSeed,
    input: crate::UtxoRecord,
    validator_id: Hash384,
    amount: u128,
    marker: u8,
) -> WireTransaction {
    let lock = SpendLock::for_mldsa65(owner.public_key().as_bytes());
    let operation = NativeOperation::Bond {
        validator_id,
        owner_lock: lock,
        reward_lock: lock,
        amount,
    };
    let body = TransactionBody::new(
        rules.protocol_version(),
        rules.chain_id(),
        rules.ledger().hash(),
        operation.transaction_type(),
        1,
        20,
        vec![input.outpoint()],
        vec![output(80_000, owner)],
        Some(operation),
        limits(),
    )
    .unwrap();
    let input_signature = owner
        .sign(
            body.spend_message(0, input.amount(), input.lock())
                .unwrap()
                .as_bytes(),
            SPEND_CONTEXT,
            [marker; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
        )
        .unwrap();
    let owner_signature = owner
        .sign(
            body.operation_authorization_message(1).as_bytes(),
            OPERATION_CONTEXT,
            [marker.wrapping_add(1); ML_DSA65_SIGNING_RANDOMNESS_BYTES],
        )
        .unwrap();
    WireTransaction::new(
        body,
        vec![
            Witness::inline(owner.public_key().to_bytes(), input_signature.to_bytes()),
            Witness::inline(owner.public_key().to_bytes(), owner_signature.to_bytes()),
        ],
        limits(),
    )
    .unwrap()
}

fn signed_withdraw(
    rules: crate::PaymentRules,
    owner: &MlDsa65KeygenSeed,
    input: crate::UtxoRecord,
    position_id: Hash384,
    expected_position_nonce: u64,
    marker: u8,
) -> WireTransaction {
    let operation = NativeOperation::Withdraw {
        position_id,
        expected_position_nonce,
    };
    let body = TransactionBody::new(
        rules.protocol_version(),
        rules.chain_id(),
        rules.ledger().hash(),
        operation.transaction_type(),
        1,
        20,
        vec![input.outpoint()],
        vec![output(90_000, owner)],
        Some(operation),
        limits(),
    )
    .unwrap();
    let input_signature = owner
        .sign(
            body.spend_message(0, input.amount(), input.lock())
                .unwrap()
                .as_bytes(),
            SPEND_CONTEXT,
            [marker; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
        )
        .unwrap();
    let owner_signature = owner
        .sign(
            body.operation_authorization_message(1).as_bytes(),
            OPERATION_CONTEXT,
            [marker.wrapping_add(1); ML_DSA65_SIGNING_RANDOMNESS_BYTES],
        )
        .unwrap();
    WireTransaction::new(
        body,
        vec![
            Witness::inline(owner.public_key().to_bytes(), input_signature.to_bytes()),
            Witness::inline(owner.public_key().to_bytes(), owner_signature.to_bytes()),
        ],
        limits(),
    )
    .unwrap()
}

#[test]
fn verified_equivocation_is_atomically_slashed_and_delegation_remains_withdrawable() {
    let rules = rules(1);
    let reporter = MlDsa65KeygenSeed::from_bytes([252; 32]);
    let delegator = MlDsa65KeygenSeed::from_bytes([251; 32]);
    let (initial_stakes, mut stake_store, validator_id) = indexed_evidence_state();
    let self_bond_position_id = initial_stakes
        .validator(stake_store.validator_reader(), validator_id)
        .unwrap()
        .unwrap()
        .self_bond_position_id();
    let bond_input = record(250, 100_000, &delegator);
    let evidence_input = record(253, 100_000, &reporter);
    let withdrawal_input = record(254, 100_000, &delegator);
    let (initial_utxos, mut utxo_store) = map_with(&[bond_input, evidence_input, withdrawal_input]);
    let (initial_keys, mut key_store) = empty_key_registry();
    let bond_transaction = signed_bond(rules, &delegator, bond_input, validator_id, 2_500, 1);
    let delegation_position_id =
        crate::stake_position_id(rules.chain_id(), bond_transaction.transaction_id(), 0);
    let bond_anchor = stake_anchor(&initial_utxos, &initial_keys, &initial_stakes, 2);
    let bond = register_stake(
        bond_transaction,
        rules,
        bond_anchor,
        &initial_utxos,
        &initial_keys,
        &initial_stakes,
        &utxo_store,
        &key_store,
        &stake_store,
    );
    let (utxos, keys, stakes) = {
        let mut batch = CutStateBatch::new(
            delegation_context(rules, 9),
            initial_utxos.clone(),
            initial_keys.clone(),
            initial_stakes.clone(),
            &utxo_store,
            &key_store,
            stake_store.validator_reader(),
            stake_store.position_reader(),
            stake_store.pending_exit_reader(),
        );
        let receipt = batch
            .execute_stake(&bond, bond_anchor.payment().resolved())
            .unwrap();
        assert!(
            matches!(receipt.outcome(), StakeOutcome::Applied(_)),
            "{:?}",
            receipt.outcome()
        );
        batch
            .finish()
            .unwrap()
            .apply_to_memory_stores(
                &initial_utxos,
                &initial_keys,
                &initial_stakes,
                &mut utxo_store,
                &mut key_store,
                &mut stake_store,
            )
            .unwrap()
    };
    let anchor = stake_anchor(&utxos, &keys, &stakes, 255);
    let proof = verified_evidence(rules, validator_id, 1);
    let evidence = register_evidence(
        signed_evidence(
            rules,
            &reporter,
            evidence_input,
            proof.evidence().clone(),
            2,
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

    let update = {
        let mut batch = CutStateBatch::new(
            delegation_context(rules, 10),
            utxos.clone(),
            keys.clone(),
            stakes.clone(),
            &utxo_store,
            &key_store,
            stake_store.validator_reader(),
            stake_store.position_reader(),
            stake_store.pending_exit_reader(),
        );
        let receipt = batch
            .execute_stake(&evidence, anchor.payment().resolved())
            .unwrap();
        assert!(matches!(receipt.outcome(), StakeOutcome::Applied(_)));
        batch.finish().unwrap()
    };
    assert_eq!(update.slashed_principal(), 10_250);
    assert_eq!(update.applied_slashes().len(), 1);
    assert_eq!(update.applied_slashes()[0].burned_principal_atoms(), 10_250);

    let (utxos, keys, stakes) = update
        .apply_to_memory_stores(
            &utxos,
            &keys,
            &stakes,
            &mut utxo_store,
            &mut key_store,
            &mut stake_store,
        )
        .unwrap();
    assert_eq!(
        stakes
            .validator(stake_store.validator_reader(), validator_id)
            .unwrap(),
        None
    );
    assert_eq!(
        stakes
            .position(stake_store.position_reader(), self_bond_position_id)
            .unwrap(),
        None
    );
    let delegation = stakes
        .position(stake_store.position_reader(), delegation_position_id)
        .unwrap()
        .unwrap();
    assert_eq!(delegation.principal_atoms(), 2_250);
    assert_eq!(
        delegation.lifecycle(),
        StakePositionLifecycle::DetachedUnbonding {
            exit_request_height: 10,
            detached_at_height: 10,
            withdrawable_after_finalized_cut: 12,
        }
    );

    let withdrawal_anchor = stake_anchor(&utxos, &keys, &stakes, 3);
    let withdrawal = register_stake(
        signed_withdraw(
            rules,
            &delegator,
            withdrawal_input,
            delegation_position_id,
            delegation.position_nonce(),
            4,
        ),
        rules,
        withdrawal_anchor,
        &utxos,
        &keys,
        &stakes,
        &utxo_store,
        &key_store,
        &stake_store,
    );
    assert_eq!(withdrawal.released_principal(), 2_250);
    let withdrawal_update = {
        let mut batch = CutStateBatch::new(
            delegation_context(rules, 12),
            utxos.clone(),
            keys.clone(),
            stakes.clone(),
            &utxo_store,
            &key_store,
            stake_store.validator_reader(),
            stake_store.position_reader(),
            stake_store.pending_exit_reader(),
        );
        assert!(matches!(
            batch.execute_stake(&withdrawal, withdrawal_anchor.payment().resolved()),
            Ok(receipt) if matches!(receipt.outcome(), StakeOutcome::Applied(_))
        ));
        batch.finish().unwrap()
    };
    let (_, _, claimed) = withdrawal_update
        .apply_to_memory_stores(
            &utxos,
            &keys,
            &stakes,
            &mut utxo_store,
            &mut key_store,
            &mut stake_store,
        )
        .unwrap();
    assert_eq!(
        claimed.position(stake_store.position_reader(), delegation_position_id),
        Ok(None)
    );
}
