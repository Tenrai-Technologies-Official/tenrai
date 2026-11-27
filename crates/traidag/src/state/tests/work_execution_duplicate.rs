use super::*;
use crate::pos::PosMemoryNodeStore;
use crate::state::payment_test_support::{
    empty_key_registry, map_with, output, payment_batch_for_profile, record, signed_payment,
};
use crate::{
    CommitteeLimits, ExecutionSet, FinalizedAnchorDescriptor, FinalizedAnchorIndex, FinalizedHead,
    OutPoint, ParentSet, PaymentNoEffect, PaymentOutcome, PaymentRules, PosState,
    RegistrationQueue, ResolvedFinalizedState, ResolvedWorkAnchor, RewardLock, StateCommitment,
    Target, TenQCache, UtxoSource, WorkBody,
};
use tenrai_auth::MlDsa65KeygenSeed;
use tenrai_primitives::Hash384;

fn payment_envelope(
    rules: crate::ExecutionRules,
    body: WorkBody,
    work_ref: Hash384,
    marker: u8,
) -> WorkEnvelope {
    let header = WorkHeader::new(
        rules.chain_id(),
        work_ref,
        body.parents_root(),
        body.payload_root(),
        u32::try_from(body.encode().len()).unwrap(),
        rules.work_mass().payload_mass(&body).unwrap(),
        RewardLock::key_mldsa65([marker; 40]).unwrap(),
        [marker; 32],
        [marker.wrapping_add(1); 32],
    )
    .unwrap();
    WorkEnvelope::new(header, body)
}

fn execution(artifacts: &[WorkEnvelope]) -> ExecutionSet {
    let mut block_ids: Vec<_> = artifacts.iter().map(WorkEnvelope::block_id).collect();
    block_ids.sort_unstable();
    ExecutionSet::new(block_ids).unwrap()
}

#[test]
fn duplicate_signed_payment_across_work_blocks_has_one_canonical_effect() {
    let profile = crate::cut::profile_tests::profile(CommitteeLimits {
        max_active_validators: 64,
        required_coverage_bps: 8_000,
    });
    let rules = profile.execution_rules();
    let payment_rules = PaymentRules::from_execution_rules(rules);
    let sender = MlDsa65KeygenSeed::from_bytes([61; 32]);
    let recipient = MlDsa65KeygenSeed::from_bytes([62; 32]);
    let input = record(63, 100_000, &sender);
    let (utxos, mut utxo_store) = map_with(&[input]);
    let (key_registry, mut key_store) = empty_key_registry();
    let stakes = PosState::empty();
    let mut stake_store = PosMemoryNodeStore::default();
    let anchor_height = 4;
    let registration_height = anchor_height + 1;
    let anchor_cut_id = Hash384([64; 48]);
    let target = Target::from_be_bytes([u8::MAX; 32]).unwrap();
    let anchor = ResolvedWorkAnchor::test_anchor_with(
        rules.chain_id(),
        anchor_cut_id,
        anchor_height,
        target,
        profile.admission().profile_id(),
        rules.work_profile_id(),
    );
    let transaction = signed_payment(
        payment_rules,
        &[(&sender, input)],
        output(90_000, &recipient),
        registration_height,
        registration_height,
        65,
    );
    let body = WorkBody::new(
        ParentSet::new(Vec::new()).unwrap(),
        vec![transaction.clone()],
        rules.work_body(),
    )
    .unwrap();
    let first = payment_envelope(rules, body.clone(), anchor_cut_id, 66);
    let second = payment_envelope(rules, body, anchor_cut_id, 67);
    assert_ne!(first.block_id(), second.block_id());

    let cache = TenQCache::prepare(rules.tenq_anchor(anchor).unwrap()).unwrap();
    let first_registered = crate::RegisteredWork::admit(
        registration_height,
        first.header(),
        first.body(),
        anchor,
        rules,
        &cache,
    )
    .unwrap();
    let second_registered = crate::RegisteredWork::admit(
        registration_height,
        second.header(),
        second.body(),
        anchor,
        rules,
        &cache,
    )
    .unwrap();
    let queue = RegistrationQueue::default()
        .after_execution_and_registration(
            0,
            Hash384([68; 48]),
            registration_height,
            vec![first_registered, second_registered],
            profile.queue_limits(),
        )
        .unwrap();
    let state = StateCommitment::new(
        rules.protocol_version(),
        anchor_height,
        utxos.commitment(&utxo_store).unwrap(),
        queue.root(),
        crate::AvailabilityQueue::empty_root(),
        Hash384([69; 48]),
        stakes.validator_registry_root(),
        key_registry.root(),
        stakes.stake_state_root(),
        stakes.pending_exit_root(),
        Hash384([70; 48]),
        Hash384([71; 48]),
        Hash384([72; 48]),
        Hash384([73; 48]),
        Hash384([74; 48]),
        Hash384([75; 48]),
        Hash384([76; 48]),
        profile.params_hash(),
    );
    let head = FinalizedHead::test_head(
        rules.chain_id(),
        rules.protocol_version(),
        anchor_height,
        anchor_cut_id,
        state.root(),
        Hash384([77; 48]),
        profile.params_hash(),
    );
    let descriptor = FinalizedAnchorDescriptor::new(
        anchor_cut_id,
        anchor_height,
        anchor_cut_id,
        target,
        profile.registration_window_version(),
        profile.operating_work().registration_window_heights(),
        profile.controller_segment_id(),
        profile.admission().profile_id(),
        rules.work_profile_id(),
    )
    .unwrap();
    let predecessor = ResolvedFinalizedState::new(profile.into(), head, state).unwrap();
    let mut anchors = FinalizedAnchorIndex::new(rules.chain_id()).unwrap();
    anchors.restore(head, descriptor).unwrap();
    let resolved_anchor = anchors.resolve(anchor_cut_id, registration_height).unwrap();

    let historical = HistoricalAnchorStates::new([HistoricalAnchorState::new(
        resolved_anchor,
        predecessor,
        &utxos,
        &key_registry,
        &stakes,
        &utxo_store,
        &key_store,
        stake_store.validator_reader(),
        stake_store.position_reader(),
    )
    .unwrap()])
    .unwrap();
    let artifacts = WorkArtifacts::for_execution(
        &execution(&[first.clone(), second.clone()]),
        [second, first],
    )
    .unwrap();
    let caches = TenQExecutionCaches::new([cache]).unwrap();
    let prepare = |workers| {
        PreparedTransparentExecution::prepare(
            profile.into(),
            profile
                .epoch_rules()
                .epoch_at_finalized_height(predecessor.head().height() + 1),
            predecessor,
            &queue,
            profile.execution_limits(),
            &anchors,
            &artifacts,
            &historical,
            &caches,
            workers,
        )
        .unwrap()
    };
    let prepared = prepare(1);
    // Threads preparing the blocks side by side still mark the later copy as the duplicate.
    assert_eq!(prepare(4), prepared);

    assert_eq!(prepared.works().len(), 2);
    assert!(matches!(
        prepared.works()[0].operations(),
        [PreparedTransparentOperation::Payment(_)]
    ));
    assert!(matches!(
        prepared.works()[1].operations(),
        [PreparedTransparentOperation::DuplicatePayment(transaction_id)]
            if *transaction_id == transaction.transaction_id()
    ));

    let mut batch = payment_batch_for_profile(
        profile,
        registration_height,
        utxos.clone(),
        key_registry.clone(),
        &utxo_store,
        &key_store,
        &stake_store,
    );
    let receipts = prepared.execute(&mut batch).unwrap();
    assert!(matches!(
        receipts[0].receipts(),
        [CutStateReceipt::Payment(receipt)] if matches!(receipt.outcome(), PaymentOutcome::Applied(_))
    ));
    assert!(matches!(
        receipts[1].receipts(),
        [CutStateReceipt::Payment(receipt)]
            if receipt.transaction_id() == transaction.transaction_id()
                && receipt.outcome() == PaymentOutcome::NoEffect(PaymentNoEffect::DuplicateCanonical)
    ));

    let update = batch.finish().unwrap();
    assert_eq!(update.totals().total_atoms(), 10_000);
    assert_eq!(update.utxo_updates().len(), 1);
    assert_eq!(update.key_registry_updates().len(), 1);
    let (next, _, _) = update
        .apply_to_memory_stores(
            &utxos,
            &key_registry,
            &stakes,
            &mut utxo_store,
            &mut key_store,
            &mut stake_store,
        )
        .unwrap();
    assert_eq!(next.get(&utxo_store, input.outpoint()), Ok(None));
    let created = next
        .get(
            &utxo_store,
            OutPoint {
                transaction_id: transaction.transaction_id(),
                output_index: 0,
            },
        )
        .unwrap()
        .unwrap();
    assert_eq!(created.amount(), 90_000);
    assert_eq!(created.source(), UtxoSource::Regular);
    assert_eq!(next.total(&utxo_store), Ok(90_000));
}

#[test]
fn parallel_work_conflicting_spends_apply_only_the_canonical_winner() {
    let profile = crate::cut::profile_tests::profile(CommitteeLimits {
        max_active_validators: 64,
        required_coverage_bps: 8_000,
    });
    let rules = profile.execution_rules();
    let payment_rules = PaymentRules::from_execution_rules(rules);
    let sender = MlDsa65KeygenSeed::from_bytes([81; 32]);
    let first_recipient = MlDsa65KeygenSeed::from_bytes([82; 32]);
    let second_recipient = MlDsa65KeygenSeed::from_bytes([83; 32]);
    let input = record(84, 100_000, &sender);
    let (utxos, mut utxo_store) = map_with(&[input]);
    let (key_registry, mut key_store) = empty_key_registry();
    let stakes = PosState::empty();
    let mut stake_store = PosMemoryNodeStore::default();
    let anchor_height = 4;
    let registration_height = anchor_height + 1;
    let anchor_cut_id = Hash384([85; 48]);
    let target = Target::from_be_bytes([u8::MAX; 32]).unwrap();
    let anchor = ResolvedWorkAnchor::test_anchor_with(
        rules.chain_id(),
        anchor_cut_id,
        anchor_height,
        target,
        profile.admission().profile_id(),
        rules.work_profile_id(),
    );
    let first_transaction = signed_payment(
        payment_rules,
        &[(&sender, input)],
        output(90_000, &first_recipient),
        registration_height,
        registration_height,
        86,
    );
    let second_transaction = signed_payment(
        payment_rules,
        &[(&sender, input)],
        output(89_000, &second_recipient),
        registration_height,
        registration_height,
        87,
    );
    let first_body = WorkBody::new(
        ParentSet::new(Vec::new()).unwrap(),
        vec![first_transaction.clone()],
        rules.work_body(),
    )
    .unwrap();
    let second_body = WorkBody::new(
        ParentSet::new(Vec::new()).unwrap(),
        vec![second_transaction.clone()],
        rules.work_body(),
    )
    .unwrap();
    let first = payment_envelope(rules, first_body, anchor_cut_id, 88);
    let second = payment_envelope(rules, second_body, anchor_cut_id, 89);

    let cache = TenQCache::prepare(rules.tenq_anchor(anchor).unwrap()).unwrap();
    let first_registered = crate::RegisteredWork::admit(
        registration_height,
        first.header(),
        first.body(),
        anchor,
        rules,
        &cache,
    )
    .unwrap();
    let second_registered = crate::RegisteredWork::admit(
        registration_height,
        second.header(),
        second.body(),
        anchor,
        rules,
        &cache,
    )
    .unwrap();
    let queue = RegistrationQueue::default()
        .after_execution_and_registration(
            0,
            Hash384([90; 48]),
            registration_height,
            vec![first_registered, second_registered],
            profile.queue_limits(),
        )
        .unwrap();
    let state = StateCommitment::new(
        rules.protocol_version(),
        anchor_height,
        utxos.commitment(&utxo_store).unwrap(),
        queue.root(),
        crate::AvailabilityQueue::empty_root(),
        Hash384([91; 48]),
        stakes.validator_registry_root(),
        key_registry.root(),
        stakes.stake_state_root(),
        stakes.pending_exit_root(),
        Hash384([92; 48]),
        Hash384([93; 48]),
        Hash384([94; 48]),
        Hash384([95; 48]),
        Hash384([96; 48]),
        Hash384([97; 48]),
        Hash384([98; 48]),
        profile.params_hash(),
    );
    let head = FinalizedHead::test_head(
        rules.chain_id(),
        rules.protocol_version(),
        anchor_height,
        anchor_cut_id,
        state.root(),
        Hash384([99; 48]),
        profile.params_hash(),
    );
    let descriptor = FinalizedAnchorDescriptor::new(
        anchor_cut_id,
        anchor_height,
        anchor_cut_id,
        target,
        profile.registration_window_version(),
        profile.operating_work().registration_window_heights(),
        profile.controller_segment_id(),
        profile.admission().profile_id(),
        rules.work_profile_id(),
    )
    .unwrap();
    let predecessor = ResolvedFinalizedState::new(profile.into(), head, state).unwrap();
    let mut anchors = FinalizedAnchorIndex::new(rules.chain_id()).unwrap();
    anchors.restore(head, descriptor).unwrap();
    let resolved_anchor = anchors.resolve(anchor_cut_id, registration_height).unwrap();

    let historical = HistoricalAnchorStates::new([HistoricalAnchorState::new(
        resolved_anchor,
        predecessor,
        &utxos,
        &key_registry,
        &stakes,
        &utxo_store,
        &key_store,
        stake_store.validator_reader(),
        stake_store.position_reader(),
    )
    .unwrap()])
    .unwrap();
    let execution_set = execution(&[first.clone(), second.clone()]);
    let execution_id = execution_set.execution_id(
        rules.chain_id(),
        rules.protocol_version(),
        registration_height,
        predecessor.head().cut_id(),
    );
    let canonical_order = execution_set.ordered(execution_id);
    let (expected_winner, expected_loser) = if canonical_order[0] == first.block_id() {
        (
            first_transaction.transaction_id(),
            second_transaction.transaction_id(),
        )
    } else {
        (
            second_transaction.transaction_id(),
            first_transaction.transaction_id(),
        )
    };
    let caches = TenQExecutionCaches::new([cache]).unwrap();
    let mut baseline = None;
    for (registrations, envelopes) in [
        (
            [first_registered, second_registered],
            [second.clone(), first.clone()],
        ),
        ([second_registered, first_registered], [first, second]),
    ] {
        let arrival_queue = RegistrationQueue::default()
            .after_execution_and_registration(
                0,
                Hash384([90; 48]),
                registration_height,
                registrations.to_vec(),
                profile.queue_limits(),
            )
            .unwrap();
        assert_eq!(
            arrival_queue, queue,
            "registration arrival cannot change the queue"
        );
        let artifacts = WorkArtifacts::for_execution(&execution_set, envelopes).unwrap();
        for workers in [1, 4] {
            let prepared = PreparedTransparentExecution::prepare(
                profile.into(),
                profile
                    .epoch_rules()
                    .epoch_at_finalized_height(predecessor.head().height() + 1),
                predecessor,
                &arrival_queue,
                profile.execution_limits(),
                &anchors,
                &artifacts,
                &historical,
                &caches,
                workers,
            )
            .unwrap();
            assert_eq!(prepared.execution_id(), execution_id);
            assert_eq!(
                prepared
                    .works()
                    .iter()
                    .map(|work| work.block_id())
                    .collect::<Vec<_>>(),
                canonical_order,
            );
            assert!(prepared.works().iter().all(|work| matches!(
                work.operations(),
                [PreparedTransparentOperation::Payment(_)]
            )));

            let mut batch = payment_batch_for_profile(
                profile,
                registration_height,
                utxos.clone(),
                key_registry.clone(),
                &utxo_store,
                &key_store,
                &stake_store,
            );
            let receipts = prepared.execute(&mut batch).unwrap();
            assert!(matches!(
                receipts[0].receipts(),
                [CutStateReceipt::Payment(payment)]
                    if payment.transaction_id() == expected_winner
                        && matches!(payment.outcome(), PaymentOutcome::Applied(_))
            ));
            assert!(matches!(
                receipts[1].receipts(),
                [CutStateReceipt::Payment(payment)]
                    if payment.transaction_id() == expected_loser
                        && payment.outcome() == PaymentOutcome::NoEffect(PaymentNoEffect::InputUnavailable)
            ));
            let update = batch.finish().unwrap();
            if let Some((expected_receipts, expected_update)) = &baseline {
                assert_eq!(
                    &receipts, expected_receipts,
                    "arrival and workers cannot change receipts"
                );
                assert_eq!(
                    &update, expected_update,
                    "arrival and workers cannot change any state or fee"
                );
            } else {
                baseline = Some((receipts, update));
            }
        }
    }
    let (receipts, update) = baseline.expect("both arrival orders execute");
    let mut applied = None;
    let mut unavailable = None;
    for receipt in receipts.iter().flat_map(TransparentWorkReceipt::receipts) {
        let CutStateReceipt::Payment(payment) = receipt else {
            panic!("parallel payment test produced a stake receipt");
        };
        match payment.outcome() {
            PaymentOutcome::Applied(_) => applied = Some(payment.transaction_id()),
            PaymentOutcome::NoEffect(PaymentNoEffect::InputUnavailable) => {
                unavailable = Some(payment.transaction_id())
            }
            outcome => panic!("unexpected parallel payment outcome: {outcome:?}"),
        }
    }
    let applied = applied.expect("one conflicting payment must apply");
    let unavailable = unavailable.expect("one conflicting payment must lose");
    assert_eq!(applied, expected_winner);
    assert_eq!(unavailable, expected_loser);
    assert_ne!(applied, unavailable);
    assert!(
        [
            first_transaction.transaction_id(),
            second_transaction.transaction_id()
        ]
        .contains(&applied)
    );
    assert!(
        [
            first_transaction.transaction_id(),
            second_transaction.transaction_id()
        ]
        .contains(&unavailable)
    );

    let (amount, fee) = if applied == first_transaction.transaction_id() {
        (90_000, 10_000)
    } else {
        (89_000, 11_000)
    };
    assert_eq!(update.totals().total_atoms(), fee);
    assert_eq!(update.utxo_updates().len(), 1);
    let (next, _, _) = update
        .apply_to_memory_stores(
            &utxos,
            &key_registry,
            &stakes,
            &mut utxo_store,
            &mut key_store,
            &mut stake_store,
        )
        .unwrap();
    assert_eq!(next.get(&utxo_store, input.outpoint()), Ok(None));
    let created = next
        .get(
            &utxo_store,
            OutPoint {
                transaction_id: applied,
                output_index: 0,
            },
        )
        .unwrap()
        .unwrap();
    assert_eq!(created.amount(), amount);
    assert_eq!(next.total(&utxo_store), Ok(amount));
    assert_eq!(
        amount + fee,
        input.amount(),
        "the winner conserves every atom"
    );
    assert_eq!(
        next.get(
            &utxo_store,
            OutPoint {
                transaction_id: unavailable,
                output_index: 0
            }
        ),
        Ok(None),
        "the losing candidate creates no output",
    );
}
