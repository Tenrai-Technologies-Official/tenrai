use super::*;

#[test]
fn many_unfinalized_views_keep_a_bounded_journal_and_both_locked_artifacts() {
    let path = test_directory("availability-open-height-view-budget");
    let store = reopen(&path);
    let outcome = outcome_at(7, 11, hash(6), hash(7));
    let context = outcome.context();
    let payload = vec![0x5a; crate::MAX_AVAILABILITY_PROPOSAL_INTENT_PAYLOAD_BYTES];
    for view in 0_u64..160 {
        store
            .reserve_availability_proposal(
                rules(),
                1,
                AvailabilityProposalIntentSlot::from_context(context, view),
                &payload,
            )
            .unwrap();
        for phase in [
            AvailabilityVotePhase::Prevote,
            AvailabilityVotePhase::Precommit,
        ] {
            store
                .reserve_availability_vote(rules(), 1, &outcome, vote_body(&outcome, view, phase))
                .unwrap();
        }
        checkpoint(
            &store,
            context,
            view,
            (view >= 1).then_some(1),
            (view >= 3).then_some(3),
        );
        let floor = view.saturating_sub(31);
        let removed = store
            .prune_availability_intents_before_view(rules(), 1, context, floor, 96)
            .unwrap();
        assert!(removed <= 3);
        let (count, bytes) = journal_size(&store);
        assert!(count <= 3 * 34, "{count} records at view {view}");
        assert!(
            bytes < 3 * 1024 * 1024,
            "{bytes} live journal bytes at view {view}"
        );
    }
    for view in [1, 3, 159] {
        let slot = AvailabilityProposalIntentSlot::from_context(context, view);
        assert_eq!(
            store
                .availability_proposal_intent(rules(), 1, slot)
                .unwrap()
                .unwrap()
                .payload(),
            payload
        );
        // Replaying exactly what was already authorized remains safe below the floor.
        store
            .reserve_availability_proposal(rules(), 1, slot, &payload)
            .unwrap();
        assert!(matches!(
            store.reserve_availability_proposal(rules(), 1, slot, b"changed"),
            Err(AvailabilitySignerSafetyStoreError::ProposalEquivocation)
        ));
    }
    assert_eq!(store.prune_availability_signer_safety(10, 11).unwrap(), 0);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_synced_floor_survives_restart_and_forbids_recreating_pruned_slots() {
    let path = test_directory("availability-view-floor-restart");
    let outcome = outcome_at(7, 11, hash(6), hash(7));
    let context = outcome.context();
    let old = vote_body(&outcome, 2, AvailabilityVotePhase::Precommit);
    let old_proposal = AvailabilityProposalIntentSlot::from_context(context, 2);
    let store = reopen(&path);
    store
        .reserve_availability_vote(rules(), 1, &outcome, old)
        .unwrap();
    store
        .reserve_availability_proposal(rules(), 1, old_proposal, b"old")
        .unwrap();
    checkpoint(&store, context, 64, None, None);
    assert_eq!(
        store
            .prune_availability_intents_before_view(rules(), 1, context, 33, 1)
            .unwrap(),
        1
    );
    // A bounded pass can leave an old exact record, but never authorizes a different body.
    store
        .reserve_availability_vote(rules(), 1, &outcome, old)
        .unwrap();
    let other = outcome_at(8, 11, hash(6), hash(7));
    assert!(matches!(
        store.reserve_availability_vote(
            rules(),
            1,
            &other,
            vote_body(&other, 2, AvailabilityVotePhase::Precommit)
        ),
        Err(AvailabilitySignerSafetyStoreError::Equivocation)
    ));
    assert_eq!(
        store
            .prune_availability_intents_before_view(rules(), 1, context, 33, 96)
            .unwrap(),
        1
    );
    let sequence = store.db.latest_sequence_number();
    assert_eq!(
        store
            .prune_availability_intents_before_view(rules(), 1, context, 33, 96)
            .unwrap(),
        0
    );
    assert_eq!(store.db.latest_sequence_number(), sequence);
    assert_eq!(
        store
            .prune_availability_intents_before_view(rules(), 1, context, 34, 96)
            .unwrap(),
        0
    );
    assert!(store.db.latest_sequence_number() > sequence);
    drop(store);
    let store = reopen(&path);
    assert!(matches!(
        store.reserve_availability_proposal(
            rules(),
            1,
            AvailabilityProposalIntentSlot::from_context(context, 33),
            b"new"
        ),
        Err(AvailabilitySignerSafetyStoreError::StaleView)
    ));
    assert!(matches!(
        store.reserve_availability_proposal(rules(), 1, old_proposal, b"new"),
        Err(AvailabilitySignerSafetyStoreError::StaleView)
    ));
    assert!(matches!(
        store.availability_proposal_intent(rules(), 1, old_proposal),
        Err(AvailabilitySignerSafetyStoreError::StaleView)
    ));
    assert!(matches!(
        store.reserve_availability_vote(rules(), 1, &outcome, old),
        Err(AvailabilitySignerSafetyStoreError::StaleView)
    ));
    assert!(matches!(
        store.availability_vote_intent(rules(), 1, vote_slot(&outcome, old)),
        Err(AvailabilitySignerSafetyStoreError::StaleView)
    ));
    // Current slots and another signer remain independent.
    store
        .reserve_availability_vote(
            rules(),
            1,
            &outcome,
            vote_body(&outcome, 64, AvailabilityVotePhase::Precommit),
        )
        .unwrap();
    store
        .reserve_availability_vote(rules(), 2, &outcome, old)
        .unwrap();
    checkpoint(&store, context, 10, None, None);
    assert!(matches!(
        store.prune_availability_intents_before_view(rules(), 1, context, 0, 96),
        Err(AvailabilitySignerSafetyStoreError::InvalidViewFloor)
    ));
    let future = outcome_at(9, 12, hash(6), hash(7));
    checkpoint(&store, future.context(), 0, None, None);
    store
        .prune_availability_intents_before_view(rules(), 1, future.context(), 0, 96)
        .unwrap();
    assert!(matches!(
        store.reserve_availability_vote(rules(), 1, &outcome, old),
        Err(AvailabilitySignerSafetyStoreError::StaleView)
    ));
    drop(store);
    remove_test_directory(path);
}

#[test]
fn view_floor_requires_matching_checkpoint_rules_and_full_predecessor_context() {
    let path = test_directory("availability-view-floor-context");
    let store = reopen(&path);
    let outcome = outcome_at(7, 11, hash(6), hash(7));
    let context = outcome.context();
    assert!(matches!(
        store.prune_availability_intents_before_view(rules(), 1, context, 1, 96),
        Err(AvailabilitySignerSafetyStoreError::InvalidViewFloor)
    ));
    checkpoint(&store, context, 64, None, None);
    assert!(matches!(
        store.prune_availability_intents_before_view(rules(), 1, context, 65, 96),
        Err(AvailabilitySignerSafetyStoreError::InvalidViewFloor)
    ));
    assert!(matches!(
        store.prune_availability_intents_before_view(
            RuleSetId {
                params_hash: hash(99),
                ..rules()
            },
            1,
            context,
            33,
            96
        ),
        Err(AvailabilitySignerSafetyStoreError::WrongParameters)
    ));
    assert_eq!(
        store
            .prune_availability_intents_before_view(rules(), 1, context, 33, 0)
            .unwrap(),
        0
    );
    store
        .prune_availability_intents_before_view(rules(), 1, context, 33, 96)
        .unwrap();
    for (state, queue) in [(hash(98), hash(7)), (hash(6), hash(98))] {
        let foreign = outcome_at(7, 11, state, queue);
        assert!(matches!(
            store.prune_availability_intents_before_view(rules(), 1, foreign.context(), 34, 96),
            Err(AvailabilitySignerSafetyStoreError::InvalidViewFloor)
        ));
        assert!(matches!(
            store.reserve_availability_vote(
                rules(),
                1,
                &foreign,
                vote_body(&foreign, 64, AvailabilityVotePhase::Precommit)
            ),
            Err(AvailabilitySignerSafetyStoreError::InvalidViewFloor)
        ));
        assert!(matches!(
            store.reserve_availability_proposal(
                rules(),
                1,
                AvailabilityProposalIntentSlot::from_context(foreign.context(), 64),
                b"foreign"
            ),
            Err(AvailabilitySignerSafetyStoreError::InvalidViewFloor)
        ));
    }
    assert_eq!(journal_size(&store).0, 0);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_failed_floor_sync_cannot_delete_the_old_equivocation_guard() {
    let path = test_directory("availability-view-floor-sync-failure");
    let store = reopen(&path);
    let outcome = outcome_at(7, 11, hash(6), hash(7));
    let context = outcome.context();
    let slot = AvailabilityProposalIntentSlot::from_context(context, 2);
    store
        .reserve_availability_proposal(rules(), 1, slot, b"original")
        .unwrap();
    checkpoint(&store, context, 64, None, None);
    super::super::DURABILITY_TEST_HOOK.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(|| {
            Err(super::super::StoreError::DurabilityLockPoisoned)
        }))
    });
    assert!(matches!(
        store.prune_availability_intents_before_view(rules(), 1, context, 33, 96),
        Err(AvailabilitySignerSafetyStoreError::Storage(_))
    ));
    assert!(store.has_logged_records());
    assert_eq!(journal_size(&store).0, 1);
    assert!(matches!(
        store.reserve_availability_proposal(rules(), 1, slot, b"conflict"),
        Err(AvailabilitySignerSafetyStoreError::ProposalEquivocation)
    ));
    drop(store);
    let store = reopen(&path);
    assert_eq!(
        store
            .availability_proposal_intent(rules(), 1, slot)
            .unwrap()
            .unwrap()
            .payload(),
        b"original"
    );
    assert_eq!(
        store
            .prune_availability_intents_before_view(rules(), 1, context, 33, 96)
            .unwrap(),
        1
    );
    assert!(matches!(
        store.reserve_availability_proposal(rules(), 1, slot, b"conflict"),
        Err(AvailabilitySignerSafetyStoreError::StaleView)
    ));
    drop(store);
    remove_test_directory(path);
}

#[test]
fn visible_availability_floor_retry_syncs_the_log_without_rewriting() {
    let path = test_directory("availability-view-floor-visible-write");
    let store = reopen(&path);
    let context = outcome_at(7, 11, hash(6), hash(7)).context();
    checkpoint(&store, context, 64, None, None);
    store
        .prune_availability_intents_before_view(rules(), 1, context, 33, 96)
        .unwrap();
    let metadata = store.cf(schema::CF_META).unwrap();
    let mut key = b"TRAI_AVAILABILITY_VIEW_FLOOR_V1".to_vec();
    key.extend_from_slice(&1_u32.to_be_bytes());
    key.extend_from_slice(identity().chain_id().as_bytes());
    let mut visible_floor = store.db.get_cf(&metadata, &key).unwrap().unwrap();
    let view_offset = visible_floor.len() - 8;
    visible_floor[view_offset..].copy_from_slice(&34_u64.to_be_bytes());
    // Model a floor visible in RocksDB before the caller can rely on its durability.
    let mut pending = rocksdb::WriteBatch::default();
    pending.put_cf(&metadata, key, visible_floor);
    store.write_logged(pending).unwrap();
    drop(metadata);
    assert!(store.has_logged_records());

    let sequence = store.db.latest_sequence_number();
    super::super::DURABILITY_TEST_HOOK.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(|| {
            Err(super::super::StoreError::DurabilityLockPoisoned)
        }))
    });
    assert!(matches!(
        store.prune_availability_intents_before_view(rules(), 1, context, 34, 96),
        Err(AvailabilitySignerSafetyStoreError::Storage(_))
    ));
    assert!(store.has_logged_records());
    assert_eq!(store.db.latest_sequence_number(), sequence);
    assert_eq!(
        store
            .prune_availability_intents_before_view(rules(), 1, context, 34, 96)
            .unwrap(),
        0
    );
    assert!(!store.has_logged_records());
    assert_eq!(store.db.latest_sequence_number(), sequence);

    drop(store);
    let store = reopen(&path);
    let closed = AvailabilityProposalIntentSlot::from_context(context, 33);
    assert!(matches!(
        store.reserve_availability_proposal(rules(), 1, closed, b"new"),
        Err(AvailabilitySignerSafetyStoreError::StaleView)
    ));
    drop(store);
    remove_test_directory(path);
}

#[test]
fn corrupt_view_floor_metadata_never_authorizes_a_fresh_slot() {
    let path = test_directory("availability-view-floor-corruption");
    let store = reopen(&path);
    let outcome = outcome_at(7, 11, hash(6), hash(7));
    let context = outcome.context();
    checkpoint(&store, context, 64, None, None);
    store
        .prune_availability_intents_before_view(rules(), 1, context, 33, 96)
        .unwrap();
    let metadata = store.cf(schema::CF_META).unwrap();
    let mut key = b"TRAI_AVAILABILITY_VIEW_FLOOR_V1".to_vec();
    key.extend_from_slice(&1_u32.to_be_bytes());
    key.extend_from_slice(identity().chain_id().as_bytes());
    let original = store.db.get_cf(&metadata, &key).unwrap().unwrap();
    let mut wrong_version = original.clone();
    wrong_version[0] = 255;
    let mut wrong_signer = original.clone();
    wrong_signer[13] ^= 1;
    let mut trailing = original.clone();
    trailing.push(0);
    for malformed in [Vec::new(), vec![1], wrong_version, wrong_signer, trailing] {
        store.db.put_cf(&metadata, &key, malformed).unwrap();
        assert!(matches!(
            store.reserve_availability_vote(
                rules(),
                1,
                &outcome,
                vote_body(&outcome, 64, AvailabilityVotePhase::Precommit)
            ),
            Err(AvailabilitySignerSafetyStoreError::MalformedViewFloor)
        ));
        assert!(matches!(
            store.reserve_availability_proposal(
                rules(),
                1,
                AvailabilityProposalIntentSlot::from_context(context, 64),
                b"fresh"
            ),
            Err(AvailabilitySignerSafetyStoreError::MalformedViewFloor)
        ));
        assert!(matches!(
            store.prune_availability_intents_before_view(rules(), 1, context, 34, 96),
            Err(AvailabilitySignerSafetyStoreError::MalformedViewFloor)
        ));
        assert_eq!(journal_size(&store).0, 0);
    }
    store.db.put_cf(&metadata, &key, original).unwrap();
    drop(metadata);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_concurrent_reservation_cannot_reopen_a_slot_after_pruning() {
    use std::sync::{Arc, Barrier};
    let path = test_directory("availability-view-floor-concurrent");
    let store = Arc::new(reopen(&path));
    let outcome = outcome_at(7, 11, hash(6), hash(7));
    let context = outcome.context();
    checkpoint(&store, context, 64, None, None);
    let gate = Arc::new(Barrier::new(2));
    std::thread::scope(|scope| {
        let reserve_store = Arc::clone(&store);
        let reserve_gate = Arc::clone(&gate);
        let reservation = scope.spawn(move || {
            reserve_gate.wait();
            reserve_store.reserve_availability_proposal(
                rules(),
                1,
                AvailabilityProposalIntentSlot::from_context(context, 2),
                b"original",
            )
        });
        gate.wait();
        assert!(
            store
                .prune_availability_intents_before_view(rules(), 1, context, 33, 96)
                .unwrap()
                <= 1
        );
        match reservation.join().unwrap() {
            Ok(intent) => assert_eq!(intent.payload(), b"original"),
            Err(AvailabilitySignerSafetyStoreError::StaleView) => {}
            other => panic!("unexpected concurrent reservation result: {other:?}"),
        }
    });
    assert!(matches!(
        store.reserve_availability_proposal(
            rules(),
            1,
            AvailabilityProposalIntentSlot::from_context(context, 2),
            b"conflicting"
        ),
        Err(AvailabilitySignerSafetyStoreError::StaleView)
    ));
    assert_eq!(journal_size(&store).0, 0);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_journal_of_another_layout_is_refused() {
    let path = test_directory("availability-view-floor-other-layout");
    let store = reopen(&path);
    let outcome = outcome_at(7, 11, hash(6), hash(7));
    let context = outcome.context();
    let old = AvailabilityProposalIntentSlot::from_context(context, 2);
    store
        .reserve_availability_proposal(rules(), 1, old, b"old")
        .unwrap();
    let metadata = store.cf(schema::CF_META).unwrap();
    let marker = b"availability_signer_safety_key_layout";
    store.db.put_cf(&metadata, marker, [1]).unwrap();
    checkpoint(&store, context, 64, None, None);
    assert!(matches!(
        store.prune_availability_intents_before_view(rules(), 1, context, 33, 96),
        Err(AvailabilitySignerSafetyStoreError::UnsupportedJournalLayout)
    ));
    assert_eq!(journal_size(&store).0, 1);
    drop(metadata);
    drop(store);
    remove_test_directory(path);
}
