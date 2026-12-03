use super::finalized_state::{FinalizedLineageStoreError, MAX_RETAINED_FINALIZED_LINEAGE_HOPS};
use super::{
    FinalizedStateLocator, FinalizedStateRecordError, FinalizedStateStoreError, TraiDagStore,
    epoch_snapshot_tests::{finalized_head, prepared_store, record_with_state, state},
    install::FINALIZED_HEAD_KEY,
    schema,
};
use crate::rocks::test_support::{remove_test_directory, test_directory};
use crate::{EpochSnapshotAnchorOrigin, RawCertifiedCutRecord};
use std::sync::Arc;
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    CutValidationError, DecodedFinalizedHeadRecord, GenesisDescriptor,
    ordered_index::{OrderedIndexError, OrderedIndexNodeReader},
    patricia::{MapError, NodeReader},
};

fn hash(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

fn source_locator(anchor: crate::EpochSnapshotAnchor) -> FinalizedStateLocator {
    let EpochSnapshotAnchorOrigin::Finalized(source) = anchor.origin() else {
        unreachable!("fixture uses a finalized source")
    };
    FinalizedStateLocator::new(source.height(), source.cut_id(), source.state_root())
}

fn persist_lineage_record(
    store: &TraiDagStore,
    genesis: GenesisDescriptor,
    record: &RawCertifiedCutRecord,
) -> (FinalizedStateLocator, DecodedFinalizedHeadRecord) {
    let candidate = record.candidate();
    let head = finalized_head(genesis, record);
    let cut_id = record.cut_id();
    let locator = FinalizedStateLocator::new(
        candidate.commitment().height(),
        cut_id,
        candidate.state().root(),
    );
    store
        .db
        .put_cf(
            &store.cf(schema::CF_CUT).unwrap(),
            cut_id.as_bytes(),
            record.encode(),
        )
        .unwrap();
    store
        .db
        .put_cf(
            &store.cf(schema::CF_CUT_HEIGHT).unwrap(),
            candidate.commitment().height().to_be_bytes(),
            cut_id.as_bytes(),
        )
        .unwrap();
    store
        .db
        .put_cf(
            &store.cf(schema::CF_CUT_STATE).unwrap(),
            cut_id.as_bytes(),
            candidate.state().encode(),
        )
        .unwrap();
    store
        .db
        .put_cf(
            &store.cf(schema::CF_VERIFIED_FINALITY).unwrap(),
            cut_id.as_bytes(),
            head.encode(),
        )
        .unwrap();
    (locator, head)
}

fn set_current_head(store: &TraiDagStore, head: DecodedFinalizedHeadRecord) {
    store
        .db
        .put_cf(
            &store.cf(schema::CF_META).unwrap(),
            FINALIZED_HEAD_KEY,
            head.encode(),
        )
        .unwrap();
}

#[test]
fn current_finalized_state_binds_the_durable_head() {
    let path = test_directory("state-access-current");
    {
        let (store, genesis, profile, anchor) = prepared_store(&path);

        let state = store.finalized_state(genesis, profile.into()).unwrap();
        assert_eq!(state.head().height(), anchor.finalized_height());
        assert_eq!(state.head().cut_id(), anchor.finalized_cut_id());
        assert_eq!(state.state().root(), anchor.finalized_state_root());
        assert_eq!(state.locator().cut_id(), anchor.finalized_cut_id());
        assert_eq!(
            store.finalized_head(genesis, profile.into()).unwrap(),
            state.head()
        );
    }
    remove_test_directory(path);
}

#[test]
fn nonblocking_finalized_head_yields_to_an_install() {
    let path = test_directory("state-access-head-busy");
    let (store, genesis, profile, _) = prepared_store(&path);
    let lock = Arc::clone(&store.install_lock);
    let held = lock.lock().unwrap();

    assert!(matches!(
        store.try_finalized_head(genesis, profile.into()),
        Err(FinalizedStateStoreError::Busy)
    ));

    drop(held);
    assert!(store.try_finalized_head(genesis, profile.into()).is_ok());
    drop(store);
    remove_test_directory(path);
}

#[test]
fn waiting_finality_head_read_defers_history_retirement() {
    use std::{
        sync::mpsc,
        thread,
        time::{Duration, Instant},
    };

    let path = test_directory("state-access-priority-head");
    let (store, genesis, profile, _) = prepared_store(&path);
    let expected = store.finalized_head(genesis, profile.into()).unwrap();
    thread::scope(|scope| {
        let held = store.install_lock.lock().unwrap();
        let (done, completion) = mpsc::channel();
        let store = &store;
        scope.spawn(move || {
            let result = store.finalized_head_for_finality(genesis, profile.into());
            done.send(result).unwrap();
        });
        let deadline = Instant::now() + Duration::from_secs(2);
        while !store.cut_store_busy() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(1));
        }
        assert!(store.cut_store_busy());
        assert!(matches!(
            completion.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));
        assert!(store.try_history_retirement_lock().unwrap().is_none());
        drop(held);
        assert_eq!(
            completion
                .recv_timeout(Duration::from_secs(2))
                .unwrap()
                .unwrap(),
            expected
        );
        assert!(store.try_history_retirement_lock().unwrap().is_some());
    });
    drop(store);
    remove_test_directory(path);
}

#[test]
fn nonblocking_finalized_head_rejects_a_tampered_current_state() {
    let path = test_directory("state-access-head-tampered-state");
    {
        let (store, genesis, profile, anchor) = prepared_store(&path);
        let source = source_locator(anchor);
        let state_column = store.cf(schema::CF_CUT_STATE).unwrap();
        let source_state = store
            .db
            .get_cf(&state_column, source.cut_id().as_bytes())
            .unwrap()
            .unwrap();
        store
            .db
            .put_cf(
                &state_column,
                anchor.finalized_cut_id().as_bytes(),
                source_state,
            )
            .unwrap();

        assert!(matches!(
            store.try_finalized_head(genesis, profile.into()),
            Err(FinalizedStateStoreError::Record(
                FinalizedStateRecordError::StateRoot
            ))
        ));
    }
    remove_test_directory(path);
}

#[test]
fn historical_finalized_state_remains_addressable() {
    let path = test_directory("state-access-history");
    {
        let (store, genesis, profile, anchor) = prepared_store(&path);
        let locator = source_locator(anchor);

        let state = store
            .finalized_state_at(genesis, profile.into(), locator)
            .unwrap();
        assert_eq!(state.locator(), locator);
        assert!(state.head().height() < anchor.finalized_height());
    }
    remove_test_directory(path);
}

#[test]
fn retained_finalized_lineage_binds_a_historical_anchor_to_the_current_head() {
    let path = test_directory("state-access-lineage");
    {
        let (store, genesis, profile, anchor) = prepared_store(&path);
        let source = source_locator(anchor);
        let current = store
            .finalized_state(genesis, profile.into())
            .unwrap()
            .locator();

        let lineage = store
            .verified_finalized_lineage(genesis, profile.into(), source, current)
            .unwrap();
        assert_eq!(lineage.ancestor().head().height(), source.height());
        assert_eq!(lineage.ancestor().head().cut_id(), source.cut_id());
        assert_eq!(lineage.descendant().head().height(), current.height());
        assert_eq!(lineage.descendant().head().cut_id(), current.cut_id());
        assert_eq!(lineage.hops(), current.height() - source.height());
    }
    remove_test_directory(path);
}

#[test]
fn retained_finalized_lineage_can_be_checked_under_the_install_lock() {
    let path = test_directory("state-access-lineage-locked");
    {
        let (store, genesis, profile, anchor) = prepared_store(&path);
        let source = source_locator(anchor);
        let current = store
            .finalized_state(genesis, profile.into())
            .unwrap()
            .locator();

        let guard = store.acquire_install_lock().unwrap();
        let lineage = store
            .verified_finalized_lineage_locked(&guard, genesis, profile.into(), source, current)
            .unwrap();
        assert_eq!(lineage.ancestor().head().cut_id(), source.cut_id());
        assert_eq!(lineage.descendant().head().cut_id(), current.cut_id());
    }
    remove_test_directory(path);
}

#[test]
fn retained_finalized_lineage_rejects_another_stores_install_lock() {
    let target_path = test_directory("state-access-lineage-foreign-lock-target");
    let other_path = test_directory("state-access-lineage-foreign-lock-other");
    {
        let (store, genesis, profile, anchor) = prepared_store(&target_path);
        let (other, _, _, _) = prepared_store(&other_path);
        let source = source_locator(anchor);
        let current = store
            .finalized_state(genesis, profile.into())
            .unwrap()
            .locator();
        let foreign_guard = other.acquire_install_lock().unwrap();

        assert!(matches!(
            store.verified_finalized_lineage_locked(
                &foreign_guard,
                genesis,
                profile.into(),
                source,
                current,
            ),
            Err(FinalizedLineageStoreError::InstallLockMismatch)
        ));
    }
    remove_test_directory(target_path);
    remove_test_directory(other_path);
}

#[test]
fn retained_finalized_lineage_fails_closed_when_anchor_finality_is_missing() {
    let path = test_directory("state-access-lineage-missing-finality");
    {
        let (store, genesis, profile, anchor) = prepared_store(&path);
        let source = source_locator(anchor);
        let current = store
            .finalized_state(genesis, profile.into())
            .unwrap()
            .locator();
        let finality = store.cf(schema::CF_VERIFIED_FINALITY).unwrap();
        store
            .db
            .delete_cf(&finality, source.cut_id().as_bytes())
            .unwrap();

        assert!(matches!(
            store.verified_finalized_lineage(genesis, profile.into(), source, current),
            Err(FinalizedLineageStoreError::State(
                FinalizedStateStoreError::Record(FinalizedStateRecordError::VerificationMissing)
            ))
        ));
    }
    remove_test_directory(path);
}

#[test]
fn retained_finalized_lineage_requires_the_current_durable_descendant() {
    let path = test_directory("state-access-lineage-current");
    {
        let (store, genesis, profile, anchor) = prepared_store(&path);
        let source = source_locator(anchor);
        let current = store
            .finalized_state(genesis, profile.into())
            .unwrap()
            .locator();
        let other_current =
            FinalizedStateLocator::new(current.height(), hash(0xe1), current.state_root());

        assert!(matches!(
            store.verified_finalized_lineage(genesis, profile.into(), source, other_current),
            Err(FinalizedLineageStoreError::DescendantNotCurrent)
        ));
        assert!(matches!(
            store.verified_finalized_lineage(genesis, profile.into(), current, source),
            Err(FinalizedLineageStoreError::AncestorAfterDescendant { .. })
        ));
    }
    remove_test_directory(path);
}

#[test]
fn retained_finalized_lineage_rejects_spans_past_the_transaction_validity_horizon() {
    let path = test_directory("state-access-lineage-window");
    {
        let (store, genesis, profile, _) = prepared_store(&path);
        let ancestor = FinalizedStateLocator::new(0, hash(0xe1), hash(0xe2));
        let descendant = FinalizedStateLocator::new(
            MAX_RETAINED_FINALIZED_LINEAGE_HOPS + 1,
            hash(0xe3),
            hash(0xe4),
        );

        assert!(matches!(
            store.verified_finalized_lineage(genesis, profile.into(), ancestor, descendant),
            Err(FinalizedLineageStoreError::SpanExceedsLimit {
                maximum_hops: MAX_RETAINED_FINALIZED_LINEAGE_HOPS,
                ..
            })
        ));
    }
    remove_test_directory(path);
}

#[test]
fn retained_finalized_lineage_walks_multiple_retained_successors() {
    let path = test_directory("state-access-lineage-multiple-successors");
    {
        let (store, genesis, profile, anchor) = prepared_store(&path);
        let source = source_locator(anchor);
        let middle_state = state(profile, source.height() + 1, 0xe1);
        let middle = record_with_state(genesis, middle_state, 0xe1, source.cut_id());
        let (middle_locator, _) = persist_lineage_record(&store, genesis, &middle);
        let tip_state = state(profile, source.height() + 2, 0xe2);
        let tip = record_with_state(genesis, tip_state, 0xe2, middle_locator.cut_id());
        let (tip_locator, tip_head) = persist_lineage_record(&store, genesis, &tip);
        set_current_head(&store, tip_head);

        let lineage = store
            .verified_finalized_lineage(genesis, profile.into(), source, tip_locator)
            .unwrap();
        assert_eq!(lineage.hops(), 2);
        assert_eq!(lineage.descendant().head().cut_id(), tip_locator.cut_id());
    }
    remove_test_directory(path);
}

#[test]
fn retained_finalized_lineage_rejects_a_wrong_intermediate_parent() {
    let path = test_directory("state-access-lineage-wrong-intermediate-parent");
    {
        let (store, genesis, profile, anchor) = prepared_store(&path);
        let source = source_locator(anchor);
        let middle_state = state(profile, source.height() + 1, 0xe3);
        let middle = record_with_state(
            genesis,
            middle_state,
            0xe3,
            genesis.finalized_head().cut_id(),
        );
        let (middle_locator, _) = persist_lineage_record(&store, genesis, &middle);
        let tip_state = state(profile, source.height() + 2, 0xe4);
        let tip = record_with_state(genesis, tip_state, 0xe4, middle_locator.cut_id());
        let (tip_locator, tip_head) = persist_lineage_record(&store, genesis, &tip);
        set_current_head(&store, tip_head);

        assert!(matches!(
            store.verified_finalized_lineage(genesis, profile.into(), source, tip_locator),
            Err(FinalizedLineageStoreError::NonSuccessor {
                height,
                source: CutValidationError::Predecessor,
            }) if height == middle_state.height()
        ));
    }
    remove_test_directory(path);
}

#[test]
fn retained_finalized_lineage_rejects_a_missing_intermediate_finality_marker() {
    let path = test_directory("state-access-lineage-missing-intermediate-finality");
    {
        let (store, genesis, profile, anchor) = prepared_store(&path);
        let source = source_locator(anchor);
        let middle_state = state(profile, source.height() + 1, 0xe5);
        let middle = record_with_state(genesis, middle_state, 0xe5, source.cut_id());
        let (middle_locator, _) = persist_lineage_record(&store, genesis, &middle);
        let tip_state = state(profile, source.height() + 2, 0xe6);
        let tip = record_with_state(genesis, tip_state, 0xe6, middle_locator.cut_id());
        let (tip_locator, tip_head) = persist_lineage_record(&store, genesis, &tip);
        set_current_head(&store, tip_head);
        store
            .db
            .delete_cf(
                &store.cf(schema::CF_VERIFIED_FINALITY).unwrap(),
                middle_locator.cut_id().as_bytes(),
            )
            .unwrap();

        assert!(matches!(
            store.verified_finalized_lineage(genesis, profile.into(), source, tip_locator),
            Err(FinalizedLineageStoreError::State(
                FinalizedStateStoreError::Record(FinalizedStateRecordError::VerificationMissing)
            ))
        ));
    }
    remove_test_directory(path);
}

#[test]
fn anchor_lookup_needs_only_the_committed_daa_state() {
    let path = test_directory("state-access-anchor");
    {
        let (store, genesis, profile, anchor) = prepared_store(&path);
        let source = source_locator(anchor);
        let settlement_root = store
            .finalized_state_at(genesis, profile.into(), source)
            .unwrap()
            .state()
            .settlement_root();
        let values = store.cf(schema::CF_STATE_VALUE).unwrap();
        store
            .db
            .delete_cf(&values, settlement_root.as_bytes())
            .unwrap();

        assert!(matches!(
            store.finalized_state_at(genesis, profile.into(), source),
            Err(FinalizedStateStoreError::SettlementStateMissing)
        ));
        let (resolved, descriptor) = store
            .finalized_anchor_at(genesis, profile.into(), source.height())
            .unwrap();
        assert_eq!(resolved.head().cut_id(), source.cut_id());
        assert_eq!(descriptor.work_ref(), source.cut_id());
    }
    remove_test_directory(path);
}

#[test]
fn anchor_lookup_by_work_reference_requires_finalized_state_records() {
    let path = test_directory("state-access-anchor-work-ref");
    {
        let (store, genesis, profile, anchor) = prepared_store(&path);
        let source = source_locator(anchor);
        let (resolved, descriptor) = store
            .finalized_anchor_by_work_ref(genesis, profile.into(), source.cut_id())
            .unwrap()
            .expect("the retained source cut is an anchor");
        assert_eq!(resolved.head().cut_id(), source.cut_id());
        assert_eq!(descriptor.work_ref(), source.cut_id());
        assert!(
            store
                .finalized_anchor_by_work_ref(genesis, profile.into(), hash(0xe1))
                .unwrap()
                .is_none()
        );

        let finality = store.cf(schema::CF_VERIFIED_FINALITY).unwrap();
        store
            .db
            .delete_cf(&finality, source.cut_id().as_bytes())
            .unwrap();
        assert!(
            store
                .finalized_anchor_by_work_ref(genesis, profile.into(), source.cut_id())
                .is_err()
        );
    }
    remove_test_directory(path);
}

#[test]
fn stale_current_head_fails_closed() {
    let path = test_directory("state-access-stale");
    {
        let (store, genesis, profile, anchor) = prepared_store(&path);
        let source = source_locator(anchor);
        let finality = store.cf(schema::CF_VERIFIED_FINALITY).unwrap();
        let stale_head = store
            .db
            .get_cf(&finality, source.cut_id().as_bytes())
            .unwrap()
            .unwrap();
        let meta = store.cf(schema::CF_META).unwrap();
        store
            .db
            .put_cf(&meta, FINALIZED_HEAD_KEY, stale_head)
            .unwrap();

        assert!(matches!(
            store.finalized_state(genesis, profile.into()),
            Err(FinalizedStateStoreError::CurrentHeadStale)
        ));
    }
    remove_test_directory(path);
}

#[test]
fn malformed_or_mismatched_state_records_fail_closed() {
    let path = test_directory("state-access-records");
    {
        let (store, genesis, profile, anchor) = prepared_store(&path);
        let state_column = store.cf(schema::CF_CUT_STATE).unwrap();
        let current_state = store
            .db
            .get_cf(&state_column, anchor.finalized_cut_id().as_bytes())
            .unwrap()
            .unwrap();

        store
            .db
            .delete_cf(&state_column, anchor.finalized_cut_id().as_bytes())
            .unwrap();
        assert!(matches!(
            store.finalized_state(genesis, profile.into()),
            Err(FinalizedStateStoreError::Record(
                FinalizedStateRecordError::StateMissing
            ))
        ));
        store
            .db
            .put_cf(
                &state_column,
                anchor.finalized_cut_id().as_bytes(),
                current_state,
            )
            .unwrap();

        store
            .db
            .put_cf(&state_column, anchor.finalized_cut_id().as_bytes(), b"bad")
            .unwrap();
        assert!(matches!(
            store.finalized_state(genesis, profile.into()),
            Err(FinalizedStateStoreError::Record(
                FinalizedStateRecordError::StateCommitment(_)
            ))
        ));

        let source = source_locator(anchor);
        let source_state = store
            .db
            .get_cf(&state_column, source.cut_id().as_bytes())
            .unwrap()
            .unwrap();
        store
            .db
            .put_cf(
                &state_column,
                anchor.finalized_cut_id().as_bytes(),
                source_state,
            )
            .unwrap();
        assert!(matches!(
            store.finalized_state(genesis, profile.into()),
            Err(FinalizedStateStoreError::Record(
                FinalizedStateRecordError::StateMismatch
            ))
        ));
    }
    remove_test_directory(path);
}

#[test]
fn missing_malformed_or_mismatched_daa_records_fail_closed() {
    let path = test_directory("state-access-daa");
    {
        let (store, genesis, profile, anchor) = prepared_store(&path);
        let daa_root = store
            .finalized_state(genesis, profile.into())
            .unwrap()
            .state()
            .daa_root();

        let daa_column = store.cf(schema::CF_DAA_STATE).unwrap();
        let current_daa = store
            .db
            .get_cf(&daa_column, daa_root.as_bytes())
            .unwrap()
            .unwrap();
        let source_root = store
            .finalized_state_at(genesis, profile.into(), source_locator(anchor))
            .unwrap()
            .state()
            .daa_root();
        let source_daa = store
            .db
            .get_cf(&daa_column, source_root.as_bytes())
            .unwrap()
            .unwrap();

        store
            .db
            .delete_cf(&daa_column, daa_root.as_bytes())
            .unwrap();
        assert!(matches!(
            store.finalized_state(genesis, profile.into()),
            Err(FinalizedStateStoreError::DaaStateMissing)
        ));
        store
            .db
            .put_cf(&daa_column, daa_root.as_bytes(), &current_daa)
            .unwrap();

        store
            .db
            .put_cf(&daa_column, daa_root.as_bytes(), b"bad")
            .unwrap();
        assert!(matches!(
            store.finalized_state(genesis, profile.into()),
            Err(FinalizedStateStoreError::DaaState(_))
        ));
        store
            .db
            .put_cf(&daa_column, daa_root.as_bytes(), &source_daa)
            .unwrap();
        assert!(matches!(
            store.finalized_state(genesis, profile.into()),
            Err(FinalizedStateStoreError::DaaStateRootMismatch)
        ));
        store
            .db
            .put_cf(&daa_column, daa_root.as_bytes(), current_daa)
            .unwrap();
    }
    remove_test_directory(path);
}

/// The head is bound by its own records; the state's records fail where the state is read.
#[test]
fn the_head_read_checks_its_binding_records_but_not_the_state_records() {
    let path = test_directory("state-access-head-only");
    {
        let (store, genesis, profile, anchor) = prepared_store(&path);
        let daa_root = store
            .finalized_state(genesis, profile.into())
            .unwrap()
            .state()
            .daa_root();
        let daa_column = store.cf(schema::CF_DAA_STATE).unwrap();
        store
            .db
            .delete_cf(&daa_column, daa_root.as_bytes())
            .unwrap();
        assert!(matches!(
            store.finalized_state(genesis, profile.into()),
            Err(FinalizedStateStoreError::DaaStateMissing)
        ));
        let head = store.finalized_head(genesis, profile.into()).unwrap();
        assert_eq!(head.cut_id(), anchor.finalized_cut_id());
        assert_eq!(
            store.try_finalized_head(genesis, profile.into()).unwrap(),
            head
        );

        let source = source_locator(anchor);
        let state_column = store.cf(schema::CF_CUT_STATE).unwrap();
        let source_state = store
            .db
            .get_cf(&state_column, source.cut_id().as_bytes())
            .unwrap()
            .unwrap();
        store
            .db
            .put_cf(
                &state_column,
                anchor.finalized_cut_id().as_bytes(),
                source_state,
            )
            .unwrap();
        assert!(matches!(
            store.finalized_head(genesis, profile.into()),
            Err(FinalizedStateStoreError::Record(
                FinalizedStateRecordError::StateRoot
            ))
        ));
    }
    remove_test_directory(path);
}

#[test]
fn state_node_reader_returns_present_and_absent_nodes() {
    let path = test_directory("state-access-nodes");
    {
        let (store, genesis, profile, _) = prepared_store(&path);
        let node_id = hash(241);
        let node = vec![1, 2, 3, 4];
        let nodes = store.cf(schema::CF_STATE_NODE).unwrap();
        store.db.put_cf(&nodes, node_id.as_bytes(), &node).unwrap();

        let state = store.finalized_state(genesis, profile.into()).unwrap();
        let reader = state.state_nodes();
        assert_eq!(
            NodeReader::read_node(&reader, node_id),
            Ok(Some(node.clone()))
        );
        assert_eq!(NodeReader::read_node(&reader, hash(242)), Ok(None));
        assert_eq!(
            OrderedIndexNodeReader::read_ordered_index_node(&reader, node_id),
            Ok(Some(node))
        );
        assert_eq!(
            OrderedIndexNodeReader::read_ordered_index_node(&reader, hash(242)),
            Ok(None)
        );

        store
            .db
            .put_cf(&nodes, hash(243).as_bytes(), vec![7; 1_048_646])
            .unwrap();
        assert!(matches!(
            NodeReader::read_node(&reader, hash(243)),
            Err(MapError::Reader(_))
        ));
        assert!(matches!(
            OrderedIndexNodeReader::read_ordered_index_node(&reader, hash(243)),
            Err(OrderedIndexError::Reader(_))
        ));
    }
    remove_test_directory(path);
}

#[path = "finalized_nullifier_maintenance.rs"]
mod nullifier_maintenance;
