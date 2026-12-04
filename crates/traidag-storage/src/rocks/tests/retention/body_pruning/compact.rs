use super::*;
use crate::rocks::compact_history::{COMPACT_HISTORY_FLOOR_KEY, CompactHistoryError};
use crate::{RetainedWork, StoreError};
use std::collections::BTreeSet;
use tenrai_primitives::SpendLock;
use tenrai_traidag::{CutCandidate, ParentSet, RuleSchedule, WorkBody, WorkHeader};

fn rules() -> RuleSchedule {
    crate::rocks::epoch_snapshot_tests::profile().into()
}

fn canonical_work(store: &TraiDagStore, registration: u64) -> Hash384 {
    let mut batch = WriteBatch::default();
    let id = stage_canonical_work(store, &mut batch, registration);
    store.write_sync(batch).unwrap();
    id
}

fn stage_canonical_work(
    store: &TraiDagStore,
    batch: &mut WriteBatch,
    registration: u64,
) -> Hash384 {
    let schedule = rules();
    let rules = schedule.at(registration).execution_rules();
    let body = WorkBody::new(ParentSet::new(vec![]).unwrap(), vec![], rules.work_body()).unwrap();
    let mut nonce = [0_u8; 32];
    nonce[..8].copy_from_slice(&registration.to_be_bytes());
    let header = WorkHeader::new(
        rules.chain_id(),
        hash(88),
        body.parents().root(),
        body.payload_root(),
        body.encode().len() as u32,
        rules.work_mass().payload_mass(&body).unwrap(),
        SpendLock::BURN,
        nonce,
        [0; 32],
    )
    .unwrap();
    let work = RetainedWork::new(&header, &body, registration, schedule).unwrap();
    store
        .put_value(
            batch,
            schema::CF_WORK_HEADER,
            work.block_id().as_bytes(),
            work.header(),
        )
        .unwrap();
    store
        .put_value(
            batch,
            schema::CF_WORK_BODY,
            work.block_id().as_bytes(),
            work.body(),
        )
        .unwrap();
    work.block_id()
}

#[test]
fn compact_projection_and_raw_deletion_survive_restart_as_one_step() {
    let path = test_directory("compact-pruning-restart");
    let (store, genesis, finalized, checkpoint) = prepared_pruning_store(&path);
    let mut batch = WriteBatch::default();
    let mut ids: Vec<_> = (1..=65)
        .map(|registration| stage_canonical_work(&store, &mut batch, registration))
        .collect();
    ids.sort_unstable();
    store.write_sync(batch).unwrap();
    let source = source(genesis, 99, ids.clone());
    persist_source(&store, &source);
    let plan = plan_body_pruning(
        store.identity(),
        finalized,
        checkpoint,
        std::slice::from_ref(&source.source),
        None,
        BodyPruningLimits::new(8, 128).unwrap(),
    )
    .unwrap();
    assert_eq!(plan.work_body_keys().len(), ids.len());
    let metadata = store.load_retention_metadata(genesis).unwrap().unwrap();
    store.record_retention_recovery_proof(&metadata).unwrap();
    assert!(source.source.height() < store.compact_retention_target(genesis).unwrap());
    let retry = store.prepare_body_pruning_history(&plan, rules());
    assert!(retry.is_ok());
    store
        .apply_body_pruning_with_history(genesis, &plan, rules())
        .unwrap();
    for &id in &ids {
        assert!(!has_body(&store, id));
        assert!(store.retained_work(rules(), id).unwrap().is_none());
        assert!(store.compact_work(rules(), id).unwrap().is_some());
    }
    assert_eq!(
        store
            .apply_prepared_body_pruning(genesis, &plan, retry)
            .unwrap()
            .applied_work_bodies(),
        0
    );
    assert_eq!(store.retained_compact_history_floor(genesis).unwrap(), 0);
    assert!(
        store
            .db
            .get_cf(
                &store.cf(schema::CF_CUT_EXECUTION).unwrap(),
                source.cut.id().as_bytes()
            )
            .unwrap()
            .is_some()
    );
    drop(store);
    let reopened = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    for id in ids {
        assert!(!has_body(&reopened, id));
        assert!(reopened.compact_work(rules(), id).unwrap().is_some());
    }
    assert_eq!(
        reopened
            .apply_body_pruning_with_history(genesis, &plan, rules())
            .unwrap()
            .applied_work_bodies(),
        0
    );
    drop(reopened);
    remove_test_directory(path);
}

#[test]
fn background_body_pruning_defers_for_install_and_durability_then_advances() {
    use std::{sync::mpsc, thread, time::Duration};

    let path = test_directory("compact-pruning-priority");
    let (store, genesis, finalized, checkpoint) = prepared_pruning_store(&path);
    let id = canonical_work(&store, 1);
    let source = source(genesis, 99, vec![id]);
    persist_source(&store, &source);
    let plan = plan(&store, finalized, checkpoint, &source);
    let metadata = store.load_retention_metadata(genesis).unwrap().unwrap();
    store.record_retention_recovery_proof(&metadata).unwrap();

    for lock in [&store.durability_lock, &store.install_lock] {
        let deferred = thread::scope(|scope| {
            let prepared = store.prepare_body_pruning_history(&plan, rules());
            assert!(prepared.is_ok());
            let guard = lock.lock().unwrap();
            let (send, receive) = mpsc::channel();
            let store = &store;
            let plan = &plan;
            scope.spawn(move || {
                let result = store.try_apply_prepared_body_pruning(genesis, plan, prepared);
                let _ = send.send(result);
            });
            let result = receive.recv_timeout(Duration::from_secs(2));
            drop(guard);
            result
        })
        .expect("pruning must return before either lock is released")
        .unwrap();
        assert_eq!(deferred, None);
        assert!(has_body(&store, id));
        assert!(store.compact_work(rules(), id).unwrap().is_none());
        assert_eq!(store.retained_body_history_floor(genesis).unwrap(), 0);
        assert_eq!(store.retained_compact_history_floor(genesis).unwrap(), 0);
        assert_eq!(store.load_body_pruning_cursor(genesis).unwrap(), None);
    }

    let applied = store
        .try_apply_prepared_body_pruning(
            genesis,
            &plan,
            store.prepare_body_pruning_history(&plan, rules()),
        )
        .unwrap()
        .unwrap();
    assert_eq!(applied.applied_work_bodies(), 1);
    drop(store);

    let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    assert!(!has_body(&store, id));
    assert!(store.compact_work(rules(), id).unwrap().is_some());
    assert_eq!(store.retained_body_history_floor(genesis).unwrap(), 100);
    assert_eq!(store.retained_compact_history_floor(genesis).unwrap(), 0);
    assert_eq!(
        store.load_body_pruning_cursor(genesis).unwrap(),
        plan.resume_after()
    );
    drop(store);
    remove_test_directory(path);
}

#[test]
fn prepared_pruning_rejects_a_changed_work_body() {
    let path = test_directory("compact-pruning-stale-work");
    let (store, genesis, finalized, checkpoint) = prepared_pruning_store(&path);
    let id = canonical_work(&store, 1);
    let source = source(genesis, 99, vec![id]);
    persist_source(&store, &source);
    let plan = plan(&store, finalized, checkpoint, &source);
    let metadata = store.load_retention_metadata(genesis).unwrap().unwrap();
    store.record_retention_recovery_proof(&metadata).unwrap();

    let prepared = store.prepare_body_pruning_history(&plan, rules());
    assert!(prepared.is_ok());
    put_body(&store, id);
    assert!(matches!(
        store.apply_prepared_body_pruning(genesis, &plan, prepared),
        Err(BodyPruningStoreError::Compact(
            CompactHistoryError::SourceChanged
        ))
    ));
    assert_eq!(
        store
            .get_value(schema::CF_WORK_BODY, id.as_bytes())
            .unwrap(),
        Some(b"body".to_vec())
    );
    assert!(store.compact_work(rules(), id).unwrap().is_none());
    assert_eq!(store.retained_body_history_floor(genesis).unwrap(), 0);
    assert_eq!(store.retained_compact_history_floor(genesis).unwrap(), 0);
    assert_eq!(store.load_body_pruning_cursor(genesis).unwrap(), None);

    drop(store);
    remove_test_directory(path);
}

#[test]
fn prepared_compact_pruning_commits_after_the_finalized_head_advances() {
    let path = test_directory("compact-pruning-successor");
    let (store, genesis, finalized, checkpoint) = prepared_pruning_store(&path);
    let id = canonical_work(&store, 1);
    let source = source(genesis, 99, vec![id]);
    persist_source(&store, &source);
    let plan = plan(&store, finalized, checkpoint, &source);
    let metadata = store.load_retention_metadata(genesis).unwrap().unwrap();
    store.record_retention_recovery_proof(&metadata).unwrap();

    let prepared = store.prepare_body_pruning_history(&plan, rules());
    assert!(prepared.is_ok());
    let successor_height = finalized.height() + 1;
    let successor = consistent_source(genesis, successor_height, finalized.cut_id());
    persist_source(&store, &successor);
    let mut batch = WriteBatch::default();
    batch.put_cf(
        &store.cf(schema::CF_CUT_STATE).unwrap(),
        successor.cut.id().as_bytes(),
        state_at(genesis, successor_height).encode(),
    );
    batch.put_cf(
        &store.cf(schema::CF_META).unwrap(),
        FINALIZED_HEAD_KEY,
        successor.finalized.encode(),
    );
    store.write_sync(batch).unwrap();

    let applied = store
        .apply_prepared_body_pruning(genesis, &plan, prepared)
        .unwrap();
    assert_eq!(applied.applied_work_bodies(), 1);
    assert!(!has_body(&store, id));
    assert!(store.compact_work(rules(), id).unwrap().is_some());
    assert_eq!(store.retained_body_history_floor(genesis).unwrap(), 100);
    assert_eq!(
        store.load_body_pruning_cursor(genesis).unwrap(),
        plan.resume_after()
    );
    assert_eq!(
        store.require_retention_genesis(genesis).unwrap(),
        successor.finalized
    );

    drop(store);
    remove_test_directory(path);
}

#[test]
fn corrupt_projection_source_keeps_raw_body_and_progress_unchanged() {
    let path = test_directory("compact-pruning-corrupt-source");
    let (store, genesis, finalized, checkpoint) = prepared_pruning_store(&path);
    let id = canonical_work(&store, 1);
    let source = source(genesis, 99, vec![id]);
    persist_source(&store, &source);
    let plan = plan(&store, finalized, checkpoint, &source);
    let metadata = store.load_retention_metadata(genesis).unwrap().unwrap();
    store.record_retention_recovery_proof(&metadata).unwrap();
    put_body(&store, id);
    assert!(
        store
            .apply_body_pruning_with_history(genesis, &plan, rules())
            .is_err()
    );
    assert!(has_body(&store, id));
    assert_eq!(store.retained_body_history_floor(genesis).unwrap(), 0);
    assert_eq!(store.load_body_pruning_cursor(genesis).unwrap(), None);
    assert!(
        store
            .get_value(schema::CF_COMPACT_WORK, id.as_bytes())
            .unwrap()
            .is_none()
    );
    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_checkpoint_does_not_reset_an_active_pruning_generation() {
    let path = test_directory("compact-pruning-generation");
    let (store, genesis, finalized, checkpoint) = prepared_pruning_store(&path);
    let id = hash(44);
    let source = source(genesis, 99, vec![id]);
    persist_source(&store, &source);
    let plan = plan(&store, finalized, checkpoint, &source);
    put_body(&store, id);
    let metadata = store.load_retention_metadata(genesis).unwrap().unwrap();
    store.record_retention_recovery_proof(&metadata).unwrap();
    store.apply_body_pruning(genesis, &plan).unwrap();
    let cursor = store.load_body_pruning_cursor(genesis).unwrap();
    assert!(matches!(
        store.advance_retention_checkpoint(genesis, checkpoint.floors()),
        Err(crate::RetentionSnapshotActivationError::Retention(
            crate::RetentionStoreError::BodyPruningInProgress
        ))
    ));
    assert_eq!(store.load_body_pruning_cursor(genesis).unwrap(), cursor);
    assert_eq!(
        store
            .load_retention_metadata(genesis)
            .unwrap()
            .unwrap()
            .checkpoint(),
        checkpoint
    );
    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_legacy_body_floor_is_persisted_before_canonical_history_moves() {
    let path = test_directory("compact-pruning-legacy-floor");
    let (store, genesis, finalized, checkpoint) = prepared_pruning_store(&path);
    let mut batch = WriteBatch::default();
    batch.delete_cf(
        &store.cf(schema::CF_RETENTION).unwrap(),
        COMPACT_HISTORY_FLOOR_KEY,
    );
    batch.put_cf(
        &store.cf(schema::CF_RETENTION).unwrap(),
        BODY_HISTORY_FLOOR_KEY,
        40_u64.to_be_bytes(),
    );
    store.write_sync(batch).unwrap();
    assert_eq!(store.retained_compact_history_floor(genesis).unwrap(), 40);
    let manifest = store
        .load_retention_metadata(genesis)
        .unwrap()
        .unwrap()
        .manifest()
        .unwrap()
        .clone();
    let updated = RetentionCheckpoint::from_finalized_head(
        store.identity(),
        finalized,
        checkpoint.snapshot(),
        checkpoint.floors(),
        checkpoint.generation() + 1,
    )
    .unwrap();
    store
        .persist_retention_metadata(genesis, updated, manifest)
        .unwrap();
    store
        .db
        .put_cf(
            &store.cf(schema::CF_RETENTION).unwrap(),
            BODY_HISTORY_FLOOR_KEY,
            70_u64.to_be_bytes(),
        )
        .unwrap();
    drop(store);
    let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    assert_eq!(store.retained_compact_history_floor(genesis).unwrap(), 40);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn recent_executed_and_queued_work_stay_but_abandoned_work_is_reclaimed() {
    let path = test_directory("compact-retire-work-lifecycle");
    let (store, genesis, _, _) = prepared_pruning_store(&path);
    let recent = canonical_work(&store, 1);
    let queued = canonical_work(&store, 2);
    let at_boundary = canonical_work(&store, 3);
    let abandoned = canonical_work(&store, 4);
    let mut batch = WriteBatch::default();
    store
        .stage_work_execution_index(&mut batch, 95, &[recent, queued])
        .unwrap();
    store
        .stage_work_execution_index(&mut batch, 80, &[at_boundary])
        .unwrap();
    store.write_sync(batch).unwrap();

    let mut batch = WriteBatch::default();
    store
        .stage_retired_registered_work(
            &mut batch,
            &[abandoned, recent, at_boundary, queued],
            80,
            &BTreeSet::from([queued]),
        )
        .unwrap();
    store.write_sync(batch).unwrap();

    assert!(has_body(&store, recent));
    assert!(!has_body(&store, at_boundary));
    assert_eq!(store.work_execution_height(at_boundary).unwrap(), None);
    assert!(!has_body(&store, abandoned));
    assert!(store.retained_work(rules(), abandoned).unwrap().is_none());

    let mut batch = WriteBatch::default();
    store
        .stage_retired_registered_work(&mut batch, &[recent, queued], 99, &BTreeSet::from([queued]))
        .unwrap();
    store.write_sync(batch).unwrap();
    assert!(has_body(&store, queued));
    assert!(!has_body(&store, recent));
    assert_eq!(store.work_execution_height(recent).unwrap(), None);
    assert_eq!(store.retained_compact_history_floor(genesis).unwrap(), 0);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn retirement_checks_the_execution_index_of_unqueued_work() {
    use crate::rocks::compact_history::work_execution_key;

    let path = test_directory("compact-retire-work-corrupt-index");
    let (store, _, _, _) = prepared_pruning_store(&path);
    let id = canonical_work(&store, 1);
    let mut batch = WriteBatch::default();
    store
        .put_value(
            &mut batch,
            schema::CF_WORK_FINALITY,
            &work_execution_key(id),
            &[1],
        )
        .unwrap();
    store.write_sync(batch).unwrap();

    let mut batch = WriteBatch::default();
    store
        .stage_retired_registered_work(&mut batch, &[id], 99, &BTreeSet::from([id]))
        .unwrap();
    assert!(batch.is_empty());
    assert!(matches!(
        store.stage_retired_registered_work(&mut batch, &[id], 99, &BTreeSet::new()),
        Err(StoreError::Corrupt)
    ));
    assert!(batch.is_empty());
    assert!(has_body(&store, id));
    drop(store);
    remove_test_directory(path);
}

fn consistent_source(genesis: GenesisDescriptor, height: u64, previous: Hash384) -> SourceFixture {
    let original = source(genesis, height, vec![hash(height as u8)]);
    let old = original.cut;
    let state = state_at(genesis, height);
    let work_ids = original.execution.work_ids().to_vec();
    let execution_id = ExecutionSet::new(work_ids.clone()).unwrap().execution_id(
        old.chain_id(),
        old.protocol_version(),
        height,
        previous,
    );
    let cut = CutCommitment::new(
        old.chain_id(),
        old.protocol_version(),
        height,
        height,
        previous,
        execution_id,
        old.registration_root(),
        state.root(),
        old.validator_set_id(),
        old.params_hash(),
        old.transition_id(),
        old.availability_outcome_id(),
        old.availability_certificate_id(),
        old.parent_precommit_receipt_id(),
    );
    let finalized = FinalizedHead::decode_record(
        &FinalizedHead::from_candidate(CutCandidate::new(cut, state).unwrap()).encode(),
    )
    .unwrap();
    let execution =
        CutExecutionRecord::from_finalized_cut(finalized, cut, work_ids, MAX_WORK_IDS).unwrap();
    let source =
        FinalizedCutExecution::verify(execution.clone(), finalized, cut, MAX_WORK_IDS).unwrap();
    SourceFixture {
        source,
        cut,
        finalized,
        execution,
    }
}

#[test]
fn bounded_execution_index_backfill_resumes_after_restart() {
    let path = test_directory("compact-execution-index-backfill");
    let genesis = genesis();
    let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    for height in 1..=5 {
        let source = consistent_source(genesis, height, hash(71));
        persist_source(&store, &source);
        let mut batch = WriteBatch::default();
        batch.put_cf(
            &store.cf(schema::CF_CUT_STATE).unwrap(),
            source.cut.id().as_bytes(),
            state_at(genesis, height).encode(),
        );
        batch.put_cf(
            &store.cf(schema::CF_META).unwrap(),
            FINALIZED_HEAD_KEY,
            source.finalized.encode(),
        );
        store.write_sync(batch).unwrap();
    }
    let limits = BodyPruningLimits::new(2, 2).unwrap();
    assert!(
        store
            .backfill_work_execution_index(genesis, limits)
            .unwrap()
    );
    assert_eq!(store.work_execution_height(hash(1)).unwrap(), Some(1));
    assert_eq!(store.work_execution_height(hash(3)).unwrap(), None);
    drop(store);
    let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    assert!(
        store
            .backfill_work_execution_index(genesis, limits)
            .unwrap()
    );
    assert!(
        !store
            .backfill_work_execution_index(genesis, limits)
            .unwrap()
    );
    for height in 1..=5 {
        assert_eq!(
            store.work_execution_height(hash(height as u8)).unwrap(),
            Some(height)
        );
    }
    let mut batch = WriteBatch::default();
    assert!(
        store
            .stage_work_execution_index(&mut batch, 99, &[hash(1)])
            .is_err()
    );
    assert_eq!(store.work_execution_height(hash(1)).unwrap(), Some(1));
    drop(store);
    remove_test_directory(path);
}
