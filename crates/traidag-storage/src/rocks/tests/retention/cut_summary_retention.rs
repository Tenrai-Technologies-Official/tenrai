use super::{
    BodyPruningStoreError, CutReward, CutSummaryRecord, CutSummaryRetirementError, TraiDagStore,
    availability_history_retention_tests::{persist_source, prepared_store, source},
    cut_summary::work_reward_index_key,
    retention::CUT_SUMMARY_RETIREMENT_CURSOR_KEY,
    retention_recovery_proof::RETENTION_RECOVERY_PROOF_KEY,
    retention_tests::hash,
    schema,
};
use crate::{BodyPruningLimits, rocks::test_support::remove_test_directory};
use rocksdb::WriteBatch;
use tenrai_primitives::Hash384;

fn reward(seed: u8, height: u64) -> CutReward {
    CutReward {
        block_id: Hash384([seed; 48]),
        transaction_id: Hash384([seed.wrapping_add(1); 48]),
        output_index: 0,
        amount: 12,
        fee_claim: 5,
        subsidy_claim: 7,
        execution_height: height,
        payable_from_height: height,
    }
}

fn put_summary(store: &TraiDagStore, height: u64, reward: CutReward) {
    let mut batch = WriteBatch::default();
    store
        .stage_cut_summary(
            &mut batch,
            height,
            &CutSummaryRecord::new(height, vec![reward], 0, Vec::new()),
        )
        .unwrap();
    store.write_sync(batch).unwrap();
}

fn set_cursor(store: &TraiDagStore, height: u64) {
    store
        .db
        .put_cf(
            &store.cf(schema::CF_RETENTION).unwrap(),
            CUT_SUMMARY_RETIREMENT_CURSOR_KEY,
            height.to_be_bytes(),
        )
        .unwrap();
}

fn cursor(store: &TraiDagStore) -> Option<u64> {
    store
        .db
        .get_cf(
            &store.cf(schema::CF_RETENTION).unwrap(),
            CUT_SUMMARY_RETIREMENT_CURSOR_KEY,
        )
        .unwrap()
        .map(|bytes| {
            let bytes: &[u8] = bytes.as_ref();
            u64::from_be_bytes(bytes.try_into().unwrap())
        })
}

#[test]
fn retirement_is_bounded_restart_safe_and_stops_at_the_body_floor() {
    let (path, store, genesis, _) = prepared_store("cut-summary-retirement");
    for height in 97..=99 {
        persist_source(&store, &source(genesis, height));
    }
    let first = reward(11, 97);
    let second = reward(12, 98);
    let third = reward(13, 99);
    let retained = reward(14, 100);
    put_summary(&store, 97, first);
    put_summary(&store, 98, second);
    put_summary(&store, 99, third);
    put_summary(&store, 100, retained);
    set_cursor(&store, 97);

    let applied = store
        .retire_cut_summaries(genesis, BodyPruningLimits::new(2, 4).unwrap())
        .unwrap();
    assert_eq!(applied.retired_cut_summaries(), 2);
    assert!(applied.pending());
    assert!(store.cut_summary(97).unwrap().is_none());
    assert!(store.cut_summary(98).unwrap().is_none());
    assert!(store.cut_summary(99).unwrap().is_some());
    assert_eq!(store.paid_work_reward(first.block_id).unwrap(), None);
    assert_eq!(store.paid_work_reward(second.block_id).unwrap(), None);
    assert_eq!(cursor(&store), Some(99));

    drop(store);
    let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    let applied = store
        .retire_cut_summaries(genesis, BodyPruningLimits::new(2, 4).unwrap())
        .unwrap();
    assert_eq!(applied.retired_cut_summaries(), 1);
    assert!(!applied.pending());
    assert!(store.cut_summary(99).unwrap().is_none());
    assert_eq!(store.paid_work_reward(third.block_id).unwrap(), None);
    assert_eq!(
        store.cut_summary(100).unwrap(),
        Some(CutSummaryRecord::new(100, vec![retained], 0, Vec::new()))
    );
    assert!(store.paid_work_reward(retained.block_id).unwrap().is_some());
    assert_eq!(cursor(&store), Some(100));
    drop(store);
    remove_test_directory(path);
}

#[test]
fn summary_retirement_defers_for_install_and_durability() {
    let (path, store, genesis, _) = prepared_store("cut-summary-retirement-install");
    persist_source(&store, &source(genesis, 99));
    let reward = reward(51, 99);
    put_summary(&store, 99, reward);
    set_cursor(&store, 99);
    let limits = BodyPruningLimits::new(2, 4).unwrap();

    for lock in [&store.install_lock, &store.durability_lock] {
        let deferred = std::thread::scope(|scope| {
            let guard = lock.lock().unwrap();
            let (sender, receiver) = std::sync::mpsc::channel();
            let store = &store;
            scope.spawn(move || {
                let result = store.retire_cut_summaries(genesis, limits);
                let _ = sender.send(result);
            });
            let result = receiver.recv_timeout(std::time::Duration::from_secs(2));
            drop(guard);
            result
        })
        .expect("summary retirement must return while cut storage is busy")
        .unwrap();
        assert_eq!(deferred.retired_cut_summaries(), 0);
        assert!(deferred.pending());
        assert_eq!(cursor(&store), Some(99));
        assert!(store.cut_summary(99).unwrap().is_some());
        assert!(store.paid_work_reward(reward.block_id).unwrap().is_some());
    }

    let applied = store.retire_cut_summaries(genesis, limits).unwrap();
    assert_eq!(applied.retired_cut_summaries(), 1);
    assert!(!applied.pending());
    drop(store);

    let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    assert_eq!(cursor(&store), Some(100));
    assert!(store.cut_summary(99).unwrap().is_none());
    assert_eq!(store.paid_work_reward(reward.block_id).unwrap(), None);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn an_invalid_reward_index_blocks_retirement_without_advancing_the_cursor() {
    let (path, store, genesis, _) = prepared_store("cut-summary-retirement-index");
    persist_source(&store, &source(genesis, 99));
    let reward = reward(21, 99);
    put_summary(&store, 99, reward);
    set_cursor(&store, 99);
    store
        .db
        .put_cf(
            &store.cf(schema::CF_CUT_SUMMARY).unwrap(),
            work_reward_index_key(reward.block_id),
            98_u64.to_be_bytes(),
        )
        .unwrap();

    assert!(matches!(
        store.retire_cut_summaries(genesis, BodyPruningLimits::new(2, 4).unwrap()),
        Err(CutSummaryRetirementError::RewardIndexMismatch)
    ));
    assert_eq!(cursor(&store), Some(99));
    assert!(store.cut_summary(99).unwrap().is_some());
    assert!(store.paid_work_reward(reward.block_id).is_err());
    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_recovery_proof_is_required_before_summary_retirement() {
    let (path, store, genesis, _) = prepared_store("cut-summary-retirement-proof");
    persist_source(&store, &source(genesis, 99));
    let reward = reward(31, 99);
    put_summary(&store, 99, reward);
    set_cursor(&store, 99);
    store
        .db
        .delete_cf(
            &store.cf(schema::CF_RETENTION).unwrap(),
            RETENTION_RECOVERY_PROOF_KEY,
        )
        .unwrap();

    assert!(matches!(
        store.retire_cut_summaries(genesis, BodyPruningLimits::new(2, 4).unwrap()),
        Err(CutSummaryRetirementError::BodyPruning(
            BodyPruningStoreError::SnapshotRecoveryUnverified
        ))
    ));
    assert_eq!(cursor(&store), Some(99));
    assert!(store.cut_summary(99).unwrap().is_some());
    assert!(store.paid_work_reward(reward.block_id).unwrap().is_some());
    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_missing_summary_advances_only_across_a_finalized_cut() {
    let (path, store, genesis, _) = prepared_store("cut-summary-retirement-missing");
    persist_source(&store, &source(genesis, 99));
    set_cursor(&store, 99);

    let applied = store
        .retire_cut_summaries(genesis, BodyPruningLimits::new(2, 4).unwrap())
        .unwrap();
    assert_eq!(applied.retired_cut_summaries(), 0);
    assert!(!applied.pending());
    assert_eq!(cursor(&store), Some(100));
    assert_eq!(store.paid_work_reward(hash(99)).unwrap(), None);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_missing_finalized_source_does_not_advance_the_cursor() {
    let (path, store, genesis, _) = prepared_store("cut-summary-retirement-source");
    let reward = reward(41, 99);
    put_summary(&store, 99, reward);
    set_cursor(&store, 99);

    assert!(matches!(
        store.retire_cut_summaries(genesis, BodyPruningLimits::new(2, 4).unwrap()),
        Err(CutSummaryRetirementError::BodyPruning(
            BodyPruningStoreError::SourceHeightMissing
        ))
    ));
    assert_eq!(cursor(&store), Some(99));
    assert!(store.cut_summary(99).unwrap().is_some());
    assert!(store.paid_work_reward(reward.block_id).unwrap().is_some());
    drop(store);
    remove_test_directory(path);
}
