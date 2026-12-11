use super::{
    TraiDagStore,
    availability_history::AvailabilityHistoryRecord,
    retention::{AVAILABILITY_HISTORY_FLOOR_KEY, BODY_HISTORY_FLOOR_KEY},
    retention_tests::{finalized_head, hash, manifest},
    schema,
};
use crate::rocks::test_support::{remove_test_directory, test_directory};
use crate::{
    AvailableWorkRecord, BodyPruningLimits, CutExecutionRecord, FinalizedCutExecution,
    RetentionCheckpoint, RetentionFloors, SnapshotAnchor, StoreIdentity,
};
use rocksdb::WriteBatch;
use tenrai_primitives::{Hash384, SpendLock};
use tenrai_traidag::{
    AvailabilityQueueEntry, ConsensusProfile, CutCommitment, ExecutionSet,
    FINALIZED_HEAD_RECORD_BYTES, FinalizedHead, GenesisDescriptor, ParentPrecommitReceipt,
    ParentSet, WorkBody, WorkHeader,
};

const MAX_WORK_IDS: u32 = 256;

pub(super) struct SourceFixture {
    source: FinalizedCutExecution,
    cut: CutCommitment,
    finalized: tenrai_traidag::DecodedFinalizedHeadRecord,
    execution: CutExecutionRecord,
}

pub(super) fn prepared_store(
    label: &str,
) -> (
    std::path::PathBuf,
    TraiDagStore,
    GenesisDescriptor,
    ConsensusProfile,
) {
    let path = test_directory(label);
    let profile = super::epoch_snapshot_tests::profile();
    let genesis = GenesisDescriptor::new(profile, hash(5), hash(6), hash(7)).unwrap();
    let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    let state = super::epoch_snapshot_tests::state(profile, 100, 90);
    let cut_id = hash(70);
    let finalized = finalized_head(genesis, cut_id, state);
    let manifest = manifest(genesis, cut_id, state);
    let checkpoint = RetentionCheckpoint::from_finalized_head(
        StoreIdentity::from_genesis(genesis).unwrap(),
        finalized,
        SnapshotAnchor::new(100, cut_id, state.root(), manifest.commitment()).unwrap(),
        RetentionFloors::new(100, 100, 100, 100),
        1,
    )
    .unwrap();

    let mut batch = WriteBatch::default();
    batch.put_cf(
        &store.cf(schema::CF_META).unwrap(),
        super::install::FINALIZED_HEAD_KEY,
        finalized.encode(),
    );
    batch.put_cf(
        &store.cf(schema::CF_CUT_HEIGHT).unwrap(),
        100_u64.to_be_bytes(),
        cut_id.as_bytes(),
    );
    batch.put_cf(
        &store.cf(schema::CF_CUT_STATE).unwrap(),
        cut_id.as_bytes(),
        state.encode(),
    );
    batch.put_cf(
        &store.cf(schema::CF_VERIFIED_FINALITY).unwrap(),
        cut_id.as_bytes(),
        finalized.encode(),
    );
    batch.put_cf(
        &store.cf(schema::CF_RETENTION).unwrap(),
        BODY_HISTORY_FLOOR_KEY,
        100_u64.to_be_bytes(),
    );
    store.write_sync(batch).unwrap();
    store
        .persist_retention_metadata(genesis, checkpoint, manifest)
        .unwrap();
    let metadata = store.load_retention_metadata(genesis).unwrap().unwrap();
    store.record_retention_recovery_proof(&metadata).unwrap();
    (path, store, genesis, profile)
}

pub(super) fn source(genesis: GenesisDescriptor, height: u64) -> SourceFixture {
    let execution = ExecutionSet::new(Vec::new()).unwrap();
    let previous = hash(71);
    let cut = CutCommitment::new(
        genesis.chain_id(),
        genesis.protocol_version(),
        height,
        height,
        previous,
        execution.execution_id(
            genesis.chain_id(),
            genesis.protocol_version(),
            height,
            previous,
        ),
        hash(72),
        hash(73),
        hash(74),
        genesis.params_hash(),
        hash(75),
        hash(76),
        hash(77),
        ParentPrecommitReceipt::not_sampled().id(),
    );
    let mut bytes = [0_u8; FINALIZED_HEAD_RECORD_BYTES];
    bytes[..48].copy_from_slice(cut.chain_id().as_bytes());
    bytes[48..50].copy_from_slice(&cut.protocol_version().to_be_bytes());
    bytes[50..58].copy_from_slice(&cut.height().to_be_bytes());
    bytes[58..66].copy_from_slice(&cut.pacing_slot().to_be_bytes());
    bytes[66..114].copy_from_slice(cut.id().as_bytes());
    bytes[114..162].copy_from_slice(cut.post_state_root().as_bytes());
    bytes[162..210].copy_from_slice(cut.validator_set_id().as_bytes());
    bytes[210..258].copy_from_slice(cut.params_hash().as_bytes());
    let finalized = FinalizedHead::decode_record(&bytes).unwrap();
    let execution =
        CutExecutionRecord::from_finalized_cut(finalized, cut, Vec::new(), MAX_WORK_IDS).unwrap();
    let source =
        FinalizedCutExecution::verify(execution.clone(), finalized, cut, MAX_WORK_IDS).unwrap();
    SourceFixture {
        source,
        cut,
        finalized,
        execution,
    }
}

pub(super) fn persist_source(store: &TraiDagStore, source: &SourceFixture) {
    let cut_id = source.source.cut_id();
    let mut batch = WriteBatch::default();
    batch.put_cf(
        &store.cf(schema::CF_CUT_HEIGHT).unwrap(),
        source.source.height().to_be_bytes(),
        cut_id.as_bytes(),
    );
    batch.put_cf(
        &store.cf(schema::CF_CUT).unwrap(),
        cut_id.as_bytes(),
        source.cut.encode(),
    );
    batch.put_cf(
        &store.cf(schema::CF_VERIFIED_FINALITY).unwrap(),
        cut_id.as_bytes(),
        source.finalized.encode(),
    );
    batch.put_cf(
        &store.cf(schema::CF_CUT_EXECUTION).unwrap(),
        cut_id.as_bytes(),
        source.execution.encode(),
    );
    store.write_sync(batch).unwrap();
}

fn available_work(profile: ConsensusProfile) -> AvailableWorkRecord {
    available_work_with_nonce(profile, 33)
}

fn available_work_with_nonce(profile: ConsensusProfile, nonce: u8) -> AvailableWorkRecord {
    let rules = profile.execution_rules();
    let body = WorkBody::new(
        ParentSet::new(Vec::new()).unwrap(),
        Vec::new(),
        rules.work_body(),
    )
    .unwrap();
    let header = WorkHeader::new(
        rules.chain_id(),
        hash(31),
        body.parents_root(),
        body.payload_root(),
        u32::try_from(body.encode().len()).unwrap(),
        rules.work_mass().payload_mass(&body).unwrap(),
        SpendLock::key_mldsa65([32; 40]).unwrap(),
        [nonce; 32],
        [34; 32],
    )
    .unwrap();
    let mut bytes = [0_u8; tenrai_traidag::AVAILABILITY_QUEUE_ENTRY_BYTES];
    bytes[..48].copy_from_slice(header.block_id().as_bytes());
    bytes[48..96].copy_from_slice(header.work_ref().as_bytes());
    bytes[104..152].copy_from_slice(profile.admission().profile_id().as_bytes());
    bytes[160..168].copy_from_slice(&u64::from(header.payload_length()).to_be_bytes());
    bytes[168..176].copy_from_slice(&header.payload_mass().to_be_bytes());
    bytes[180..188].copy_from_slice(&97_u64.to_be_bytes());
    AvailableWorkRecord::new(
        AvailabilityQueueEntry::from_bytes(&bytes).unwrap(),
        header,
        body,
        profile.into(),
    )
    .unwrap()
}

fn availability_record_bytes(height: u64, cut_id: Hash384, admitted: &[Hash384]) -> Vec<u8> {
    let mut bytes =
        Vec::with_capacity(crate::CUT_AVAILABILITY_RECORD_PREFIX_BYTES + admitted.len() * 48);
    bytes.extend_from_slice(&crate::CUT_AVAILABILITY_RECORD_VERSION.to_be_bytes());
    bytes.extend_from_slice(&height.to_be_bytes());
    for hash in [cut_id, hash(81), hash(82), hash(83), hash(84), hash(85)] {
        bytes.extend_from_slice(hash.as_bytes());
    }
    bytes.extend_from_slice(&u32::try_from(admitted.len()).unwrap().to_be_bytes());
    bytes.extend_from_slice(&0_u32.to_be_bytes());
    bytes.extend_from_slice(&0_u32.to_be_bytes());
    for block_id in admitted {
        bytes.extend_from_slice(block_id.as_bytes());
    }
    bytes
}

fn put_availability_record(store: &TraiDagStore, source: &SourceFixture, admitted: &[Hash384]) {
    store
        .db
        .put_cf(
            &store.cf(schema::CF_CUT_AVAILABILITY).unwrap(),
            source.source.cut_id().as_bytes(),
            availability_record_bytes(source.source.height(), source.source.cut_id(), admitted),
        )
        .unwrap();
}

fn put_history(store: &TraiDagStore, work: &AvailableWorkRecord, references: u32) {
    let mut bytes = AvailabilityHistoryRecord::new(work).encode();
    for _ in 1..references {
        bytes = AvailabilityHistoryRecord::increment_encoded(&bytes, work).unwrap();
    }
    store
        .db
        .put_cf(
            &store.cf(schema::CF_WORK_AVAILABILITY_HISTORY).unwrap(),
            work.block_id().as_bytes(),
            bytes,
        )
        .unwrap();
}

fn history_references(store: &TraiDagStore, block_id: Hash384) -> Option<u32> {
    store
        .db
        .get_cf(
            &store.cf(schema::CF_WORK_AVAILABILITY_HISTORY).unwrap(),
            block_id.as_bytes(),
        )
        .unwrap()
        .map(|bytes| u32::from_be_bytes(bytes[2..6].try_into().unwrap()))
}

fn set_retirement_floor(store: &TraiDagStore, floor: u64) {
    store
        .db
        .put_cf(
            &store.cf(schema::CF_RETENTION).unwrap(),
            AVAILABILITY_HISTORY_FLOOR_KEY,
            floor.to_be_bytes(),
        )
        .unwrap();
}

#[test]
fn retirement_releases_shared_history_once_per_cut_and_survives_restart() {
    let (path, store, genesis, profile) = prepared_store("availability-history-retirement");
    let work = available_work(profile);
    let block_id = work.block_id();
    let source_first = source(genesis, 97);
    let source_second = source(genesis, 98);
    let source_third = source(genesis, 99);
    for source in [&source_first, &source_second, &source_third] {
        persist_source(&store, source);
        put_availability_record(&store, source, &[block_id]);
    }
    put_history(&store, &work, 3);
    set_retirement_floor(&store, 97);

    let applied = store
        .retire_availability_history(
            genesis,
            profile.into(),
            BodyPruningLimits::new(2, 4).unwrap(),
        )
        .unwrap();
    assert_eq!(applied.retired_cut_records(), 2);
    assert_eq!(applied.released_work_records(), 1);
    assert!(applied.pending());
    assert_eq!(history_references(&store, block_id), Some(1));
    assert!(
        store
            .db
            .get_cf(
                &store.cf(schema::CF_CUT_AVAILABILITY).unwrap(),
                source_first.source.cut_id().as_bytes(),
            )
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .db
            .get_cf(
                &store.cf(schema::CF_CUT_AVAILABILITY).unwrap(),
                source_second.source.cut_id().as_bytes(),
            )
            .unwrap()
            .is_none()
    );
    assert_eq!(
        store
            .db
            .get_cf(
                &store.cf(schema::CF_RETENTION).unwrap(),
                AVAILABILITY_HISTORY_FLOOR_KEY
            )
            .unwrap()
            .unwrap(),
        99_u64.to_be_bytes()
    );

    drop(store);
    let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    let second = store
        .retire_availability_history(
            genesis,
            profile.into(),
            BodyPruningLimits::new(2, 4).unwrap(),
        )
        .unwrap();
    assert_eq!(second.retired_cut_records(), 1);
    assert_eq!(second.released_work_records(), 1);
    assert!(!second.pending());
    assert_eq!(history_references(&store, block_id), None);
    assert!(
        store
            .db
            .get_cf(
                &store.cf(schema::CF_CUT_AVAILABILITY).unwrap(),
                source_third.source.cut_id().as_bytes(),
            )
            .unwrap()
            .is_none()
    );
    drop(store);
    remove_test_directory(path);
}

#[test]
fn availability_retirement_defers_for_install_and_durability() {
    use std::{sync::mpsc, thread, time::Duration};

    let (path, store, genesis, profile) = prepared_store("availability-history-install-turn");
    let work = available_work(profile);
    let id = work.block_id();
    let source = source(genesis, 99);
    persist_source(&store, &source);
    put_availability_record(&store, &source, &[id]);
    put_history(&store, &work, 1);
    set_retirement_floor(&store, 99);
    let rules = profile.into();
    let limits = BodyPruningLimits::new(1, 4).unwrap();
    let head = store.finalized_head(genesis, rules).unwrap();
    for lock in [&store.install_lock, &store.durability_lock] {
        let prepared = store
            .prepare_availability_retirement(genesis, rules, limits)
            .unwrap()
            .unwrap();
        let deferred = thread::scope(|scope| {
            let guard = lock.lock().unwrap();
            let (send, receive) = mpsc::channel();
            let store = &store;
            scope.spawn(move || {
                let result = store.apply_prepared_availability_retirement(genesis, prepared);
                let _ = send.send(result);
            });
            let result = receive.recv_timeout(Duration::from_secs(2));
            drop(guard);
            result
        })
        .expect("retirement must return while cut storage is busy")
        .unwrap();
        assert!(deferred.pending());
        assert_eq!(deferred.retired_cut_records(), 0);
        assert_eq!(deferred.released_work_records(), 0);
        assert_eq!(history_references(&store, id), Some(1));
        assert_eq!(
            store
                .get_value(schema::CF_RETENTION, AVAILABILITY_HISTORY_FLOOR_KEY)
                .unwrap()
                .unwrap(),
            99_u64.to_be_bytes()
        );
    }

    let applied = store
        .retire_availability_history(genesis, rules, limits)
        .unwrap();
    assert_eq!(applied.retired_cut_records(), 1);
    assert_eq!(applied.released_work_records(), 1);
    assert_eq!(history_references(&store, id), None);
    assert_eq!(store.finalized_head(genesis, rules).unwrap(), head);
    drop(store);
    remove_test_directory(path);
}

fn retired_without_barrier(
    label: &str,
) -> (
    std::path::PathBuf,
    TraiDagStore,
    GenesisDescriptor,
    ConsensusProfile,
    Hash384,
) {
    let (path, store, genesis, profile) = prepared_store(label);
    let work = available_work(profile);
    let id = work.block_id();
    let source = source(genesis, 99);
    persist_source(&store, &source);
    put_availability_record(&store, &source, &[id]);
    put_history(&store, &work, 1);
    set_retirement_floor(&store, 99);
    let limits = BodyPruningLimits::new(1, 4).unwrap();
    store.sync_logged().unwrap();
    let prepared = store
        .prepare_availability_retirement(genesis, profile.into(), limits)
        .unwrap()
        .unwrap();
    let applied = store
        .apply_prepared_availability_retirement(genesis, prepared)
        .unwrap();
    assert_eq!(applied.retired_cut_records(), 1);
    // The journal barrier before a vote does not carry the retirement.
    assert!(!store.has_logged_records());
    (path, store, genesis, profile, id)
}

fn fail_next_sync() {
    crate::rocks::DURABILITY_TEST_HOOK.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(|| {
            Err(crate::rocks::StoreError::Io(std::io::Error::other(
                "injected durability failure",
            )))
        }));
    });
}

#[test]
fn retirement_batches_wait_for_one_barrier_that_reports_a_failed_sync() {
    let (path, store, genesis, _, id) = retired_without_barrier("availability-history-barrier");
    fail_next_sync();
    assert!(store.sync_unsynced().is_err());
    assert!(store.has_logged_records());
    store.sync_unsynced().unwrap();
    assert!(!store.has_logged_records());
    drop(store);
    let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    assert_eq!(history_references(&store, id), None);
    assert_eq!(
        store
            .get_value(schema::CF_RETENTION, AVAILABILITY_HISTORY_FLOOR_KEY)
            .unwrap()
            .unwrap(),
        100_u64.to_be_bytes()
    );
    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_later_synced_write_takes_the_retirement_to_disk_and_spares_its_barrier() {
    let (path, store, _, _, _) = retired_without_barrier("availability-history-covered");
    let mut batch = WriteBatch::default();
    batch.put_cf(
        &store.cf(schema::CF_RETENTION).unwrap(),
        b"test-later-synced-write",
        [1],
    );
    store.write_sync(batch).unwrap();
    fail_next_sync();
    store.sync_unsynced().unwrap();
    let barrier_skipped =
        crate::rocks::DURABILITY_TEST_HOOK.with(|hook| hook.borrow_mut().take().is_some());
    assert!(barrier_skipped);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_power_cut_leaves_a_retirement_whole_or_untouched() {
    use crate::rocks::test_support::{power_cut_copy, wal_lengths};

    let (path, store, genesis, profile) = prepared_store("availability-history-power-cut");
    let work = available_work(profile);
    let id = work.block_id();
    let source = source(genesis, 99);
    persist_source(&store, &source);
    put_availability_record(&store, &source, &[id]);
    put_history(&store, &work, 1);
    set_retirement_floor(&store, 99);
    store.db.flush_wal(true).unwrap();
    let before = wal_lengths(&path);
    let limits = BodyPruningLimits::new(1, 4).unwrap();
    let prepared = store
        .prepare_availability_retirement(genesis, profile.into(), limits)
        .unwrap()
        .unwrap();
    let applied = store
        .apply_prepared_availability_retirement(genesis, prepared)
        .unwrap();
    assert_eq!(applied.retired_cut_records(), 1);
    // The store is never closed; each copy loses the log from another byte of the batch on.
    let after = wal_lengths(&path);
    let newest = after.keys().max().unwrap().clone();
    let (start, end) = (before.get(&newest).copied().unwrap_or(0), after[&newest]);
    assert!(end > start);
    for cut in [start, start + 1, start.midpoint(end), end - 1, end] {
        let mut kept = after.clone();
        kept.insert(newest.clone(), cut);
        let copy = power_cut_copy(&path, &kept, "availability-history-power-cut-copy");
        let recovered = TraiDagStore::open_with_genesis(&copy, genesis).unwrap();
        let floor = recovered
            .get_value(schema::CF_RETENTION, AVAILABILITY_HISTORY_FLOOR_KEY)
            .unwrap()
            .unwrap();
        let record = recovered
            .db
            .get_cf(
                &recovered.cf(schema::CF_CUT_AVAILABILITY).unwrap(),
                source.source.cut_id().as_bytes(),
            )
            .unwrap();
        let references = history_references(&recovered, id);
        let retired = floor == 100_u64.to_be_bytes();
        if retired {
            assert_eq!((record, references), (None, None), "cut at byte {cut}");
        } else {
            assert_eq!(floor, 99_u64.to_be_bytes(), "cut at byte {cut}");
            assert!(record.is_some(), "cut at byte {cut}");
            assert_eq!(references, Some(1), "cut at byte {cut}");
        }
        assert_eq!(retired, cut == end, "cut at byte {cut}");
        drop(recovered);
        remove_test_directory(copy);
    }
    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_maintenance_pass_first_takes_the_last_passes_batches_to_disk() {
    let (path, store, genesis, profile, _) = retired_without_barrier("availability-history-pass");
    let limits = crate::RetentionLimits {
        pruning: BodyPruningLimits::new(1, 4).unwrap(),
        kept_height: None,
        keep_private_rows: true,
        compact_history_days: None,
    };
    let policy = crate::PruningPolicy::new(1, u32::MAX).unwrap();
    fail_next_sync();
    let pass = store.maintain_retention(genesis, profile.into(), policy, limits);
    assert!(matches!(
        pass,
        Err(crate::RetentionMaintenanceError::Retention(
            crate::RetentionStoreError::Storage(crate::rocks::StoreError::Io(_))
        ))
    ));
    assert!(store.has_logged_records());
    drop(store);
    remove_test_directory(path);
}

#[test]
fn retirement_keeps_references_added_after_preparation() {
    let (path, store, genesis, profile) = prepared_store("availability-history-new-reference");
    let work = available_work(profile);
    let id = work.block_id();
    let source = source(genesis, 99);
    persist_source(&store, &source);
    put_availability_record(&store, &source, &[id]);
    put_history(&store, &work, 1);
    set_retirement_floor(&store, 99);

    let prepared = store
        .prepare_availability_retirement(
            genesis,
            profile.into(),
            BodyPruningLimits::new(1, 4).unwrap(),
        )
        .unwrap()
        .unwrap();
    put_history(&store, &work, 2);

    let applied = store
        .apply_prepared_availability_retirement(genesis, prepared)
        .unwrap();
    assert_eq!(applied.retired_cut_records(), 1);
    assert_eq!(applied.released_work_records(), 1);
    assert!(!applied.pending());
    assert_eq!(history_references(&store, id), Some(1));
    drop(store);
    remove_test_directory(path);
}

#[test]
fn overlapping_retirement_batches_do_not_release_the_same_reference_twice() {
    let (path, store, genesis, profile) = prepared_store("availability-history-overlapping");
    let work = available_work(profile);
    let id = work.block_id();
    for height in [98, 99] {
        let source = source(genesis, height);
        persist_source(&store, &source);
        put_availability_record(&store, &source, &[id]);
    }
    put_history(&store, &work, 2);
    set_retirement_floor(&store, 98);

    let limits = BodyPruningLimits::new(1, 4).unwrap();
    let first = store
        .prepare_availability_retirement(genesis, profile.into(), limits)
        .unwrap()
        .unwrap();
    let stale = store
        .prepare_availability_retirement(genesis, profile.into(), limits)
        .unwrap()
        .unwrap();
    let applied = store
        .apply_prepared_availability_retirement(genesis, first)
        .unwrap();
    assert_eq!(applied.retired_cut_records(), 1);
    let skipped = store
        .apply_prepared_availability_retirement(genesis, stale)
        .unwrap();
    assert_eq!(skipped.retired_cut_records(), 0);
    assert_eq!(skipped.released_work_records(), 0);
    assert!(skipped.pending());
    assert_eq!(history_references(&store, id), Some(1));

    let applied = store
        .retire_availability_history(genesis, profile.into(), limits)
        .unwrap();
    assert_eq!(applied.retired_cut_records(), 1);
    assert_eq!(history_references(&store, id), None);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn missing_replay_work_does_not_advance_retirement_progress() {
    let (path, store, genesis, profile) = prepared_store("availability-history-missing-work");
    let source = source(genesis, 99);
    persist_source(&store, &source);
    put_availability_record(&store, &source, &[hash(91)]);
    set_retirement_floor(&store, 99);

    assert!(matches!(
        store.retire_availability_history(
            genesis,
            profile.into(),
            BodyPruningLimits::new(2, 4).unwrap()
        ),
        Err(super::AvailabilityHistoryRetirementError::WorkHistoryMissing)
    ));
    assert!(
        store
            .db
            .get_cf(
                &store.cf(schema::CF_CUT_AVAILABILITY).unwrap(),
                source.source.cut_id().as_bytes(),
            )
            .unwrap()
            .is_some()
    );
    assert_eq!(
        store
            .db
            .get_cf(
                &store.cf(schema::CF_RETENTION).unwrap(),
                AVAILABILITY_HISTORY_FLOOR_KEY,
            )
            .unwrap()
            .unwrap(),
        99_u64.to_be_bytes()
    );
    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_registered_block_is_kept_once_and_its_history_still_serves_and_retires() {
    let (path, store, genesis, profile) = prepared_store("availability-history-retained");
    let work = available_work(profile);
    let block_id = work.block_id();
    // Registered in the same cut, its record only in the batch so far.
    let staged_work = available_work_with_nonce(profile, 35);
    let other = available_work_with_nonce(profile, 36);
    let sources = [source(genesis, 98), source(genesis, 99)];
    for source in &sources {
        persist_source(&store, source);
        put_availability_record(&store, source, &[block_id]);
    }
    put_history(&store, &work, 2);
    put_history(&store, &other, 1);
    let full = store
        .get_value(schema::CF_WORK_AVAILABILITY_HISTORY, block_id.as_bytes())
        .unwrap()
        .unwrap();

    let mut batch = WriteBatch::default();
    let retained = [&work, &staged_work].map(|work| {
        let retained =
            crate::RetainedWork::new(work.header(), work.body(), 99, profile.into()).unwrap();
        store
            .put_value(
                &mut batch,
                schema::CF_WORK_HEADER,
                retained.block_id().as_bytes(),
                retained.header(),
            )
            .unwrap();
        store
            .put_value(
                &mut batch,
                schema::CF_WORK_BODY,
                retained.block_id().as_bytes(),
                retained.body(),
            )
            .unwrap();
        retained
    });
    let mut staged = std::collections::BTreeMap::new();
    staged.insert(
        staged_work.block_id(),
        AvailabilityHistoryRecord::new(&staged_work).encode(),
    );
    store
        .stage_retained_history(&mut batch, &retained, staged)
        .unwrap();
    store.write_sync(batch).unwrap();

    for (id, references) in [(block_id, 2), (staged_work.block_id(), 1)] {
        let counted = store
            .get_value(schema::CF_WORK_AVAILABILITY_HISTORY, id.as_bytes())
            .unwrap()
            .unwrap();
        assert!(AvailabilityHistoryRecord::is_retained_reference(&counted).unwrap());
        assert!(
            counted.len() < full.len() / 10,
            "the block is not stored a second time"
        );
        assert_eq!(history_references(&store, id), Some(references));
    }
    assert!(store.retained_work_is(&work).unwrap());
    assert!(store.retained_work_is(&staged_work).unwrap());
    assert!(!store.retained_work_is(&other).unwrap());
    assert_eq!(
        store
            .historical_available_work(profile.into(), staged_work.block_id())
            .unwrap(),
        Some((staged_work.header().clone(), staged_work.body().clone()))
    );
    assert_eq!(
        store
            .historical_available_work(profile.into(), block_id)
            .unwrap(),
        Some((work.header().clone(), work.body().clone()))
    );
    assert!(
        !AvailabilityHistoryRecord::is_retained_reference(
            &store
                .get_value(
                    schema::CF_WORK_AVAILABILITY_HISTORY,
                    other.block_id().as_bytes()
                )
                .unwrap()
                .unwrap()
        )
        .unwrap(),
        "a block the cut does not register keeps its own copy"
    );

    store
        .db
        .delete_cf(
            &store.cf(schema::CF_WORK_BODY).unwrap(),
            block_id.as_bytes(),
        )
        .unwrap();
    assert_eq!(
        store
            .historical_available_work(profile.into(), block_id)
            .unwrap(),
        None,
        "a pruned body makes the replay unservable instead of serving something else"
    );

    set_retirement_floor(&store, 98);
    let applied = store
        .retire_availability_history(
            genesis,
            profile.into(),
            BodyPruningLimits::new(4, 4).unwrap(),
        )
        .unwrap();
    assert_eq!(applied.retired_cut_records(), 2);
    assert_eq!(applied.released_work_records(), 1);
    assert_eq!(history_references(&store, block_id), None);
    drop(store);
    remove_test_directory(path);
}
