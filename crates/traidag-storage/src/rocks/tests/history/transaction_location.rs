use super::*;
use crate::{StoreIdentity, rocks::test_support};

#[path = "transaction_location/capacity.rs"]
mod capacity;

#[path = "transaction_location/retention.rs"]
mod retention;

fn hash(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

fn identity() -> StoreIdentity {
    StoreIdentity::new(hash(1), hash(2), hash(3)).unwrap()
}

fn head(identity: StoreIdentity, height: u64, marker: u8) -> DecodedFinalizedHeadRecord {
    let mut bytes = [0_u8; tenrai_traidag::FINALIZED_HEAD_RECORD_BYTES];
    bytes[0..48].copy_from_slice(identity.chain_id().as_bytes());
    bytes[48..50].copy_from_slice(&1_u16.to_be_bytes());
    bytes[50..58].copy_from_slice(&height.to_be_bytes());
    bytes[58..66].copy_from_slice(&height.to_be_bytes());
    bytes[66..114].copy_from_slice(hash(marker).as_bytes());
    bytes[114..162].copy_from_slice(hash(marker.wrapping_add(1)).as_bytes());
    bytes[162..210].copy_from_slice(hash(marker.wrapping_add(2)).as_bytes());
    bytes[210..258].copy_from_slice(identity.params_hash().as_bytes());
    FinalizedHead::decode_record(&bytes).unwrap()
}

fn record(
    head: DecodedFinalizedHeadRecord,
    transaction_id: Hash384,
    work_id: Hash384,
    outcome: crate::FinalizedTransactionOutcome,
) -> FinalizedTransactionRecord {
    FinalizedTransactionRecord::new(
        transaction_id,
        crate::FinalizedTransactionLocation::new(
            head.height(),
            head.cut_id(),
            head.state_root(),
            head.validator_set_id(),
            work_id,
        ),
        outcome,
    )
}

fn write_finality_marker(store: &TraiDagStore, head: DecodedFinalizedHeadRecord) {
    let mut batch = WriteBatch::default();
    batch.put_cf(
        &store.cf(schema::CF_CUT_HEIGHT).unwrap(),
        head.height().to_be_bytes(),
        head.cut_id().as_bytes(),
    );
    batch.put_cf(
        &store.cf(schema::CF_VERIFIED_FINALITY).unwrap(),
        head.cut_id().as_bytes(),
        head.encode(),
    );
    store.write_sync(batch).unwrap();
}

fn write_records(
    store: &TraiDagStore,
    records: &[FinalizedTransactionRecord],
    head: DecodedFinalizedHeadRecord,
    work_ids: &[Hash384],
) {
    let prepared = prepare_new_install_records(store, records, head, work_ids, 8).unwrap();
    let mut batch = WriteBatch::default();
    append_install_records(store, &mut batch, &prepared).unwrap();
    batch.put_cf(
        &store.cf(schema::CF_CUT_EXECUTION).unwrap(),
        head.cut_id().as_bytes(),
        execution_bytes(head, work_ids),
    );
    store.write_sync(batch).unwrap();
}

#[test]
fn later_applied_status_replaces_a_weaker_status_without_a_stale_height_index() {
    let path = test_support::test_directory("transaction-location-replace");
    let identity = identity();
    let store = TraiDagStore::open(&path, identity).unwrap();
    let transaction_id = hash(10);
    let first_work = hash(11);
    let second_work = hash(12);
    let first_head = head(identity, 1, 20);
    let second_head = head(identity, 2, 30);
    write_finality_marker(&store, first_head);
    write_finality_marker(&store, second_head);

    let first = record(
        first_head,
        transaction_id,
        first_work,
        crate::FinalizedTransactionOutcome::NoEffect,
    );
    write_records(&store, &[first], first_head, &[first_work]);
    let applied = record(
        second_head,
        transaction_id,
        second_work,
        crate::FinalizedTransactionOutcome::Applied,
    );
    write_records(&store, &[applied], second_head, &[second_work]);

    assert_eq!(
        store
            .finalized_transaction_location(transaction_id)
            .unwrap(),
        Some(applied)
    );
    assert!(
        store
            .finalized_transaction_locations_at_height(1, None, 8)
            .unwrap()
            .records()
            .is_empty()
    );
    assert_eq!(
        store
            .finalized_transaction_locations_at_height(2, None, 8)
            .unwrap()
            .records(),
        &[applied]
    );

    let weaker = record(
        second_head,
        transaction_id,
        hash(13),
        crate::FinalizedTransactionOutcome::Conflict,
    );
    assert!(matches!(
        prepare_new_install_records(&store, &[weaker], second_head, &[hash(13)], 8),
        Err(CertifiedCutInstallError::TransactionLocationConflict)
    ));

    let third_head = head(identity, 3, 40);
    let duplicate = record(
        third_head,
        transaction_id,
        hash(14),
        crate::FinalizedTransactionOutcome::Conflict,
    );
    let prepared =
        prepare_new_install_records(&store, &[duplicate], third_head, &[hash(14)], 8).unwrap();
    assert!(prepared.writes().is_empty());
    assert_eq!(
        store
            .finalized_transaction_location(transaction_id)
            .unwrap(),
        Some(applied)
    );

    drop(store);
    test_support::remove_test_directory(path);
}

fn execution_bytes(head: DecodedFinalizedHeadRecord, work_ids: &[Hash384]) -> Vec<u8> {
    let set = tenrai_traidag::ExecutionSet::new(work_ids.to_vec()).unwrap();
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&crate::CUT_EXECUTION_RECORD_VERSION.to_be_bytes());
    bytes.extend_from_slice(&head.height().to_be_bytes());
    bytes.extend_from_slice(head.cut_id().as_bytes());
    bytes.extend_from_slice(hash(90).as_bytes());
    bytes.extend_from_slice(set.root().as_bytes());
    bytes.extend_from_slice(&u32::try_from(work_ids.len()).unwrap().to_be_bytes());
    for work in work_ids {
        bytes.extend_from_slice(work.as_bytes());
    }
    bytes
}

#[test]
fn current_location_records_preserve_logical_hashes_across_reopen_and_pruning() {
    let path = test_support::test_directory("transaction-location-current-codec");
    let identity = identity();
    let store = TraiDagStore::open(&path, identity).unwrap();
    let first = head(identity, 1, 20);
    let second = head(identity, 2, 30);
    write_finality_marker(&store, first);
    write_finality_marker(&store, second);
    let older = record(
        first,
        hash(10),
        hash(11),
        crate::FinalizedTransactionOutcome::Applied,
    )
    .with_fee(7);
    let compact = record(
        second,
        hash(12),
        hash(13),
        crate::FinalizedTransactionOutcome::Applied,
    )
    .with_fee(u128::MAX);
    write_records(&store, &[older], first, &[older.location().work_id()]);
    write_records(&store, &[compact], second, &[compact.location().work_id()]);
    assert_eq!(
        store
            .db
            .get_cf(
                &store.cf(schema::CF_TX_LOCATION).unwrap(),
                compact.transaction_id().as_bytes()
            )
            .unwrap()
            .unwrap()
            .len(),
        codec::COMPACT_BYTES,
    );
    drop(store);
    let store = TraiDagStore::open(&path, identity).unwrap();
    assert_eq!(
        store
            .finalized_transaction_location(older.transaction_id())
            .unwrap(),
        Some(older)
    );
    assert_eq!(
        store
            .finalized_transaction_location(compact.transaction_id())
            .unwrap(),
        Some(compact)
    );
    assert_eq!(
        store
            .finalized_transaction_locations_at_height(2, None, 8)
            .unwrap()
            .records(),
        &[compact]
    );
    assert_eq!(
        store
            .prune_finalized_transaction_locations_before(2, 8)
            .unwrap()
            .pruned_records(),
        1
    );
    assert_eq!(
        store
            .finalized_transaction_location(older.transaction_id())
            .unwrap(),
        None
    );
    assert_eq!(
        store
            .finalized_transaction_location(compact.transaction_id())
            .unwrap(),
        Some(compact)
    );
    drop(store);
    test_support::remove_test_directory(path);
}

#[test]
fn compact_locations_require_the_original_execution_dictionary_and_digest() {
    let path = test_support::test_directory("transaction-location-ordinal-integrity");
    let identity = identity();
    let store = TraiDagStore::open(&path, identity).unwrap();
    let finalized = head(identity, 1, 20);
    let record = record(
        finalized,
        hash(10),
        hash(11),
        crate::FinalizedTransactionOutcome::Applied,
    );
    write_finality_marker(&store, finalized);
    write_records(&store, &[record], finalized, &[record.location().work_id()]);
    let primary = store.cf(schema::CF_TX_LOCATION).unwrap();
    let execution = store.cf(schema::CF_CUT_EXECUTION).unwrap();
    let encoded = codec::encode(record, &[record.location().work_id()]).unwrap();
    let mut reader = codec::Reader::new(&store);
    let mut batch = WriteBatch::default();
    batch.delete_cf(&execution, finalized.cut_id().as_bytes());
    store.write_sync(batch).unwrap();
    assert_eq!(
        reader.decode(record.transaction_id(), &encoded).unwrap(),
        record
    );
    assert!(matches!(
        store.finalized_transaction_location(record.transaction_id()),
        Err(FinalizedTransactionLocationStoreError::ExecutionMissing),
    ));
    drop(reader);
    let mut batch = WriteBatch::default();
    batch.put_cf(
        &execution,
        finalized.cut_id().as_bytes(),
        execution_bytes(finalized, &[record.location().work_id()]),
    );
    let mut invalid = encoded;
    invalid[11..13].copy_from_slice(&1_u16.to_be_bytes());
    batch.put_cf(&primary, record.transaction_id().as_bytes(), invalid);
    store.write_sync(batch).unwrap();
    assert!(matches!(
        store.finalized_transaction_location(record.transaction_id()),
        Err(FinalizedTransactionLocationStoreError::WorkOrdinal),
    ));
    let mut batch = WriteBatch::default();
    batch.put_cf(&primary, record.transaction_id().as_bytes(), encoded);
    batch.put_cf(
        &execution,
        finalized.cut_id().as_bytes(),
        execution_bytes(finalized, &[hash(12)]),
    );
    store.write_sync(batch).unwrap();
    assert!(matches!(
        store.finalized_transaction_location(record.transaction_id()),
        Err(FinalizedTransactionLocationStoreError::HeightIndexMismatch),
    ));
    drop(primary);
    drop(execution);
    drop(store);
    test_support::remove_test_directory(path);
}

#[test]
fn location_reader_bounds_metadata_cache_in_both_traversal_orders() {
    let path = test_support::test_directory("transaction-location-cache-bound");
    let identity = identity();
    let store = TraiDagStore::open(&path, identity).unwrap();
    let mut records = Vec::new();
    for index in 0..codec::MAX_CACHED_CUTS + 3 {
        let height = u64::try_from(index + 1).unwrap();
        let marker = u8::try_from(index).unwrap();
        let finalized = head(identity, height, 40 + marker);
        write_finality_marker(&store, finalized);
        let record = record(
            finalized,
            hash(80 + marker),
            hash(100 + marker),
            crate::FinalizedTransactionOutcome::Applied,
        );
        write_records(&store, &[record], finalized, &[record.location().work_id()]);
        records.push(record);
    }
    let mut reader = codec::Reader::new(&store);
    for record in records.iter().cycle().take(records.len() * 2) {
        assert_eq!(reader.read(record.transaction_id()).unwrap(), Some(*record));
        reader.require_finality(*record).unwrap();
        assert!(reader.cached_cuts() <= codec::MAX_CACHED_CUTS);
    }
    drop(reader);
    let mut reader = codec::Reader::new(&store);
    for record in records.iter().rev().cycle().take(records.len() * 2) {
        let encoded = codec::encode(*record, &[record.location().work_id()]).unwrap();
        let decoded = reader.decode(record.transaction_id(), &encoded).unwrap();
        assert_eq!(decoded, *record);
        assert!(matches!(
            reader.decode(record.transaction_id(), &record.encode()),
            Err(FinalizedTransactionLocationStoreError::Record(
                FinalizedTransactionRecordError::WrongLength
            ))
        ));
        reader.require_finality(decoded).unwrap();
        assert!(reader.cached_cuts() <= codec::MAX_CACHED_CUTS);
    }
    drop(reader);
    drop(store);
    test_support::remove_test_directory(path);
}
