use super::*;
use crate::{
    StoreIdentity,
    rocks::test_support::{remove_test_directory, test_directory},
};
use tenrai_primitives::SpendLock;
use tenrai_traidag::{
    MLDSA65_SIGNATURE_BYTES, NativeOperation, OutPoint, TransactionBody, TransactionType, TxOutput,
    WireTransaction, Witness,
};

fn hash(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}
fn rules() -> RuleSchedule {
    crate::rocks::epoch_snapshot_tests::profile().into()
}
fn identity() -> StoreIdentity {
    let execution = rules().at(10).execution_rules();
    StoreIdentity::new(execution.chain_id(), hash(90), hash(91)).unwrap()
}
fn receipt(height: u64, marker: u8) -> PrivateFundingFacts {
    let execution = rules().at(height).execution_rules();
    let owner = SpendLock::key_mldsa65([33; 40]).unwrap();
    let source = PrivateFundingSource::Registration {
        frame_id: hash(marker),
        authorization_id: hash(12),
        owner,
    };
    let body = TransactionBody::new(
        execution.protocol_version(),
        execution.chain_id(),
        execution.ledger().hash(),
        TransactionType::PrivateRegister,
        1,
        100,
        vec![OutPoint {
            transaction_id: hash(marker),
            output_index: 0,
        }],
        vec![TxOutput {
            amount: 900,
            lock: owner,
        }],
        Some(NativeOperation::PrivateRegister {
            authorization_id: hash(12),
        }),
        execution.ledger().transaction_limits(),
    )
    .unwrap();
    let wire = WireTransaction::new(
        body,
        vec![Witness::referenced([0xa3; MLDSA65_SIGNATURE_BYTES])],
        execution.ledger().transaction_limits(),
    )
    .unwrap();
    PrivateFundingFacts::from_validated(height, source, &wire, 1000, 100, rules()).unwrap()
}
fn write(store: &TraiDagStore, facts: PrivateFundingFacts) {
    let mut records = Vec::new();
    append_records(&mut records, facts);
    let mut batch = WriteBatch::default();
    for record in records {
        store
            .put_value(
                &mut batch,
                schema::CF_TSP2_HISTORY_META,
                record.key(),
                record.value(),
            )
            .unwrap();
    }
    store.write_sync(batch).unwrap();
}
fn present(store: &TraiDagStore, facts: &PrivateFundingFacts) -> bool {
    store
        .get_value(
            schema::CF_TSP2_HISTORY_META,
            &primary_key(facts.transaction().body().transaction_id()),
        )
        .unwrap()
        .is_some()
}

#[test]
fn bounded_private_receipt_retirement_and_query_floor_survive_restart_at_exact_boundary() {
    let path = test_directory("private-funding-retirement");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    let rows = [receipt(1, 1), receipt(2, 2), receipt(6, 3)];
    for row in &rows {
        write(&store, row.clone());
    }
    assert_eq!(
        store.retire_private_funding_before(rules(), 6, 1).unwrap(),
        1
    );
    assert!(!present(&store, &rows[0]));
    assert!(present(&store, &rows[1]));
    assert!(present(&store, &rows[2]));
    assert_eq!(store.read_compact_history_floor().unwrap(), 6);
    drop(store);
    let store = TraiDagStore::open(&path, identity()).unwrap();
    assert!(!present(&store, &rows[0]));
    assert_eq!(
        store.retire_private_funding_before(rules(), 6, 1).unwrap(),
        1
    );
    assert!(!present(&store, &rows[1]));
    assert!(present(&store, &rows[2]));
    assert_eq!(
        store.retire_private_funding_before(rules(), 6, 1).unwrap(),
        0
    );
    assert_eq!(store.read_compact_history_floor().unwrap(), 6);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn stale_reverse_height_cannot_delete_a_newer_receipt_even_with_matching_local_digest() {
    let path = test_directory("private-funding-stale-reverse");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    let facts = receipt(6, 3);
    write(&store, facts.clone());
    let mut batch = WriteBatch::default();
    batch.put_cf(
        &store.cf(schema::CF_TSP2_HISTORY_META).unwrap(),
        height_key(1, facts.transaction().body().transaction_id()),
        integrity(&facts.encode()).as_bytes(),
    );
    store.write_sync(batch).unwrap();
    assert!(matches!(
        store.retire_private_funding_before(rules(), 3, 1),
        Err(PrivateFundingHistoryError::Inconsistent)
    ));
    assert!(present(&store, &facts));
    assert_eq!(store.read_compact_history_floor().unwrap(), 0);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_foreign_transaction_key_cannot_relabel_or_remove_an_existing_receipt() {
    let path = test_directory("private-funding-wrong-transaction");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    let facts = receipt(2, 3);
    write(&store, facts.clone());
    let wrong = hash(40);
    let mut batch = WriteBatch::default();
    batch.put_cf(
        &store.cf(schema::CF_TSP2_HISTORY_META).unwrap(),
        primary_key(wrong),
        facts.encode(),
    );
    batch.put_cf(
        &store.cf(schema::CF_TSP2_HISTORY_META).unwrap(),
        height_key(1, wrong),
        integrity(&facts.encode()).as_bytes(),
    );
    store.write_sync(batch).unwrap();
    assert!(store.private_funding_facts(wrong, rules()).is_err());
    assert!(store.retire_private_funding_before(rules(), 3, 1).is_err());
    assert!(present(&store, &facts));
    assert_eq!(store.read_compact_history_floor().unwrap(), 0);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_local_funding_body_never_produces_finality_without_its_certified_execution_context() {
    let path = test_directory("private-funding-missing-certified-context");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    let facts = receipt(2, 3);
    write(&store, facts.clone());
    assert!(matches!(
        store.private_funding_facts(facts.transaction().body().transaction_id(), rules()),
        Err(PrivateFundingHistoryError::Inconsistent)
    ));
    assert!(present(&store, &facts));
    drop(store);
    remove_test_directory(path);
}
