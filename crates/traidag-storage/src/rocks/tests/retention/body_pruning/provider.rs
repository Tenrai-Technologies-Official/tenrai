use super::*;

#[test]
fn unvalidated_provider_fences_an_existing_durable_plan_without_deleting_raw_work() {
    let path = test_directory("provider-pending-prune-plan");
    let (store, genesis, finalized, checkpoint) = prepared_pruning_store(&path);
    let id = hash(81);
    put_body(&store, id);
    let source = source(genesis, 99, vec![id]);
    persist_source(&store, &source);
    let plan = plan(&store, finalized, checkpoint, &source);
    let metadata = store.load_retention_metadata(genesis).unwrap().unwrap();
    store.record_retention_recovery_proof(&metadata).unwrap();
    store.require_retention_provider().unwrap();
    assert!(matches!(
        store.apply_body_pruning(genesis, &plan),
        Err(BodyPruningStoreError::Retention(
            super::super::RetentionStoreError::ProviderUnavailable
        ))
    ));
    assert!(has_body(&store, id));
    assert_eq!(store.load_body_pruning_cursor(genesis).unwrap(), None);
    assert_eq!(store.retained_body_history_floor(genesis).unwrap(), 0);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn restart_with_a_nonzero_raw_floor_does_not_rewind_or_complete_pending_pruning() {
    let path = test_directory("provider-nonzero-floor-restart");
    let (store, genesis, _, _) = prepared_pruning_store(&path);
    let metadata = store.load_retention_metadata(genesis).unwrap().unwrap();
    store.record_retention_recovery_proof(&metadata).unwrap();
    let mut batch = WriteBatch::default();
    batch.put_cf(
        &store.cf(schema::CF_RETENTION).unwrap(),
        BODY_HISTORY_FLOOR_KEY,
        50_u64.to_be_bytes(),
    );
    store.write_sync(batch).unwrap();
    drop(store);
    let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    store.require_retention_provider().unwrap();
    assert!(store.has_retention_recovery_proof(&metadata).unwrap());
    assert!(matches!(
        store.complete_body_pruning(genesis),
        Err(BodyPruningStoreError::Retention(
            super::super::RetentionStoreError::ProviderUnavailable
        ))
    ));
    assert_eq!(store.retained_body_history_floor(genesis).unwrap(), 50);
    drop(store);
    remove_test_directory(path);
}
