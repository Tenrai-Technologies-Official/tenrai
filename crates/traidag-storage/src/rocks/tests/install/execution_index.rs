use super::*;
use crate::rocks::compact_history::work_execution_key;
use rocksdb::WriteBatch;

#[test]
fn execution_index_is_installed_and_replay_repairs_only_absent_legacy_entries() {
    let path = test_directory("cut-install-execution-index");
    let identity = identity();
    let store = initialized_store(&path, identity);
    let ids = [hash(91), hash(92)];
    let record = record_with_work_ids(identity, hash(4), 1, 23, &ids);
    let execution = execution_record(&record, &ids);
    let install =
        request_with_execution(record, genesis(identity), execution, vec![], vec![], vec![]);
    store.install_certified_cut(&install, limits()).unwrap();
    for id in ids {
        assert_eq!(store.work_execution_height(id).unwrap(), Some(1));
    }
    let mut unchanged = WriteBatch::default();
    assert_eq!(
        store
            .stage_work_execution_index(&mut unchanged, 1, &ids)
            .unwrap(),
        0
    );
    let mut batch = WriteBatch::default();
    for id in ids {
        batch.delete_cf(
            &store.cf(schema::CF_WORK_FINALITY).unwrap(),
            work_execution_key(id),
        );
    }
    store.write_sync(batch).unwrap();
    assert!(matches!(
        store.install_certified_cut(&install, limits()),
        Err(CertifiedCutInstallError::Replay)
    ));
    for id in ids {
        assert_eq!(store.work_execution_height(id).unwrap(), Some(1));
    }
    let mut batch = WriteBatch::default();
    store
        .put_value(
            &mut batch,
            schema::CF_WORK_FINALITY,
            &work_execution_key(ids[0]),
            &[1, 0, 0, 0, 0, 0, 0, 0, 2],
        )
        .unwrap();
    store.write_sync(batch).unwrap();
    assert!(matches!(
        store.install_certified_cut(&install, limits()),
        Err(CertifiedCutInstallError::Storage(_))
    ));
    assert_eq!(store.work_execution_height(ids[0]).unwrap(), Some(2));
    drop(store);
    remove_test_directory(path);
}

#[test]
fn application_records_cannot_replace_the_execution_index_namespace() {
    let path = test_directory("cut-install-reserved-execution-index");
    let identity = identity();
    let store = initialized_store(&path, identity);
    let record = record(identity, hash(4), 1, 23);
    let application = ApplicationRecord::new(
        ApplicationColumn::WorkFinality,
        work_execution_key(hash(91)),
        vec![1; 9],
    );
    let install = request(record, genesis(identity), vec![], vec![], vec![application]);
    assert!(matches!(
        store.install_certified_cut(&install, limits()),
        Err(CertifiedCutInstallError::WorkExecutionApplicationReserved)
    ));
    assert_eq!(store.work_execution_height(hash(91)).unwrap(), None);
    drop(store);
    remove_test_directory(path);
}
