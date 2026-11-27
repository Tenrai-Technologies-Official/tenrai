use super::*;
use crate::rocks::retention_tests::genesis;
use crate::rocks::test_support::{remove_test_directory, test_directory};

#[test]
fn durable_publication_requires_bounded_revalidation_after_restart() {
    let path = test_directory("provider-publication-restart");
    let genesis = genesis();
    let manifest = Hash384([77; 48]);
    let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    assert_eq!(store.retention_provider_floor_cap().unwrap(), None);
    store.require_retention_provider().unwrap();
    assert_eq!(store.retention_provider_floor_cap().unwrap(), Some(0));
    let mut batch = WriteBatch::default();
    batch.put_cf(
        &store.cf(schema::CF_RETENTION).unwrap(),
        READY_KEY,
        encode_binding(100, manifest),
    );
    store.write_sync(batch).unwrap();
    store.state_history.provider.lock().unwrap().anchor = Some(100);
    assert!(store.require_provider_floor(101).is_ok());
    assert!(store.require_provider_floor(102).is_err());
    drop(store);

    let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    assert_eq!(
        store.retained_provider_package().unwrap(),
        Some((100, manifest))
    );
    store.require_retention_provider().unwrap();
    assert_eq!(store.retention_provider_floor_cap().unwrap(), Some(0));
    assert!(store.require_provider_floor(1).is_err());
    drop(store);
    remove_test_directory(path);
}

#[test]
fn detected_local_corruption_is_durable_and_rejection_rows_follow_removed_packages() {
    let path = test_directory("provider-rejection-restart");
    let genesis = genesis();
    let manifest = Hash384([78; 48]);
    let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    store.require_retention_provider().unwrap();
    store.state_history.provider.lock().unwrap().anchor = Some(100);
    store.reject_retention_provider(100, manifest).unwrap();
    assert_eq!(store.retention_provider_floor_cap().unwrap(), Some(0));
    drop(store);
    let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    assert!(store.retention_provider_rejected(100, manifest).unwrap());
    store.forget_removed_provider_package(100).unwrap();
    assert!(!store.retention_provider_rejected(100, manifest).unwrap());
    drop(store);
    remove_test_directory(path);
}

#[test]
fn three_unvalidated_providers_cannot_authorize_any_body_pruning() {
    let mut stores = Vec::new();
    let mut paths = Vec::new();
    for number in 0..3 {
        let path = test_directory(&format!("provider-all-paused-{number}"));
        let store = TraiDagStore::open_with_genesis(&path, genesis()).unwrap();
        store.require_retention_provider().unwrap();
        assert!(store.require_provider_floor(1).is_err());
        stores.push(store);
        paths.push(path);
    }
    drop(stores);
    for path in paths {
        remove_test_directory(path);
    }
}

#[test]
fn directory_visibility_alone_cannot_create_a_durable_install_binding() {
    let path = test_directory("provider-install-binding");
    let genesis = genesis();
    let manifest = Hash384([79; 48]);
    let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    assert!(!store.retention_package_installed(100, manifest).unwrap());
    store
        .record_retention_package_install(100, manifest)
        .unwrap();
    assert!(store.retention_package_installed(100, manifest).unwrap());
    assert!(
        !store
            .retention_package_installed(100, Hash384([80; 48]))
            .unwrap()
    );
    store
        .record_retention_package_install(90, manifest)
        .unwrap();
    // Reconcile a deletion whose filesystem step completed before the process stopped.
    store.retain_provider_package_records(&[100]).unwrap();
    assert!(!store.retention_package_installed(90, manifest).unwrap());
    drop(store);
    let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    assert!(store.retention_package_installed(100, manifest).unwrap());
    store.forget_removed_provider_package(100).unwrap();
    assert!(!store.retention_package_installed(100, manifest).unwrap());
    drop(store);
    remove_test_directory(path);
}

#[test]
fn replay_can_start_after_the_package_but_its_target_cut_must_remain() {
    let path = test_directory("provider-compact-target");
    let store = TraiDagStore::open_with_genesis(&path, genesis()).unwrap();
    store.require_retention_provider().unwrap();
    store.state_history.provider.lock().unwrap().anchor = Some(100);
    assert!(store.require_provider_floor(101).is_ok());
    assert!(store.require_provider_compact_floor(100).is_ok());
    assert!(store.require_provider_compact_floor(101).is_err());
    store.defer_retention_provider().unwrap();
    assert!(store.require_provider_compact_floor(1).is_err());
    drop(store);
    remove_test_directory(path);
}

#[test]
fn archive_provider_caps_stay_disabled_until_retention_is_required() {
    let path = test_directory("provider-compact-archive");
    let store = TraiDagStore::open_with_genesis(&path, genesis()).unwrap();
    assert_eq!(store.retention_provider_compact_floor_cap().unwrap(), None);
    assert!(store.require_provider_compact_floor(u64::MAX).is_ok());
    drop(store);
    remove_test_directory(path);
}
