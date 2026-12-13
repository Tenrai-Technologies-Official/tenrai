use super::*;
use crate::chain::engine::tests::{engine as test_engine, mine_to};
use crate::{StorageConfig, StorageMode, StorageStatus};
use rocksdb::{DB, Options};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tenrai_primitives::{Hash384, MLDSA65_PUBLIC_KEY_BYTES, SpendLock};
use tenrai_traidag::{
    PendingConsensusKey, ValidatorLifecycle, ValidatorOverlayEndpoint, ValidatorOverlayHost,
    ValidatorOverlayRoute, ValidatorRecord,
};

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

const DEVELOPMENT_MANIFEST: &[u8] =
    include_bytes!("../../../../../../config/development.traidag.json");

fn manifest() -> GenesisManifest {
    GenesisManifest::from_json(DEVELOPMENT_MANIFEST).unwrap()
}

fn mainnet_manifest() -> GenesisManifest {
    let mut document: serde_json::Value = serde_json::from_slice(DEVELOPMENT_MANIFEST).unwrap();
    document["network"] = serde_json::Value::String("mainnet".into());
    for allocation in document["allocations"].as_array_mut().unwrap() {
        let address = allocation["address"].as_str().unwrap().to_owned();
        allocation["address"] = serde_json::Value::String(mainnet_address(&address));
    }
    for validator in document["validators"].as_array_mut().unwrap() {
        for field in ["owner_address", "reward_address", "self_bond_address"] {
            let address = validator[field].as_str().unwrap().to_owned();
            validator[field] = serde_json::Value::String(mainnet_address(&address));
        }
    }
    GenesisManifest::from_json(&serde_json::to_vec(&document).unwrap()).unwrap()
}

fn mainnet_address(value: &str) -> String {
    tenrai_primitives::Address::parse(value)
        .unwrap()
        .address
        .to_text(tenrai_primitives::AddressNetwork::Mainnet)
}

fn directory(label: &str) -> std::path::PathBuf {
    let nonce = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "tenrai-node-chain-{label}-{}-{nonce}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

fn signer_safety_endpoint(marker: u8) -> ValidatorOverlayEndpoint {
    let mut peer_id = vec![0, 32];
    peer_id.extend([marker; 32]);
    ValidatorOverlayEndpoint::new(
        vec![marker; 32],
        peer_id,
        vec![
            ValidatorOverlayRoute::tcp(
                ValidatorOverlayHost::ipv4([10, 0, 0, marker]),
                4_000 + u16::from(marker),
            )
            .unwrap(),
        ],
    )
    .unwrap()
}

fn signer_safety_validator(
    active_key: [u8; MLDSA65_PUBLIC_KEY_BYTES],
    pending_key: Option<PendingConsensusKey>,
) -> ValidatorRecord {
    ValidatorRecord::new(
        Hash384([1; 48]),
        SpendLock::key_mldsa65([2; 40]).unwrap(),
        0,
        0,
        active_key,
        signer_safety_endpoint(3),
        Hash384([4; 48]),
        ValidatorLifecycle::Eligible,
        0,
        pending_key,
    )
    .unwrap()
}

#[test]
fn the_development_manifest_bootstraps_a_store() {
    let path = directory("bootstrap");
    let manifest = manifest();
    let chain = ChainStore::open(&path, &manifest).unwrap();

    let head = chain.finalized_head().unwrap();
    assert_eq!(head.height(), 0);
    assert_eq!(head.chain_id(), chain.genesis().chain_id());
    assert_eq!(
        head.state_root(),
        chain.genesis().finalized_head().state_root()
    );
    assert_eq!(
        chain.storage_status().unwrap(),
        StorageStatus {
            mode: StorageMode::Full,
            body_history_floor: 0,
            archive_capable: false,
        }
    );
    drop(chain);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn stopping_the_host_cancels_state_walks_without_a_signal() {
    let path = directory("stop-walks");
    let engine = test_engine(&path);
    let stopped = engine.chain().store().whole_state_walk_stop();
    let host = crate::NodeHost::new(Arc::new(crate::EngineLock::new(engine)));
    assert!(!stopped.load(Ordering::Acquire));
    host.note_stopping();
    assert!(stopped.load(Ordering::Acquire));
    drop(host);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn a_masked_store_does_not_replace_a_missing_local_mask_key() {
    let path = directory("missing-local-mask-key");
    let manifest = manifest();
    let chain = ChainStore::open(&path, &manifest).unwrap();
    drop(chain);

    let key = crate::p2p::persistence_mask::persistence_mask_key_path(&path);
    std::fs::remove_file(&key).unwrap();
    assert!(ChainStore::inspect_head(&path, &manifest).is_err());
    assert!(!key.exists());
    let error = match ChainStore::open(&path, &manifest) {
        Ok(_) => panic!("a masked store opened without its local key"),
        Err(error) => error,
    };
    assert!(matches!(error, ChainStoreError::PersistenceMask { .. }));
    assert!(!key.exists(), "a replacement key must not be generated");

    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn snapshot_recovery_accepts_each_valid_storage_mode() {
    assert!(require_snapshot_recovery_storage(StorageConfig::default()).is_ok());
    assert!(
        require_snapshot_recovery_storage(StorageConfig {
            mode: StorageMode::Archive,
            ..StorageConfig::default()
        })
        .is_ok()
    );
    assert!(require_snapshot_recovery_storage(StorageConfig::pruned(3).unwrap()).is_ok());
    assert!(
        require_snapshot_recovery_storage(StorageConfig {
            mode: StorageMode::Pruned,
            prune_days: 0,
        })
        .is_err()
    );
}

#[test]
fn a_store_session_keeps_one_directory_owner() {
    let path = directory("session-owner");
    let manifest = manifest();
    let (rules, genesis) = manifest.build().unwrap();
    let mut session = ChainStore::begin_session(&path, rules, genesis).unwrap();

    assert!(matches!(
        ChainStore::open(&path, &manifest),
        Err(ChainStoreError::SnapshotSlot(
            SnapshotSlotError::DataDirectoryBusy
        ))
    ));

    let chain = session.open(StorageConfig::default()).unwrap();
    assert!(matches!(
        session.open(StorageConfig::default()),
        Err(ChainStoreError::SessionStoreOpened)
    ));
    assert!(matches!(
        ChainStore::open(&path, &manifest),
        Err(ChainStoreError::SnapshotSlot(
            SnapshotSlotError::DataDirectoryBusy
        ))
    ));

    drop(chain);
    let reopened = ChainStore::open(&path, &manifest).unwrap();
    drop(reopened);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn signer_continuity_auto_initialization_rejects_registered_keys() {
    let active_key = [7; MLDSA65_PUBLIC_KEY_BYTES];
    let pending_key = [8; MLDSA65_PUBLIC_KEY_BYTES];
    let validator = signer_safety_validator(
        active_key,
        Some(PendingConsensusKey::new(
            pending_key,
            signer_safety_endpoint(9),
            4,
        )),
    );

    assert!(!key_is_safe_to_initialize_from_records(
        &active_key,
        2,
        std::slice::from_ref(&validator)
    ));
    assert!(key_is_safe_to_initialize_from_records(
        &pending_key,
        2,
        std::slice::from_ref(&validator)
    ));
    assert!(!key_is_safe_to_initialize_from_records(
        &pending_key,
        4,
        std::slice::from_ref(&validator)
    ));
    let conflicting_active = signer_safety_validator(pending_key, None);
    assert!(!key_is_safe_to_initialize_from_records(
        &pending_key,
        2,
        &[validator.clone(), conflicting_active]
    ));
    assert!(key_is_safe_to_initialize_from_records(
        &[9; MLDSA65_PUBLIC_KEY_BYTES],
        2,
        std::slice::from_ref(&validator)
    ));
}

#[test]
fn recovered_and_pruned_history_floors_remain_distinct() {
    assert_eq!(effective_body_history_floor(None, 0, 0), 0);
    assert_eq!(effective_body_history_floor(Some(7), 0, 0), 8);
    assert_eq!(effective_body_history_floor(Some(7), 11, 0), 11);
    assert_eq!(effective_body_history_floor(None, 0, 7), 8);
    assert_eq!(effective_sync_history_anchor_floor(None, 0, 0), 0);
    assert_eq!(effective_sync_history_anchor_floor(Some(7), 0, 0), 7);
    assert_eq!(effective_sync_history_anchor_floor(Some(7), 11, 0), 10);
    assert_eq!(effective_sync_history_anchor_floor(None, 0, 7), 7);
}

#[test]
fn archive_mode_requires_complete_verified_history() {
    let path = directory("archive-complete");
    {
        let mut node = test_engine(&path);
        node.advance().unwrap();
        mine_to(&mut node, 2, [7; 40], 0);
        node.advance().unwrap();
    }

    let archive = ChainStore::open_with_storage_mode(
        &path,
        &manifest(),
        StorageConfig {
            mode: StorageMode::Archive,
            ..StorageConfig::default()
        },
    )
    .expect("complete history opens as an archive");
    assert_eq!(archive.finalized_head().unwrap().height(), 2);
    assert_eq!(
        archive.storage_status().unwrap(),
        StorageStatus {
            mode: StorageMode::Archive,
            body_history_floor: 0,
            archive_capable: true,
        }
    );
    assert!(
        archive
            .store()
            .verify_archive_history(archive.genesis(), archive.rules())
            .is_ok()
    );
    drop(archive);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_detected_history_gap_demotes_archive_advertising() {
    let path = directory("archive-serving-gap");
    {
        let mut node = test_engine(&path);
        node.advance().unwrap();
        mine_to(&mut node, 2, [7; 40], 0);
        node.advance().unwrap();
    }

    let archive = ChainStore::open_with_storage_mode(
        &path,
        &manifest(),
        StorageConfig {
            mode: StorageMode::Archive,
            ..StorageConfig::default()
        },
    )
    .unwrap();
    archive.note_unservable_history(2).unwrap();
    assert_eq!(
        archive.storage_status().unwrap(),
        StorageStatus {
            mode: StorageMode::Archive,
            body_history_floor: 3,
            archive_capable: false,
        }
    );
    drop(archive);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn archive_mode_rejects_a_gap_in_retained_history() {
    let path = directory("archive-gap");
    {
        let mut node = test_engine(&path);
        node.advance().unwrap();
        mine_to(&mut node, 2, [7; 40], 0);
        node.advance().unwrap();
    }
    let full = ChainStore::open(&path, &manifest()).unwrap();
    assert!(full.store().forget_history_at(2).unwrap());
    assert!(matches!(
        full.store()
            .verify_archive_history(full.genesis(), full.rules()),
        Err(tenrai_traidag_storage::ArchiveHistoryStoreError::MissingHistory { height: 2 })
    ));
    drop(full);

    let result = ChainStore::open_with_storage_mode(
        &path,
        &manifest(),
        StorageConfig {
            mode: StorageMode::Archive,
            ..StorageConfig::default()
        },
    );
    assert!(matches!(
        result,
        Err(ChainStoreError::ArchiveHistory(
            ArchiveHistoryError::Checkpoint {
                source: tenrai_traidag_storage::ArchiveVerificationCheckpointStoreError::Missing
            }
        ))
    ));
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn archive_mode_rejects_a_body_lost_outside_retention() {
    let path = directory("archive-body-loss");
    let block_id = {
        let mut node = test_engine(&path);
        node.advance().unwrap();
        let block_id = mine_to(&mut node, 2, [7; 40], 0);
        node.advance().unwrap();
        node.advance().unwrap();
        block_id
    };

    let full = ChainStore::open(&path, &manifest()).unwrap();
    full.store()
        .verify_archive_checkpoint(full.genesis(), full.rules())
        .expect("the complete archive has a current checkpoint");
    drop(full);

    let database_path = path.join("traidag.rocks");
    let options = Options::default();
    let families = DB::list_cf(&options, &database_path).unwrap();
    let database = DB::open_cf(&options, &database_path, families).unwrap();
    database
        .delete_cf(
            &database.cf_handle("work_body").unwrap(),
            block_id.as_bytes(),
        )
        .unwrap();
    drop(database);

    let full = ChainStore::open(&path, &manifest()).unwrap();
    full.store()
        .verify_archive_checkpoint(full.genesis(), full.rules())
        .expect("a head-bound checkpoint does not cover historical bodies");
    drop(full);

    let result = ChainStore::open_with_storage_mode(
        &path,
        &manifest(),
        StorageConfig {
            mode: StorageMode::Archive,
            ..StorageConfig::default()
        },
    );
    assert!(matches!(
        result,
        Err(ChainStoreError::ArchiveHistory(
            ArchiveHistoryError::History {
                source: tenrai_traidag_storage::ArchiveHistoryStoreError::MissingWorkBody {
                    height: 2
                }
            }
        ))
    ));
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn archive_mode_rejects_a_lost_availability_body() {
    let path = directory("archive-availability-body-loss");
    let block_id = {
        let mut node = test_engine(&path);
        node.advance().unwrap();
        let block_id = mine_to(&mut node, 2, [7; 40], 0);
        node.advance().unwrap();
        node.advance().unwrap();
        block_id
    };

    let full = ChainStore::open(&path, &manifest()).unwrap();
    full.store()
        .verify_archive_checkpoint(full.genesis(), full.rules())
        .expect("the complete archive has a current checkpoint");
    drop(full);

    let database_path = path.join("traidag.rocks");
    let options = Options::default();
    let families = DB::list_cf(&options, &database_path).unwrap();
    let database = DB::open_cf(&options, &database_path, families).unwrap();
    database
        .delete_cf(
            &database.cf_handle("work_availability_history").unwrap(),
            block_id.as_bytes(),
        )
        .unwrap();
    drop(database);

    let full = ChainStore::open(&path, &manifest()).unwrap();
    full.store()
        .verify_archive_checkpoint(full.genesis(), full.rules())
        .expect("a head-bound checkpoint does not cover historical bodies");
    assert!(matches!(
        full.store()
            .verify_archive_history(full.genesis(), full.rules()),
        Err(tenrai_traidag_storage::ArchiveHistoryStoreError::MissingWorkBody { height: 2 })
    ));
    drop(full);

    let result = ChainStore::open_with_storage_mode(
        &path,
        &manifest(),
        StorageConfig {
            mode: StorageMode::Archive,
            ..StorageConfig::default()
        },
    );
    assert!(matches!(
        result,
        Err(ChainStoreError::ArchiveHistory(
            ArchiveHistoryError::History {
                source: tenrai_traidag_storage::ArchiveHistoryStoreError::MissingWorkBody {
                    height: 2
                }
            }
        ))
    ));
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn reopening_reaches_the_same_head() {
    let path = directory("reopen");
    let manifest = manifest();

    let first = ChainStore::open(&path, &manifest).unwrap();
    let before = first.finalized_head().unwrap();
    let genesis = first.genesis();
    drop(first);

    let second = ChainStore::open(&path, &manifest).unwrap();
    assert_eq!(second.finalized_head().unwrap(), before);
    assert_eq!(second.genesis(), genesis);
    drop(second);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_different_chain_id_cannot_reopen_the_same_directory() {
    let path = directory("identity");
    let chain = ChainStore::open(&path, &manifest()).unwrap();
    drop(chain);

    let mut other = manifest();
    other.chain_id = "ab".repeat(48);
    assert!(ChainStore::inspect_head(&path, &other).is_err());
    assert!(ChainStore::inspect_head(&path, &manifest()).is_ok());
    let error = ChainStore::open(&path, &other)
        .err()
        .expect("a foreign chain ID must not reopen");
    assert!(
        matches!(error, ChainStoreError::Bootstrap(_)),
        "unexpected error: {error}"
    );
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_profile_genesis_mismatch_is_refused_before_storage_opens() {
    let path = directory("rules-mismatch");
    let (_, genesis) = manifest().build().unwrap();
    let mut foreign = manifest();
    foreign.chain_id = "ab".repeat(48);
    let (rules, _) = foreign.build().unwrap();

    let error = ChainStore::open_from_genesis(&path, rules, genesis, StorageConfig::default())
        .err()
        .expect("a mismatched rules must not open storage");
    assert!(matches!(
        error,
        ChainStoreError::Bundle(GenesisStateBundleError::DescriptorProfile)
    ));
    assert!(!path.exists(), "a rejected chain must not create storage");
}

#[test]
fn mainnet_anchor_is_checked_before_genesis_state_resolution() {
    let path = directory("mainnet-anchor");
    let mainnet = mainnet_manifest();
    let (_, genesis) = mainnet.build().unwrap();
    let mut foreign = mainnet;
    foreign.chain_id = "ab".repeat(48);
    let (rules, _) = foreign.build().unwrap();

    let error = ChainStore::open_from_genesis(&path, rules, genesis, StorageConfig::default())
        .err()
        .expect("a mainnet genesis that is not the compiled one must not open storage");
    assert!(
        matches!(
            error,
            ChainStoreError::MainnetAnchor(tenrai_traidag::MainnetAnchorError::Mismatch { .. })
        ),
        "unexpected error: {error}"
    );
    assert!(
        !path.exists(),
        "an untrusted mainnet genesis must not open storage"
    );
}

#[test]
fn restart_finishes_verified_retirement_after_partial_predecessor_cleanup() {
    use crate::{
        chain::{engine::CutEngine, engine::tests::seats, snapshot_fixture::stage_snapshot},
        p2p::copy_test_store,
    };

    let root = directory("validator-retirement-restart");
    let target = root.join("target");
    let source_path = root.join("source");
    let manifest = manifest();
    let (rules, genesis) = manifest.build().unwrap();
    let descriptor = genesis.descriptor();
    let signer = seats().remove(0).seed.public_key();
    let mut predecessor = test_engine(&target);
    for _ in 0..4 {
        predecessor.advance().unwrap();
    }
    let old_store = predecessor.chain().database_path().to_path_buf();
    let expected_head = predecessor.chain().finalized_head().unwrap();
    drop(predecessor);
    copy_test_store(&target, &source_path);

    let source = CutEngine::new(
        ChainStore::open(&source_path, &manifest).unwrap(),
        Vec::new(),
    )
    .unwrap();
    let (chain, mut activation) = stage_snapshot(
        &source,
        genesis,
        &target,
        &root.join("package"),
        StorageConfig::default(),
        |continuation| continuation,
    )
    .unwrap()
    .into_parts();
    let slot = activation.slot;
    let successor = chain.database_path().to_path_buf();
    snapshot_slot::preserve_replacement_journal(&target, slot, &chain).unwrap();
    snapshot_slot::prepare_store_retirement(&target, descriptor, rules, slot).unwrap();
    activation.reservation.activate(slot).unwrap();
    snapshot_slot::activate_store_retirement(&target, descriptor, rules, slot).unwrap();
    snapshot_slot::clear_recovery_journal(&target, descriptor, rules).unwrap();
    drop((chain, activation, source));

    std::fs::remove_file(old_store.join("CURRENT")).unwrap();
    let reopened = ChainStore::open(&target, &manifest).unwrap();
    assert_eq!(reopened.finalized_head().unwrap(), expected_head);
    assert_eq!(reopened.database_path(), successor);
    assert!(
        reopened
            .store()
            .has_validator_signer_continuity(signer.as_bytes())
            .unwrap()
    );
    assert!(!old_store.exists());
    drop(reopened);
    let _ = std::fs::remove_dir_all(&root);
}
