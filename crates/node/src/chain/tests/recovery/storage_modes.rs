use crate::{
    StorageConfig, StorageMode, StorageStatus,
    chain::{
        bootstrap::{ArchiveHistoryError, ChainStore, ChainStoreError},
        engine::tests::{directory, engine, manifest},
        snapshot_limits::retention_limits,
    },
};
use std::path::PathBuf;
use tenrai_traidag_storage::PruningPolicy;

fn complete_history(path: &PathBuf) {
    let mut node = engine(path);
    node.advance().unwrap();
    node.advance().unwrap();
    assert_eq!(node.chain().finalized_head().unwrap().height(), 2);
}

fn prune_to_one_cut(chain: &ChainStore) -> u64 {
    let policy = PruningPolicy::new(1, 86_400_000).unwrap();
    let expected_floor = policy.target_floor(chain.finalized_head().unwrap().height());
    let mut pending = true;

    for _ in 0..4 {
        let outcome = chain
            .store()
            .maintain_retention(
                chain.genesis(),
                chain.rules(),
                policy,
                retention_limits().unwrap(),
            )
            .unwrap();
        pending = outcome.pruning_pending();
        if !pending {
            break;
        }
    }

    assert!(
        !pending,
        "small retention fixture must finish its bounded passes"
    );
    assert!(expected_floor > 0);
    assert_eq!(
        chain.storage_status().unwrap().body_history_floor,
        expected_floor
    );
    expected_floor
}

#[test]
fn full_to_pruned_retention_survives_restart() {
    let path = directory("storage-mode-full-pruned");
    let manifest = manifest();
    complete_history(&path);

    let floor = {
        let pruned =
            ChainStore::open_with_storage_mode(&path, &manifest, StorageConfig::pruned(1).unwrap())
                .unwrap();
        let floor = prune_to_one_cut(&pruned);
        assert_eq!(
            pruned.storage_status().unwrap(),
            StorageStatus {
                mode: StorageMode::Pruned,
                body_history_floor: floor,
                archive_capable: false,
            }
        );
        floor
    };

    let reopened =
        ChainStore::open_with_storage_mode(&path, &manifest, StorageConfig::pruned(1).unwrap())
            .unwrap();
    assert_eq!(reopened.storage_status().unwrap().body_history_floor, floor);
    drop(reopened);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn pruned_to_full_advertises_the_real_retained_floor() {
    let path = directory("storage-mode-pruned-full");
    let manifest = manifest();
    complete_history(&path);

    let floor = {
        let pruned =
            ChainStore::open_with_storage_mode(&path, &manifest, StorageConfig::pruned(1).unwrap())
                .unwrap();
        prune_to_one_cut(&pruned)
    };

    let full =
        ChainStore::open_with_storage_mode(&path, &manifest, StorageConfig::default()).unwrap();
    assert_eq!(
        full.storage_status().unwrap(),
        StorageStatus {
            mode: StorageMode::Full,
            body_history_floor: floor,
            archive_capable: false,
        }
    );
    assert_eq!(
        full.sync_history_anchor_floor().unwrap(),
        floor.saturating_sub(1)
    );
    drop(full);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn pruned_to_archive_refuses_the_missing_history_prefix() {
    let path = directory("storage-mode-pruned-archive");
    let manifest = manifest();
    complete_history(&path);

    {
        let pruned =
            ChainStore::open_with_storage_mode(&path, &manifest, StorageConfig::pruned(1).unwrap())
                .unwrap();
        prune_to_one_cut(&pruned);
    }

    let error = match ChainStore::open_with_storage_mode(
        &path,
        &manifest,
        StorageConfig {
            mode: StorageMode::Archive,
            ..StorageConfig::default()
        },
    ) {
        Ok(_) => panic!("an archive must reject the pruned history prefix"),
        Err(error) => error,
    };
    assert!(
        matches!(
            error,
            ChainStoreError::ArchiveHistory(ArchiveHistoryError::Checkpoint { .. })
                | ChainStoreError::ArchiveHistory(ArchiveHistoryError::History { .. })
        ),
        "unexpected archive transition result: {error}"
    );
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn archive_to_pruned_drops_archive_capability_without_losing_the_head() {
    let path = directory("storage-mode-archive-pruned");
    let manifest = manifest();
    complete_history(&path);

    let head = {
        let archive = ChainStore::open_with_storage_mode(
            &path,
            &manifest,
            StorageConfig {
                mode: StorageMode::Archive,
                ..StorageConfig::default()
            },
        )
        .unwrap();
        assert!(archive.storage_status().unwrap().archive_capable);
        archive.finalized_head().unwrap()
    };

    let pruned =
        ChainStore::open_with_storage_mode(&path, &manifest, StorageConfig::pruned(1).unwrap())
            .unwrap();
    assert_eq!(pruned.finalized_head().unwrap(), head);
    assert_eq!(
        pruned.storage_status().unwrap(),
        StorageStatus {
            mode: StorageMode::Pruned,
            body_history_floor: 0,
            archive_capable: false,
        }
    );
    drop(pruned);
    let _ = std::fs::remove_dir_all(path);
}
