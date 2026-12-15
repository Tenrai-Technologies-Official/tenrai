//! A snapshot package carries no certificate of its own: its head comes from a verified bridge,
//! and every certified cut its continuation brings is bound by the cut ID, except for the cut's
//! certificate, which must be a quorum of the committee that finalized the cut.

use crate::StorageConfig;
use crate::chain::bootstrap::{ChainStore, SnapshotSlotError};
use crate::chain::engine::CutEngine;
use crate::chain::engine::tests::{directory, manifest, seats};
use crate::chain::snapshot_fixture::{forge_cut_certificates, stage_snapshot};

/// A dev chain a few cuts long; its continuation names the head and the anchors of its work.
fn source(path: &std::path::Path) -> CutEngine {
    let chain = ChainStore::open(path, &manifest()).unwrap();
    let mut engine = CutEngine::new(chain, seats()).unwrap();
    for _ in 0..4 {
        engine.advance().unwrap();
    }
    engine
}

#[test]
fn a_continuation_cut_with_a_forged_certificate_never_stages() {
    let root = directory("snapshot-forged-certificate");
    let source = source(&root.join("source"));
    let (_, genesis) = manifest().build().unwrap();

    let forged = stage_snapshot(
        &source,
        genesis.clone(),
        &root.join("forged"),
        &root.join("forged-package"),
        StorageConfig::default(),
        forge_cut_certificates,
    );
    let error = forged.err().expect("a forged cut certificate is refused");
    let mut reasons = error.to_string();
    let mut cause = std::error::Error::source(&error);
    while let Some(inner) = cause {
        reasons = format!("{reasons} / {inner}");
        cause = inner.source();
    }
    assert!(
        reasons.contains("bad certificate"),
        "refused for its certificate: {reasons}"
    );

    let honest = stage_snapshot(
        &source,
        genesis,
        &root.join("honest"),
        &root.join("honest-package"),
        StorageConfig::default(),
        |continuation| continuation,
    );
    assert!(honest.is_ok(), "the unchanged package stages");
    drop(honest);
    drop(source);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_valid_snapshot_past_the_local_validator_journal_carries_it() {
    let root = directory("snapshot-validator-journal");
    let source = source(&root.join("source"));
    let manifest = manifest();
    let (_, genesis) = manifest.build().unwrap();
    let signer = seats().remove(0).seed.public_key();
    let target = root.join("target");
    let local = ChainStore::open(&target, &manifest).unwrap();
    local
        .prepare_genesis_validator_signer_continuity(signer.as_bytes())
        .unwrap();
    let local_head = local.finalized_head().unwrap();
    let local_path = local.database_path().to_path_buf();
    drop(local);
    let snapshot_head = source.chain().finalized_head().unwrap();
    assert!(snapshot_head.height() > local_head.height());

    let carried = stage_snapshot(
        &source,
        genesis.clone(),
        &target,
        &root.join("package"),
        StorageConfig::default(),
        |continuation| continuation,
    )
    .unwrap()
    .activate_at_snapshot()
    .unwrap();
    assert_eq!(carried.finalized_head().unwrap(), snapshot_head);
    assert_ne!(carried.database_path(), local_path);
    drop(carried);
    let local = ChainStore::open(&target, &manifest).unwrap();
    assert_eq!(local.finalized_head().unwrap(), snapshot_head);
    assert!(!local_path.exists());
    assert!(
        local
            .store()
            .has_validator_signer_continuity(signer.as_bytes())
            .unwrap()
    );
    drop(local);

    let ordinary_target = root.join("ordinary-target");
    let ordinary = ChainStore::open(&ordinary_target, &manifest).unwrap();
    let ordinary_path = ordinary.database_path().to_path_buf();
    drop(ordinary);
    let replaced = stage_snapshot(
        &source,
        genesis,
        &ordinary_target,
        &root.join("ordinary-package"),
        StorageConfig::default(),
        |continuation| continuation,
    )
    .unwrap()
    .activate_at_snapshot()
    .unwrap();
    assert_eq!(
        replaced.finalized_head().unwrap(),
        source.chain().finalized_head().unwrap()
    );
    assert!(!ordinary_path.exists());
    drop(replaced);
    drop(source);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn checked_history_keeps_the_selected_validator_store_and_its_journal() {
    let root = directory("checked-history-validator-journal");
    let source = source(&root.join("source"));
    let manifest = manifest();
    let (rules, genesis) = manifest.build().unwrap();
    let signer = seats().remove(0).seed.public_key();
    let target = root.join("target");
    let snapshot = stage_snapshot(
        &source,
        genesis.clone(),
        &target,
        &root.join("package"),
        StorageConfig::default(),
        |continuation| continuation,
    )
    .unwrap()
    .activate_at_snapshot()
    .unwrap();
    snapshot
        .store()
        .require_validator_signer_continuity(signer.as_bytes(), true)
        .unwrap();
    let head = snapshot.finalized_head().unwrap();
    let snapshot_path = snapshot.database_path().to_path_buf();
    let history = snapshot
        .open_history_store(&target, &genesis, [1; 16])
        .unwrap();
    let history_path = history.database_path().to_path_buf();
    drop((history, snapshot));

    assert!(matches!(
        crate::chain::snapshot_slot::activate_history_store(
            &target,
            genesis.descriptor(),
            rules,
            head.encode(),
            &history_path,
        ),
        Err(SnapshotSlotError::ValidatorJournalPreservationRequired)
    ));
    assert!(history_path.is_dir());
    let reopened = ChainStore::open(&target, &manifest).unwrap();
    assert_eq!(reopened.database_path(), snapshot_path);
    assert_eq!(reopened.finalized_head().unwrap(), head);
    assert!(
        reopened
            .store()
            .has_validator_signer_continuity(signer.as_bytes())
            .unwrap()
    );
    drop((reopened, source));
    let _ = std::fs::remove_dir_all(&root);
}
