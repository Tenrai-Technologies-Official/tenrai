use super::*;

fn rolling_export_limits() -> SnapshotExportLimits {
    SnapshotExportLimits::new(2, 256 * 1024 * 1024, 512 * 1024 * 1024, semantic_limits()).unwrap()
}

#[test]
fn a_retention_snapshot_reopens_after_later_finality() {
    let source_path = directory("local-snapshot-recovery-history-source");
    let target_root = directory("local-snapshot-recovery-history-target");
    let source_manifest = manifest();
    let (rules, genesis_state) = source_manifest.build().unwrap();
    let genesis = genesis_state.descriptor();
    let recovery = {
        let chain = ChainStore::open(&source_path, &source_manifest).unwrap();
        let mut source = CutEngine::new(chain, seats()).unwrap();
        let snapshot_head = source.advance().unwrap();
        {
            let store = source.chain().store();
            let artifact = store
                .export_finalized_snapshot(
                    genesis,
                    rules,
                    FinalizedStateLocator::new(
                        snapshot_head.height(),
                        snapshot_head.cut_id(),
                        snapshot_head.state_root(),
                    ),
                    export_limits(),
                )
                .unwrap();
            store
                .activate_retention_snapshot(
                    genesis,
                    rules,
                    &artifact,
                    RetentionFloors::new(
                        snapshot_head.height(),
                        snapshot_head.height(),
                        snapshot_head.height(),
                        snapshot_head.height(),
                    ),
                )
                .unwrap();
        }
        assert_eq!(
            source.advance().unwrap().height(),
            snapshot_head.height() + 1
        );

        source
            .chain()
            .store()
            .verify_local_retention_snapshot(
                genesis,
                rules,
                semantic_limits(),
                continuation_limits(),
            )
            .unwrap()
    };

    let restored = ChainStore::restore_from_verified_local_snapshot(
        &target_root,
        rules,
        genesis_state,
        StorageConfig::pruned(3).unwrap(),
        recovery,
    )
    .unwrap();
    let head = restored.finalized_head().unwrap();
    assert_eq!(head.height(), 1);
    drop(restored);
    assert_eq!(
        ChainStore::inspect_head(&target_root, &source_manifest).unwrap(),
        head
    );
    assert!(!target_root.join(crate::CHAIN_DATABASE_DIRECTORY).exists());
    let _ = std::fs::remove_dir_all(source_path);
    let _ = std::fs::remove_dir_all(target_root);
}

#[test]
fn rolling_retention_snapshots_reclaim_only_the_superseded_artifact() {
    let source_path = directory("rolling-retention-snapshots");
    let source_manifest = manifest();
    let (rules, genesis_state) = source_manifest.build().unwrap();
    let genesis = genesis_state.descriptor();
    let chain = ChainStore::open(&source_path, &source_manifest).unwrap();
    let mut source = CutEngine::new(chain, seats()).unwrap();

    let first_head = source.advance().unwrap();
    let first = source
        .chain()
        .store()
        .export_finalized_snapshot(
            genesis,
            rules,
            FinalizedStateLocator::new(
                first_head.height(),
                first_head.cut_id(),
                first_head.state_root(),
            ),
            rolling_export_limits(),
        )
        .unwrap();
    let first_activation = source
        .chain()
        .store()
        .activate_retention_snapshot(
            genesis,
            rules,
            &first,
            RetentionFloors::new(0, 0, 0, first_head.height()),
        )
        .unwrap();
    assert_eq!(first_activation.checkpoint().generation(), 1);

    let second_head = source.advance().unwrap();
    let second = source
        .chain()
        .store()
        .export_finalized_snapshot(
            genesis,
            rules,
            FinalizedStateLocator::new(
                second_head.height(),
                second_head.cut_id(),
                second_head.state_root(),
            ),
            rolling_export_limits(),
        )
        .unwrap();
    let second_activation = source
        .chain()
        .store()
        .activate_retention_snapshot(
            genesis,
            rules,
            &second,
            RetentionFloors::new(0, 0, 0, second_head.height()),
        )
        .unwrap();
    assert_eq!(second_activation.checkpoint().generation(), 2);

    let third_head = source.advance().unwrap();
    let third = source
        .chain()
        .store()
        .export_finalized_snapshot(
            genesis,
            rules,
            FinalizedStateLocator::new(
                third_head.height(),
                third_head.cut_id(),
                third_head.state_root(),
            ),
            rolling_export_limits(),
        )
        .unwrap();

    let third_activation = {
        let store = source.chain().store();
        assert!(matches!(
            store.activate_finalized_snapshot(genesis, rules, &first),
            Err(SnapshotActivationError::Artifact(
                SnapshotArtifactStoreError::PendingArtifactMissing
            ))
        ));
        assert_eq!(
            store.active_snapshot_reference(genesis, rules).unwrap(),
            Some(second_activation.active_snapshot())
        );
        assert_eq!(
            store
                .load_retention_metadata(genesis)
                .unwrap()
                .unwrap()
                .manifest()
                .unwrap()
                .commitment(),
            second.commitment()
        );

        let activation = store
            .activate_retention_snapshot(
                genesis,
                rules,
                &third,
                RetentionFloors::new(0, 0, 0, third_head.height()),
            )
            .unwrap();
        assert_eq!(activation.checkpoint().generation(), 3);
        assert_eq!(
            store.active_snapshot_reference(genesis, rules).unwrap(),
            Some(activation.active_snapshot())
        );
        activation
    };

    let fourth_head = source.advance().unwrap();
    let store = source.chain().store();
    let fourth = store
        .export_finalized_snapshot(
            genesis,
            rules,
            FinalizedStateLocator::new(
                fourth_head.height(),
                fourth_head.cut_id(),
                fourth_head.state_root(),
            ),
            rolling_export_limits(),
        )
        .unwrap();
    assert!(matches!(
        store.activate_finalized_snapshot(genesis, rules, &second),
        Err(SnapshotActivationError::Artifact(
            SnapshotArtifactStoreError::PendingArtifactMissing
        ))
    ));
    assert_eq!(
        store.active_snapshot_reference(genesis, rules).unwrap(),
        Some(third_activation.active_snapshot())
    );
    assert_eq!(fourth.locator().height(), fourth_head.height());

    drop(source);
    let _ = std::fs::remove_dir_all(source_path);
}

#[test]
fn a_pruned_retention_pass_activates_a_checked_snapshot() {
    let source_path = directory("pruned-retention-pass");
    let source_manifest = manifest();
    let (rules, genesis_state) = source_manifest.build().unwrap();
    let genesis = genesis_state.descriptor();
    let chain = ChainStore::open(&source_path, &source_manifest).unwrap();
    let mut source = CutEngine::new(chain, seats()).unwrap();
    assert_eq!(source.advance().unwrap().height(), 1);

    let outcome = source
        .chain()
        .store()
        .maintain_retention(
            genesis,
            rules,
            PruningPolicy::new(1, 86_400_000).unwrap(),
            RetentionLimits {
                pruning: BodyPruningLimits::new(1, 32).unwrap(),
                kept_height: None,
                keep_private_rows: false,
                compact_history_days: None,
            },
        )
        .unwrap();
    assert!(outcome.checkpoint_updated());
    assert_eq!(outcome.pruned_work_bodies(), 0);
    assert!(!outcome.pruning_pending());

    drop(source);
    let _ = std::fs::remove_dir_all(source_path);
}

#[test]
fn completed_pruning_advertises_its_actual_body_history_floor() {
    let source_path = directory("pruned-retention-history-floor");
    let source_manifest = manifest();
    let (rules, genesis_state) = source_manifest.build().unwrap();
    let genesis = genesis_state.descriptor();
    let chain = ChainStore::open(&source_path, &source_manifest).unwrap();
    let mut source = CutEngine::new(chain, seats()).unwrap();
    assert_eq!(source.advance().unwrap().height(), 1);
    assert_eq!(source.advance().unwrap().height(), 2);

    let policy = PruningPolicy::new(1, 86_400_000).unwrap();
    let mut pending = true;
    for _ in 0..3 {
        let outcome = source
            .chain()
            .store()
            .maintain_retention(
                genesis,
                rules,
                policy,
                RetentionLimits {
                    pruning: BodyPruningLimits::new(1, 32).unwrap(),
                    kept_height: None,
                    keep_private_rows: false,
                    compact_history_days: None,
                },
            )
            .unwrap();
        pending = outcome.pruning_pending();
        if !pending {
            break;
        }
    }
    assert!(!pending);
    assert_eq!(
        source.chain().storage_status().unwrap().body_history_floor,
        2
    );

    drop(source);
    let _ = std::fs::remove_dir_all(source_path);
}
