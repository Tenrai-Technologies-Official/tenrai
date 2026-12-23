use super::*;
use crate::chain::engine::EngineLock;

#[test]
fn automatic_snapshot_recovery_marks_an_empty_directory_as_fresh() {
    let path = directory("automatic-snapshot-recovery-fresh");
    let source_manifest = manifest();
    let (rules, genesis) = source_manifest.build().unwrap();

    let session = ChainStore::begin_session(&path, rules, genesis).unwrap();
    assert_eq!(
        session.automatic_snapshot_recovery_target().unwrap(),
        AutomaticSnapshotRecoveryTarget::Fresh
    );

    drop(session);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn automatic_snapshot_recovery_resumes_a_valid_journal() {
    let path = directory("automatic-snapshot-recovery-resume");
    let source_manifest = manifest();
    let (rules, genesis) = source_manifest.build().unwrap();
    let descriptor = genesis.descriptor();
    let mut anchor = descriptor.finalized_head().encode();
    anchor[50..58].copy_from_slice(&1_u64.to_be_bytes());
    anchor[58..66].copy_from_slice(&1_u64.to_be_bytes());
    anchor[66..114].copy_from_slice(Hash384([0x41; 48]).as_bytes());
    let journal = RecoveryJournal::restoring(
        [0x12; SLOT_ID_BYTES],
        descriptor,
        rules,
        anchor,
        Hash384([0x83; 48]),
    )
    .unwrap();
    std::fs::create_dir_all(&path).unwrap();
    crate::chain::recovery_journal::write(&path, journal).unwrap();

    let session = ChainStore::begin_session(&path, rules, genesis).unwrap();
    assert_eq!(
        session.automatic_snapshot_recovery_target().unwrap(),
        AutomaticSnapshotRecoveryTarget::Resume
    );

    drop(session);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn automatic_snapshot_recovery_leaves_an_existing_database_untouched() {
    let path = directory("automatic-snapshot-recovery-existing");
    let source_manifest = manifest();
    let (rules, genesis) = source_manifest.build().unwrap();

    let chain = ChainStore::open(&path, &source_manifest).unwrap();
    let expected_head = chain.finalized_head().unwrap();
    drop(chain);

    let session = ChainStore::begin_session(&path, rules, genesis).unwrap();
    assert_eq!(
        session.automatic_snapshot_recovery_target().unwrap(),
        AutomaticSnapshotRecoveryTarget::Existing
    );

    drop(session);
    let reopened = ChainStore::open(&path, &source_manifest).unwrap();
    assert_eq!(reopened.finalized_head().unwrap(), expected_head);
    drop(reopened);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn automatic_snapshot_recovery_discards_an_unselected_preserved_slot() {
    let path = directory("automatic-snapshot-recovery-preserved-discard");
    let source_manifest = manifest();
    let (rules, genesis) = source_manifest.build().unwrap();
    let descriptor = genesis.descriptor();
    let chain = ChainStore::open(&path, &source_manifest).unwrap();
    let expected_head = chain.finalized_head().unwrap();
    drop(chain);

    let slot_id = [0x52; SLOT_ID_BYTES];
    let staged = RecoveredSlot::database_path_for_id(&path, slot_id);
    std::fs::create_dir_all(&staged).unwrap();
    let mut anchor = descriptor.finalized_head().encode();
    anchor[50..58].copy_from_slice(&1_u64.to_be_bytes());
    anchor[58..66].copy_from_slice(&1_u64.to_be_bytes());
    anchor[66..114].copy_from_slice(Hash384([0x52; 48]).as_bytes());
    let journal = snapshot_slot::new_preserved_recovery_journal(
        slot_id,
        descriptor,
        rules,
        anchor,
        Hash384([0x73; 48]),
    )
    .unwrap();
    snapshot_slot::write_recovery_journal(&path, descriptor, rules, journal).unwrap();

    let session = ChainStore::begin_session(&path, rules, genesis).unwrap();
    assert_eq!(
        session.automatic_snapshot_recovery_target().unwrap(),
        AutomaticSnapshotRecoveryTarget::Existing
    );
    drop(session);

    assert!(!staged.exists());
    assert!(
        snapshot_slot::read_recovery_journal(&path, descriptor, rules)
            .unwrap()
            .is_none()
    );
    let reopened = ChainStore::open(&path, &source_manifest).unwrap();
    assert_eq!(reopened.finalized_head().unwrap(), expected_head);
    drop(reopened);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn authorized_preserved_recovery_resumes_after_a_preselection_restart() {
    let path = directory("automatic-snapshot-recovery-preserved-activation");
    let source_manifest = manifest();
    let (rules, genesis) = source_manifest.build().unwrap();
    let descriptor = genesis.descriptor();
    let chain = ChainStore::open(&path, &source_manifest).unwrap();
    drop(chain);

    let slot_id = [0x54; SLOT_ID_BYTES];
    let staged = RecoveredSlot::database_path_for_id(&path, slot_id);
    std::fs::create_dir_all(&staged).unwrap();
    let mut anchor = descriptor.finalized_head().encode();
    anchor[50..58].copy_from_slice(&1_u64.to_be_bytes());
    anchor[58..66].copy_from_slice(&1_u64.to_be_bytes());
    anchor[66..114].copy_from_slice(Hash384([0x54; 48]).as_bytes());
    let journal = snapshot_slot::new_preserved_recovery_journal(
        slot_id,
        descriptor,
        rules,
        anchor,
        Hash384([0x75; 48]),
    )
    .unwrap()
    .catching_up(crate::chain::recovery_journal::RecoveryTarget::new(
        1,
        Hash384([0x54; 48]),
    ))
    .unwrap()
    .ready()
    .unwrap()
    .authorize_preserved_activation()
    .unwrap()
    .activating()
    .unwrap();
    snapshot_slot::write_recovery_journal(&path, descriptor, rules, journal).unwrap();

    let mut session = ChainStore::begin_session(&path, rules, genesis.clone()).unwrap();
    assert_eq!(
        session.automatic_snapshot_recovery_target().unwrap(),
        AutomaticSnapshotRecoveryTarget::Resume
    );
    assert!(
        session
            .open_completed_snapshot_activation(StorageConfig::default())
            .unwrap()
            .is_none()
    );
    drop(session);

    assert!(staged.is_dir());
    assert!(
        snapshot_slot::read_recovery_journal(&path, descriptor, rules)
            .unwrap()
            .is_some()
    );
    let _ = std::fs::remove_dir_all(path);
}

fn mine_against_anchor(
    engine: &mut CutEngine,
    anchor: FinalizedAnchorDescriptor,
    registration_height: u64,
) -> tenrai_primitives::Hash384 {
    let rules = engine.chain().rules().genesis().execution_rules();
    let body = WorkBody::new(
        ParentSet::new(Vec::new()).unwrap(),
        Vec::new(),
        rules.work_body(),
    )
    .unwrap();
    let payload_length = u32::try_from(body.encode().len()).unwrap();
    let payload_mass = rules.work_mass().payload_mass(&body).unwrap();

    for nonce in 0_u32..4_096 {
        let mut nonce_bytes = [0_u8; 32];
        nonce_bytes[..4].copy_from_slice(&nonce.to_be_bytes());
        let header = WorkHeader::new(
            rules.chain_id(),
            anchor.work_ref(),
            body.parents_root(),
            body.payload_root(),
            payload_length,
            payload_mass,
            RewardLock::key_mldsa65([7; 40]).unwrap(),
            nonce_bytes,
            tag_extranonce(
                TEST_MINER_TAG,
                nonce.to_be_bytes().repeat(8).try_into().unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        let block_id = header.block_id();
        match engine
            .pool_mut()
            .admit_raw_at(registration_height, header, body.clone())
        {
            Ok(_) => return block_id,
            Err(WorkPoolError::Registration(_)) => continue,
            Err(error) => panic!("work admission failed: {error}"),
        }
    }
    panic!("no nonce met the development target within the probe budget");
}

pub(crate) struct RecoveredPrunedSnapshot {
    pub(crate) chain: ChainStore,
    pub(crate) head: FinalizedHead,
    pub(crate) queued_block: Hash384,
}

/// Builds one checked Pruned recovery fixture for socket tests.
pub(crate) fn restore_pruned_snapshot(
    target_root: &std::path::Path,
    label: &str,
) -> RecoveredPrunedSnapshot {
    let source_path = directory(&format!("{label}-source"));
    let package_path = directory(&format!("{label}-package"));
    let source_manifest = manifest();
    let (rules, genesis_state) = source_manifest.build().unwrap();
    let genesis = genesis_state.descriptor();
    let (head, artifact, continuation, queued_block) = {
        let chain = ChainStore::open(&source_path, &source_manifest).unwrap();
        let mut source = CutEngine::new(chain, seats()).unwrap();
        let (genesis_state, genesis_anchor) = source
            .chain()
            .store()
            .finalized_anchor_at(genesis, rules, 0)
            .unwrap();
        source
            .pool_mut()
            .anchors_mut()
            .restore(genesis_state.head(), genesis_anchor)
            .unwrap();
        let block_id = mine_against_anchor(&mut source, genesis_anchor, 1);
        let mut head = None;
        for _ in 0..3 {
            let candidate = source.advance().unwrap();
            if source
                .queue()
                .entries()
                .iter()
                .any(|entry| entry.registered().block_id() == block_id)
            {
                head = Some(candidate);
                break;
            }
        }
        let head = head.expect("genesis-anchored work must reach the registration queue");
        assert_eq!(
            source.queue().entries()[0].registered().block_id(),
            block_id
        );
        let chain = source.chain();
        let artifact = chain
            .store()
            .export_finalized_snapshot(
                genesis,
                rules,
                FinalizedStateLocator::new(head.height(), head.cut_id(), head.state_root()),
                export_limits(),
            )
            .unwrap();
        let genesis_daa = chain
            .store()
            .finalized_state_at(
                genesis,
                rules,
                FinalizedStateLocator::new(
                    0,
                    genesis.finalized_head().cut_id(),
                    genesis.finalized_head().state_root(),
                ),
            )
            .unwrap()
            .daa_record()
            .unwrap()
            .commitment();
        let continuation = chain
            .store()
            .export_bootstrap_continuation_for_artifact(
                genesis,
                rules,
                &artifact,
                semantic_limits().state_nodes(),
                continuation_limits(),
            )
            .unwrap();
        assert!(!continuation.records().iter().any(|record| {
            record.kind() == BootstrapContinuationRecordKind::DaaState
                && record.key() == genesis_daa.as_bytes()
        }));
        assert!(
            !continuation
                .records()
                .iter()
                .any(|record| record.kind() == BootstrapContinuationRecordKind::StateNode)
        );
        (head, artifact, continuation, block_id)
    };
    let package_limits = BootstrapBundlePackageLimits::new(
        SnapshotRestoreLimits::new(u16::MAX as usize, 256 * 1024 * 1024).unwrap(),
        continuation_limits(),
        512 * 1024 * 1024,
    )
    .unwrap();
    let mut staging = LocalMaskedBootstrapBundlePackageStaging::begin(
        &package_path,
        [0x73; 32],
        genesis,
        rules,
        package_limits,
        BootstrapBundlePackageMetadata::new(
            artifact.manifest().encode(),
            continuation.encode().unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    for segment in artifact.segments() {
        let descriptor = artifact
            .manifest()
            .segments()
            .iter()
            .copied()
            .find(|descriptor| {
                descriptor.namespace() == segment.namespace()
                    && descriptor.index() == segment.index()
            })
            .unwrap();
        staging
            .write_segment(descriptor, segment.bytes().to_vec())
            .unwrap();
    }
    let package = staging.finish().unwrap();
    let mut session = ChainStore::begin_session(target_root, rules, genesis_state).unwrap();
    assert!(matches!(
        ChainStore::open(target_root, &source_manifest),
        Err(ChainStoreError::SnapshotSlot(
            SnapshotSlotError::DataDirectoryBusy
        ))
    ));
    let chain = session
        .stage_local_masked_peer_snapshot_package(
            StorageConfig::pruned(3).unwrap(),
            package,
            TrustedFinalizedCheckpoint::for_test(genesis.genesis_id(), head),
            &[],
            semantic_limits(),
            None,
        )
        .unwrap()
        .activate_at_snapshot()
        .unwrap();
    let _ = std::fs::remove_dir_all(source_path);
    let _ = std::fs::remove_dir_all(package_path);
    RecoveredPrunedSnapshot {
        chain,
        head,
        queued_block,
    }
}

#[test]
fn a_checkpoint_verified_streamed_slot_reopens_and_finalizes_its_next_cut() {
    let target_root = directory("snapshot-recovery-target");
    let source_manifest = manifest();
    let (rules, genesis_state) = source_manifest.build().unwrap();
    let genesis = genesis_state.descriptor();
    let recovered = restore_pruned_snapshot(&target_root, "snapshot-recovery");
    let head = recovered.head;
    let queued_block = recovered.queued_block;
    let restored_chain = recovered.chain;
    assert_eq!(restored_chain.finalized_head().unwrap(), head);
    assert_eq!(
        restored_chain.storage_status().unwrap(),
        crate::StorageStatus {
            mode: crate::StorageMode::Pruned,
            body_history_floor: head.height() + 1,
            archive_capable: false,
        }
    );
    assert_eq!(
        restored_chain.sync_history_anchor_floor().unwrap(),
        head.height()
    );
    assert_eq!(
        restored_chain
            .store()
            .history_serving_anchor_floor(genesis)
            .unwrap(),
        head.height()
    );
    assert!(
        restored_chain
            .database_path()
            .starts_with(target_root.join("traidag.slots"))
    );
    assert!(matches!(
        restored_chain.require_validator_safety_state(),
        Err(ChainStoreError::ValidatorSafetyRecoveryRequired)
    ));
    assert!(matches!(
        ChainStore::open(&target_root, &source_manifest),
        Err(ChainStoreError::SnapshotSlot(
            SnapshotSlotError::DataDirectoryBusy
        ))
    ));
    let resumed = Arc::new(EngineLock::new(
        CutEngine::new(restored_chain, seats()).unwrap(),
    ));
    assert_eq!(
        resumed.read().unwrap().queue().entries()[0]
            .registered()
            .block_id(),
        queued_block
    );
    let host = NodeHost::new(Arc::clone(&resumed));
    assert_eq!(
        host.storage_status().unwrap().body_history_floor,
        head.height() + 1
    );
    assert_eq!(host.sync_history_anchor_floor().unwrap(), head.height());
    assert!(
        host.cuts_from(head.height(), 1).unwrap().is_empty(),
        "the recovery anchor is state, not replay history"
    );
    assert!(host.try_cut_at(head.height()).unwrap().is_none());
    assert!(
        resumed
            .read()
            .unwrap()
            .cuts_from(head.height(), 1)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        resumed
            .read()
            .unwrap()
            .chain()
            .sync_history_anchor_floor()
            .unwrap(),
        head.height()
    );
    assert_eq!(
        resumed.read().unwrap().chain().finalized_head().unwrap(),
        head
    );

    let immediate = resumed
        .read()
        .unwrap()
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
    assert!(immediate.deferred());
    assert!(!immediate.checkpoint_updated());
    assert!(
        resumed
            .read()
            .unwrap()
            .chain()
            .store()
            .load_retention_metadata(genesis)
            .unwrap()
            .is_none()
    );

    let next = resumed.write().unwrap().advance().unwrap();
    assert_eq!(next.height(), head.height() + 1);
    assert!(resumed.read().unwrap().queue().entries().is_empty());
    let activated = resumed
        .read()
        .unwrap()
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
    assert!(activated.checkpoint_updated());
    assert!(!activated.deferred());
    let retention = resumed
        .read()
        .unwrap()
        .chain()
        .store()
        .load_retention_metadata(genesis)
        .unwrap()
        .expect("the first successor cut activates local retention");
    assert_eq!(
        retention
            .checkpoint()
            .floors()
            .floor(RetentionDataKind::Bodies),
        next.height()
    );
    let tail = resumed.write().unwrap().advance().unwrap();
    assert_eq!(tail.height(), next.height() + 1);
    let served = host.cuts_from(next.height(), 2).unwrap();
    assert_eq!(served.len(), 2);
    assert_eq!(served[0].candidate.id(), next.cut_id());
    assert_eq!(served[1].candidate.id(), tail.cut_id());
    assert_eq!(
        host.storage_status().unwrap().body_history_floor,
        head.height() + 1
    );

    drop(host);
    drop(resumed);
    let recovered_full = ChainStore::open(&target_root, &source_manifest).unwrap();
    assert_eq!(recovered_full.finalized_head().unwrap(), tail);
    assert_eq!(
        recovered_full.storage_status().unwrap(),
        crate::StorageStatus {
            mode: crate::StorageMode::Full,
            body_history_floor: head.height() + 1,
            archive_capable: false,
        }
    );
    assert_eq!(
        recovered_full.sync_history_anchor_floor().unwrap(),
        head.height()
    );
    drop(recovered_full);
    let recovered_archive = ChainStore::open_with_storage_mode(
        &target_root,
        &source_manifest,
        StorageConfig {
            mode: crate::StorageMode::Archive,
            ..StorageConfig::default()
        },
    )
    .unwrap();
    assert_eq!(recovered_archive.finalized_head().unwrap(), tail);
    assert_eq!(
        recovered_archive.storage_status().unwrap(),
        crate::StorageStatus {
            mode: crate::StorageMode::Archive,
            body_history_floor: head.height() + 1,
            archive_capable: false,
        }
    );
    drop(recovered_archive);
    let reopened = ChainStore::open_with_storage_mode(
        &target_root,
        &source_manifest,
        StorageConfig::pruned(3).unwrap(),
    )
    .unwrap();
    assert_eq!(reopened.finalized_head().unwrap(), tail);
    assert_eq!(
        reopened.storage_status().unwrap().body_history_floor,
        head.height() + 1
    );
    assert_eq!(reopened.sync_history_anchor_floor().unwrap(), head.height());
    drop(reopened);

    let full = ChainStore::open(&target_root, &source_manifest).unwrap();
    assert!(full.store().forget_history_at(tail.height()).unwrap());
    drop(full);
    assert!(matches!(
        ChainStore::open_with_storage_mode(
            &target_root,
            &source_manifest,
            StorageConfig {
                mode: crate::StorageMode::Archive,
                ..StorageConfig::default()
            },
        ),
        Err(ChainStoreError::ArchiveHistory(
            crate::ArchiveHistoryError::History {
                source: tenrai_traidag_storage::ArchiveHistoryStoreError::MissingHistory { height },
            }
        )) if height == tail.height()
    ));
    let _ = std::fs::remove_dir_all(target_root);
}

#[test]
fn a_current_retention_snapshot_reopens_in_a_fresh_slot() {
    let source_path = directory("local-snapshot-recovery-source");
    let target_root = directory("local-snapshot-recovery-target");
    let source_manifest = manifest();
    let (rules, genesis_state) = source_manifest.build().unwrap();
    let genesis = genesis_state.descriptor();
    let recovery = {
        let chain = ChainStore::open(&source_path, &source_manifest).unwrap();
        let mut source = CutEngine::new(chain, seats()).unwrap();
        let head = source.advance().unwrap();
        let store = source.chain().store();
        let artifact = store
            .export_finalized_snapshot(
                genesis,
                rules,
                FinalizedStateLocator::new(head.height(), head.cut_id(), head.state_root()),
                export_limits(),
            )
            .unwrap();
        store
            .activate_retention_snapshot(
                genesis,
                rules,
                &artifact,
                RetentionFloors::new(head.height(), head.height(), head.height(), head.height()),
            )
            .unwrap();
        store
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
    assert!(matches!(
        restored.require_validator_safety_state(),
        Err(ChainStoreError::ValidatorSafetyRecoveryRequired)
    ));
    // The snapshot lacks the active key's signing history, so refuse that key.
    // A key new to the chain can start a signer journal here.
    let active = seats()[0].seed.public_key();
    assert!(matches!(
        restored.require_validator_signer_continuity(active.as_bytes()),
        Err(ChainStoreError::ValidatorSafetyRecoveryRequired)
    ));
    let fresh = tenrai_auth::MlDsa65KeygenSeed::from_bytes([0x91; 32]).public_key();
    restored
        .require_validator_signer_continuity(fresh.as_bytes())
        .unwrap();
    assert!(
        restored
            .store()
            .has_validator_signer_continuity(fresh.as_bytes())
            .unwrap()
    );
    let mut resumed = CutEngine::new(restored, seats()).unwrap();
    assert_eq!(resumed.chain().finalized_head().unwrap().height(), 1);
    assert_eq!(resumed.advance().unwrap().height(), 2);

    drop(resumed);
    let reopened = ChainStore::open_with_storage_mode(
        &target_root,
        &source_manifest,
        StorageConfig::pruned(3).unwrap(),
    )
    .unwrap();
    assert_eq!(reopened.finalized_head().unwrap().height(), 2);
    drop(reopened);
    let _ = std::fs::remove_dir_all(source_path);
    let _ = std::fs::remove_dir_all(target_root);
}
