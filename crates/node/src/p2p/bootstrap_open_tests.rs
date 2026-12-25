use super::*;
use crate::{
    CHAIN_DATABASE_DIRECTORY, ChainStoreError, DiskPressure, SnapshotSlotError, StorageMode,
    chain::engine::tests::{directory, engine, manifest},
    chain::recovery_journal::{RecoveryJournal, RecoveryTarget},
    p2p::node_auth::NodeIdentityId,
};
use libp2p::PeerId;
use tenrai_primitives::Hash384;
use tenrai_traidag::{FINALIZED_HEAD_RECORD_BYTES, FinalizedHead, SnapshotNamespace};

pub(super) fn recovery_monitor(available_bytes: u64) -> DiskPressureMonitor {
    let monitor = DiskPressureMonitor::new(
        ".",
        DiskPressureConfig::new(
            DiskPressureMode::Enforce,
            100,
            200,
            300,
            Duration::from_secs(1),
        )
        .unwrap(),
    );
    assert_eq!(
        monitor.observe_probe_result(Ok(available_bytes)),
        DiskPressure::Healthy
    );
    monitor
}

pub(super) fn segment(bytes: u32) -> SegmentDescriptor {
    SegmentDescriptor::new(
        SnapshotNamespace::Utxo,
        0,
        Hash384([1; 48]),
        Hash384([2; 48]),
        bytes,
    )
    .unwrap()
}

fn bridge_head(height: u64, marker: u8) -> FinalizedHead {
    let mut encoded = [0_u8; FINALIZED_HEAD_RECORD_BYTES];
    encoded[0..48].copy_from_slice(Hash384([40; 48]).as_bytes());
    encoded[48..50].copy_from_slice(&1_u16.to_be_bytes());
    encoded[50..58].copy_from_slice(&height.to_be_bytes());
    encoded[58..66].copy_from_slice(&height.to_be_bytes());
    encoded[66..114].copy_from_slice(Hash384([marker; 48]).as_bytes());
    encoded[114..162].copy_from_slice(Hash384([marker.wrapping_add(1); 48]).as_bytes());
    encoded[162..210].copy_from_slice(Hash384([marker.wrapping_add(2); 48]).as_bytes());
    encoded[210..258].copy_from_slice(Hash384([41; 48]).as_bytes());
    FinalizedHead::decode_record(&encoded).unwrap().into_head()
}

pub(super) fn bridge_request(encoded_bytes: u64, marker: u8) -> BootstrapSnapshotBridgeRequest {
    BootstrapSnapshotBridgeRequest::new(
        bridge_head(7, 42),
        bridge_head(15, marker),
        Hash384([marker; 48]),
        encoded_bytes,
        0,
    )
    .unwrap()
}

fn peer(address: u8, identity: u8) -> SwarmPeer {
    SwarmPeer {
        peer_id: PeerId::random(),
        node_identity: NodeIdentityId::from_bytes([identity; 32]),
        addresses: vec![format!("/ip4/127.0.0.{address}/tcp/28704").parse().unwrap()],
    }
}

fn write_authorized_preserved_recovery(
    path: &std::path::Path,
    rules: RuleSchedule,
    genesis: GenesisState,
    activating: bool,
) {
    let descriptor = genesis.descriptor();
    let mut anchor = descriptor.finalized_head().encode();
    anchor[50..58].copy_from_slice(&1_u64.to_be_bytes());
    anchor[58..66].copy_from_slice(&1_u64.to_be_bytes());
    anchor[66..114].copy_from_slice(Hash384([0x51; 48]).as_bytes());
    let journal = RecoveryJournal::restoring_preserving_active_store(
        [0x52; crate::chain::snapshot_slot::SLOT_ID_BYTES],
        descriptor,
        rules,
        anchor,
        Hash384([0x53; 48]),
    )
    .unwrap()
    .catching_up(RecoveryTarget::new(1, Hash384([0x51; 48])))
    .unwrap()
    .ready()
    .unwrap()
    .authorize_preserved_activation()
    .unwrap();
    let journal = if activating {
        journal.activating().unwrap()
    } else {
        journal
    };
    crate::chain::recovery_journal::write(path, journal).unwrap();
}

fn assert_authorized_history_handoff_resumes(activating: bool) {
    let label = if activating {
        "history-handoff-activating-resume"
    } else {
        "history-handoff-ready-resume"
    };
    let path = directory(label);
    let source_manifest = manifest();
    let (rules, genesis) = source_manifest.build().unwrap();
    let descriptor = genesis.descriptor();
    let active_store = path.join(CHAIN_DATABASE_DIRECTORY);
    let node = engine(&path);
    drop(node);
    assert!(active_store.is_dir());
    write_authorized_preserved_recovery(&path, rules, genesis.clone(), activating);
    let journal = crate::chain::recovery_journal::validate(&path, descriptor, rules)
        .unwrap()
        .unwrap();
    assert!(journal.preserved_activation_authorized());

    let intent =
        history_handoff_recovery_intent(&path, rules, genesis, StorageConfig::pruned(1).unwrap())
            .unwrap();
    assert!(matches!(
        intent,
        SnapshotRecoveryIntent::AutomaticHistoryResume
    ));
    assert!(matches!(
        TraiDagChainStore::open_with_storage_mode(
            &path,
            &source_manifest,
            StorageConfig::pruned(1).unwrap()
        ),
        Err(ChainStoreError::SnapshotSlot(
            SnapshotSlotError::RecoveryInProgress
        ))
    ));
    assert!(active_store.is_dir());
    assert!(!path.join("traidag.active").exists());
    assert_eq!(
        crate::chain::recovery_journal::validate(&path, descriptor, rules).unwrap(),
        Some(journal)
    );

    let _ = std::fs::remove_dir_all(path);
}

fn assert_complete_history_rejects_preserved_replacement(
    label: &str,
    storage_config: StorageConfig,
) {
    let path = directory(label);
    let source_manifest = manifest();
    let (rules, genesis) = source_manifest.build().unwrap();
    let chain =
        TraiDagChainStore::open_with_storage_mode(&path, &source_manifest, storage_config).unwrap();
    let expected_head = chain.finalized_head().unwrap();
    let status = chain.storage_status().unwrap();
    assert_eq!(status.body_history_floor, 0);
    assert!(!allows_automatic_history_replacement(status));
    drop(chain);

    let error = match history_handoff_recovery_intent(&path, rules, genesis, storage_config) {
        Ok(_) => panic!("complete history must reject automatic replacement"),
        Err(error) => error,
    };
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);

    let reopened =
        TraiDagChainStore::open_with_storage_mode(&path, &source_manifest, storage_config).unwrap();
    assert_eq!(reopened.finalized_head().unwrap(), expected_head);
    drop(reopened);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn authorized_ready_history_handoff_resumes_without_opening_the_old_store() {
    assert_authorized_history_handoff_resumes(false);
}

#[test]
fn authorized_activating_history_handoff_resumes_without_opening_the_old_store() {
    assert_authorized_history_handoff_resumes(true);
}

#[tokio::test]
async fn preserved_resume_never_stages_when_its_journal_is_missing() {
    let path = directory("pruned-handoff-resume-journal-missing");
    let source_manifest = manifest();
    let (rules, genesis) = source_manifest.build().unwrap();
    let package_limits = crate::chain::snapshot_limits::bootstrap_package_limits().unwrap();
    let semantic_limits = crate::chain::snapshot_limits::snapshot_semantic_limits().unwrap();

    let result = resume_or_stage_snapshot(
        &RecoveryStore {
            data_dir: &path,
            rules,
            genesis,
            storage_config: StorageConfig::pruned(1).unwrap(),
        },
        &[],
        SnapshotRecoveryTargetPolicy::PreserveExisting,
        RecoveryTrust {
            checkpoint: None,
            local_chain: None,
            compiled_genesis_source: None,
            package_limits,
            semantic_limits,
        },
        SnapshotRecoveryIntent::AutomaticHistoryResume,
        &recovery_monitor(1_000),
    )
    .await;
    assert!(matches!(
        result,
        Err(PeerBootstrapOpenError::PreservedRecoveryResumeMissing)
    ));

    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test]
async fn fresh_pruned_replacement_discards_an_unapproved_preserved_journal() {
    let path = directory("pruned-handoff-discards-stale-stage");
    let source_manifest = manifest();
    let (rules, genesis) = source_manifest.build().unwrap();
    let descriptor = genesis.descriptor();
    let mut node = engine(&path);
    node.advance().unwrap();
    let stale_anchor = node.chain().verified_snapshot_anchor().unwrap();
    node.advance().unwrap();
    let expected_head = node.chain().finalized_head().unwrap();
    drop(node);

    let slot_id = [0x54; crate::chain::snapshot_slot::SLOT_ID_BYTES];
    let staged = path
        .join("traidag.slots")
        .join(format!("snapshot-{}", hex::encode(slot_id)));
    std::fs::create_dir_all(&staged).unwrap();
    std::fs::write(staged.join("partial"), b"partial").unwrap();
    let journal = RecoveryJournal::restoring_preserving_active_store(
        slot_id,
        descriptor,
        rules,
        stale_anchor.head().encode(),
        Hash384([0x55; 48]),
    )
    .unwrap()
    .catching_up(RecoveryTarget::from_head(stale_anchor.head()))
    .unwrap()
    .ready()
    .unwrap();
    crate::chain::recovery_journal::write(&path, journal).unwrap();

    let intent = history_handoff_recovery_intent(
        &path,
        rules,
        genesis.clone(),
        StorageConfig::pruned(1).unwrap(),
    )
    .unwrap();
    let local = LocalChain {
        head_height: expected_head.height(),
        epoch_end: None,
    };
    assert!(matches!(
        intent,
        SnapshotRecoveryIntent::AutomaticHistoryReplacement { local: found } if found == local
    ));

    let package_limits = crate::chain::snapshot_limits::bootstrap_package_limits().unwrap();
    let semantic_limits = crate::chain::snapshot_limits::snapshot_semantic_limits().unwrap();
    let result = resume_or_stage_snapshot(
        &RecoveryStore {
            data_dir: &path,
            rules,
            genesis,
            storage_config: StorageConfig::pruned(1).unwrap(),
        },
        &[],
        SnapshotRecoveryTargetPolicy::PreserveExisting,
        RecoveryTrust {
            checkpoint: None,
            local_chain: Some(local),
            compiled_genesis_source: None,
            package_limits,
            semantic_limits,
        },
        intent,
        &recovery_monitor(1_000),
    )
    .await;
    assert!(matches!(result, Err(PeerBootstrapOpenError::Transport(_))));
    assert!(
        crate::chain::recovery_journal::validate(&path, descriptor, rules)
            .unwrap()
            .is_none()
    );
    assert!(!staged.exists());
    let reopened = engine(&path);
    assert_eq!(reopened.chain().finalized_head().unwrap(), expected_head);

    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn configured_pruned_node_can_recover_before_its_first_retention_pass() {
    assert!(allows_automatic_history_replacement(StorageStatus {
        mode: StorageMode::Pruned,
        body_history_floor: 0,
        archive_capable: false,
    }));
}

#[test]
fn an_archive_never_starts_preserved_replacement_by_itself() {
    assert_complete_history_rejects_preserved_replacement(
        "history-handoff-complete-archive",
        StorageConfig {
            mode: StorageMode::Archive,
            ..StorageConfig::default()
        },
    );
}

/// Full and pruned nodes let their history go anyway, so one that fell behind every peer takes a
/// snapshot by itself; an archive keeps what it holds until its operator decides.
#[test]
fn only_an_archive_keeps_its_store_when_it_falls_behind() {
    for (mode, body_history_floor) in [
        (StorageMode::Full, 0),
        (StorageMode::Full, 1),
        (StorageMode::Pruned, 1),
    ] {
        assert!(allows_automatic_history_replacement(StorageStatus {
            mode,
            body_history_floor,
            archive_capable: false,
        }));
    }
    for (body_history_floor, archive_capable) in [(1, false), (0, true)] {
        assert!(!allows_automatic_history_replacement(StorageStatus {
            mode: StorageMode::Archive,
            body_history_floor,
            archive_capable,
        }));
    }
}

#[test]
fn peer_bootstrap_needs_a_bounded_peer_set() {
    assert!(matches!(
        require_peer_count(&[]),
        Err(PeerBootstrapOpenError::PeerCount)
    ));
}

#[test]
fn peer_bootstrap_pins_are_independent() {
    let first = peer(1, 1);
    let duplicate_peer = first.clone();
    assert!(matches!(
        require_distinct_pinned_peers(&[first, duplicate_peer]),
        Err(PeerBootstrapOpenError::DuplicatePeer)
    ));

    let first = peer(1, 1);
    let duplicate_identity = peer(2, 1);
    assert!(matches!(
        require_distinct_pinned_peers(&[first, duplicate_identity]),
        Err(PeerBootstrapOpenError::DuplicateNodeIdentity)
    ));

    let first = peer(1, 1);
    let mut duplicate_address = peer(2, 2);
    duplicate_address.addresses = first.addresses.clone();
    assert!(matches!(
        require_distinct_pinned_peers(&[first, duplicate_address]),
        Err(PeerBootstrapOpenError::DuplicateAddress)
    ));
}

#[test]
fn verified_snapshot_recovery_accepts_each_storage_mode() {
    let archive = StorageConfig {
        mode: crate::StorageMode::Archive,
        ..StorageConfig::default()
    };
    for storage_config in [
        StorageConfig::default(),
        archive,
        StorageConfig::pruned(1).unwrap(),
    ] {
        assert!(require_snapshot_recovery_storage_config(storage_config).is_ok());
    }
}

#[test]
fn busy_tail_retry_delay_caps_at_thirty_seconds() {
    assert_eq!(
        next_tail_busy_retry_delay(Duration::from_secs(1)),
        Duration::from_secs(2)
    );
    assert_eq!(
        next_tail_busy_retry_delay(Duration::from_secs(16)),
        TAIL_BUSY_RETRY_MAX_DELAY
    );
    assert_eq!(
        next_tail_busy_retry_delay(TAIL_BUSY_RETRY_MAX_DELAY),
        TAIL_BUSY_RETRY_MAX_DELAY
    );
}

#[test]
fn recovery_budget_requires_segment_headroom_above_the_hard_floor() {
    let descriptor = segment(10);
    let write_bytes = u64::from(descriptor.encoded_bytes()) + RECOVERY_SEGMENT_WRITE_SLACK_BYTES;
    let hard_floor = 100;

    let monitor = recovery_monitor(hard_floor + write_bytes);
    let mut budget = RecoverySegmentBudget::sampled_for_test(monitor).unwrap();
    assert_eq!(
        budget.admit_segment(descriptor),
        Err(BootstrapSegmentAdmissionError)
    );

    let monitor = recovery_monitor(hard_floor + write_bytes + 1);
    let mut budget = RecoverySegmentBudget::sampled_for_test(monitor).unwrap();
    assert_eq!(budget.admit_segment(descriptor), Ok(()));
}

#[test]
fn recovery_monitor_samples_before_the_first_segment_budget() {
    let monitor = DiskPressureMonitor::new(
        ".",
        DiskPressureConfig::new(
            DiskPressureMode::Enforce,
            100,
            200,
            300,
            Duration::from_secs(1),
        )
        .unwrap(),
    );
    assert_eq!(monitor.pressure(), DiskPressure::Unknown);

    require_initial_recovery_disk_headroom(&monitor, |_| Ok(400)).unwrap();

    assert_eq!(monitor.pressure(), DiskPressure::Healthy);
    assert!(RecoverySegmentBudget::sampled_for_test(monitor).is_ok());
}

#[test]
fn recovery_monitor_rejects_an_unavailable_initial_probe() {
    let monitor = DiskPressureMonitor::new(
        ".",
        DiskPressureConfig::new(
            DiskPressureMode::Enforce,
            100,
            200,
            300,
            Duration::from_secs(1),
        )
        .unwrap(),
    );

    assert!(
        require_initial_recovery_disk_headroom(&monitor, |_| Err(io::Error::other("offline")))
            .is_err()
    );
    assert_eq!(monitor.pressure(), DiskPressure::Unknown);
    assert!(RecoverySegmentBudget::sampled_for_test(monitor).is_err());
}

#[test]
fn soft_pressure_pauses_snapshot_download_before_segment_admission() {
    let monitor = DiskPressureMonitor::new(
        ".",
        DiskPressureConfig::new(
            DiskPressureMode::Enforce,
            100,
            200,
            300,
            Duration::from_secs(1),
        )
        .unwrap(),
    );
    assert_eq!(monitor.observe_probe_result(Ok(200)), DiskPressure::Soft);

    assert!(monitor.allows_durable_commit());
    assert!(!monitor.allows_optional_ingress());
    assert!(RecoverySegmentBudget::sampled_for_test(monitor).is_err());
}

#[test]
fn soft_pressure_stops_an_in_progress_snapshot_download() {
    let descriptor = segment(10);
    let monitor = recovery_monitor(1_000);
    let mut budget = RecoverySegmentBudget::sampled_for_test(monitor.clone()).unwrap();

    assert_eq!(monitor.observe_probe_result(Ok(200)), DiskPressure::Soft);
    assert_eq!(
        budget.admit_segment(descriptor),
        Err(BootstrapSegmentAdmissionError)
    );
}

#[test]
fn recovery_budget_refreshes_segment_headroom_from_a_new_physical_probe() {
    let descriptor = segment(10);
    let write_bytes = u64::from(descriptor.encoded_bytes()) + RECOVERY_SEGMENT_WRITE_SLACK_BYTES;
    let monitor = recovery_monitor(100 + write_bytes + 1);
    let mut budget = RecoverySegmentBudget::sampled_for_test(monitor.clone()).unwrap();

    assert_eq!(budget.admit_segment(descriptor), Ok(()));
    assert_eq!(budget.reserved_bytes, write_bytes);
    assert_eq!(
        monitor.observe_probe_result(Ok(u64::MAX)),
        DiskPressure::Healthy
    );
    assert_eq!(budget.admit_segment(descriptor), Ok(()));
}

#[test]
fn recovery_budget_uses_recovered_space_after_the_next_physical_probe() {
    let descriptor = segment(10);
    let write_bytes = u64::from(descriptor.encoded_bytes()) + RECOVERY_SEGMENT_WRITE_SLACK_BYTES;
    let monitor = recovery_monitor(100 + write_bytes * 2 + 2);
    let mut budget = RecoverySegmentBudget::sampled_for_test(monitor.clone()).unwrap();

    assert_eq!(
        monitor.observe_probe_result(Ok(100 + write_bytes + 1)),
        DiskPressure::Healthy
    );
    assert_eq!(budget.admit_segment(descriptor), Ok(()));
    assert_eq!(
        monitor.observe_probe_result(Ok(u64::MAX)),
        DiskPressure::Healthy
    );
    assert_eq!(budget.admit_segment(descriptor), Ok(()));
}

#[test]
fn recovery_budget_keeps_one_bridge_reservation_for_candidate_retries() {
    let small_bridge = bridge_request(10, 43);
    let large_bridge = bridge_request(20, 44);
    let small_reservation = small_bridge.encoded_bytes() + RECOVERY_SEGMENT_WRITE_SLACK_BYTES;
    let large_reservation = large_bridge.encoded_bytes() + RECOVERY_SEGMENT_WRITE_SLACK_BYTES;
    let monitor = recovery_monitor(100 + large_reservation + 1);
    let mut budget = RecoverySegmentBudget::sampled_for_test(monitor).unwrap();

    assert_eq!(budget.admit_snapshot_bridge(small_bridge), Ok(()));
    assert_eq!(budget.reserved_bytes, small_reservation);
    assert_eq!(
        budget.bridge_reservation.unwrap().reserved_bytes,
        small_reservation
    );

    assert_eq!(budget.admit_snapshot_bridge(small_bridge), Ok(()));
    assert_eq!(budget.reserved_bytes, small_reservation);

    assert_eq!(
        budget.admit_snapshot_bridge(large_bridge),
        Err(BootstrapSegmentAdmissionError)
    );
    budget.release_snapshot_bridge(large_bridge);
    assert_eq!(budget.reserved_bytes, small_reservation);
    budget.release_snapshot_bridge(small_bridge);
    assert_eq!(budget.reserved_bytes, 0);
    assert!(budget.bridge_reservation.is_none());

    assert_eq!(budget.admit_snapshot_bridge(large_bridge), Ok(()));
    assert_eq!(budget.reserved_bytes, large_reservation);
}

#[test]
fn only_remote_bridge_failures_fall_back_to_the_compiled_checkpoint() {
    for error in [
        SnapshotBridgeRecoveryError::Unavailable,
        SnapshotBridgeRecoveryError::SourceMismatch,
        SnapshotBridgeRecoveryError::Commitment,
        SnapshotBridgeRecoveryError::NonCanonical,
    ] {
        assert!(bridge_error_allows_checkpoint_fallback(&error));
    }

    for error in [
        SnapshotBridgeRecoveryError::SourceIdentity,
        SnapshotBridgeRecoveryError::PeerLimit,
        SnapshotBridgeRecoveryError::GenesisState,
        SnapshotBridgeRecoveryError::Admission(SnapshotBridgeAdmissionError),
    ] {
        assert!(!bridge_error_allows_checkpoint_fallback(&error));
    }
}

#[test]
fn bridge_target_falls_back_for_remote_failure_and_stops_for_local_failure() {
    assert!(bridge_target_allows_checkpoint_package_fallback(
        &PeerBootstrapError::NoOffer
    ));
    assert!(!bridge_target_allows_checkpoint_package_fallback(
        &PeerBootstrapError::NoPeers
    ));
    assert!(!bridge_target_allows_checkpoint_package_fallback(
        &PeerBootstrapError::PeerLimit
    ));
    assert!(bridge_target_allows_checkpoint_package_fallback(
        &PeerBootstrapError::ArtifactCommitment {
            artifact: crate::p2p::bootstrap_wire::BootstrapArtifact::Manifest
        }
    ));
    assert!(!bridge_target_allows_checkpoint_package_fallback(
        &PeerBootstrapError::Admission(BootstrapSegmentAdmissionError)
    ));
}

#[test]
fn a_walk_has_to_pass_the_last_epoch_end_this_node_finalized() {
    let (_, genesis) = manifest().build().unwrap();
    let end = genesis.descriptor().finalized_head();
    let local = LocalChain {
        head_height: end.height() + 7,
        epoch_end: Some(end),
    };
    assert!(local.allows(0, end));
    assert!(
        LocalChain {
            head_height: 7,
            epoch_end: None,
        }
        .allows(0, end)
    );
    // Another cut at that height is another chain.
    let mut record = end.encode();
    record[tenrai_traidag::FINALIZED_HEAD_RECORD_BYTES - 1] ^= 1;
    let other = FinalizedHead::decode_record(&record).unwrap().into_head();
    assert!(!local.allows(0, other));
}

#[test]
fn preserved_recovery_never_allows_a_compiled_checkpoint_fallback() {
    assert!(!allows_compiled_checkpoint_fallback(
        SnapshotRecoveryTargetPolicy::PreserveExisting,
    ));
    assert!(allows_compiled_checkpoint_fallback(
        SnapshotRecoveryTargetPolicy::Fresh,
    ));
}

#[test]
fn failed_preserved_recovery_keeps_the_active_database() {
    let path = directory("bootstrap-open-preserved-no-offer");
    let source_manifest = manifest();
    let (rules, genesis) = source_manifest.build().unwrap();
    let chain = TraiDagChainStore::open(&path, &source_manifest).unwrap();
    let expected_head = chain.finalized_head().unwrap();
    drop(chain);

    // This is the cleanup path after an exact-anchor recovery finds no offer.
    discard_failed_automatic_recovery(&path, rules, genesis).unwrap();

    let reopened = TraiDagChainStore::open(&path, &source_manifest).unwrap();
    assert_eq!(reopened.finalized_head().unwrap(), expected_head);
    drop(reopened);
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test]
async fn a_failed_automatic_start_leaves_a_fresh_node_to_sync_from_genesis() {
    let path = directory("bootstrap-open-fresh-fallback");
    let source_manifest = manifest();
    let (rules, genesis) = source_manifest.build().unwrap();

    // Without disk-pressure settings no snapshot download may begin.
    let started = try_start_compiled_mainnet_peer_bootstrap(
        &path,
        rules,
        genesis,
        StorageConfig::default(),
        vec![peer(1, 2)],
        PeerSnapshotRuntimeOptions {
            tenq_dataset: None,
            disk_pressure: None,
            replace_existing: false,
        },
    )
    .await
    .unwrap();
    assert!(started.is_none());
    for target in TraiDagChainStore::database_reset_targets(&path) {
        assert!(!target.exists(), "{} is left", target.display());
    }
    let chain = TraiDagChainStore::open(&path, &source_manifest).unwrap();
    assert_eq!(chain.finalized_head().unwrap().height(), 0);
    drop(chain);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn local_snapshot_anchor_comes_from_the_verified_active_store() {
    let path = directory("bootstrap-open-local-anchor");
    let source_manifest = manifest();
    let descriptor = source_manifest.build().unwrap().1.descriptor();
    let mut node = engine(&path);
    node.advance().unwrap();

    let anchor = node.chain().verified_snapshot_anchor().unwrap();
    assert_eq!(anchor.genesis_id(), descriptor.genesis_id());
    assert_eq!(anchor.head(), node.chain().finalized_head().unwrap());
    let finalized = node
        .chain()
        .store()
        .finalized_state(node.chain().genesis(), node.chain().rules())
        .unwrap();
    assert_eq!(anchor.state(), finalized.state());

    drop(node);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn recovery_budget_rejects_missing_or_failed_disk_samples() {
    let monitor = DiskPressureMonitor::new(
        ".",
        DiskPressureConfig::new(
            DiskPressureMode::Enforce,
            100,
            200,
            300,
            Duration::from_secs(1),
        )
        .unwrap(),
    );
    assert!(matches!(
        RecoverySegmentBudget::sampled_for_test(monitor.clone()),
        Err(BootstrapSegmentAdmissionError)
    ));

    let monitor = DiskPressureMonitor::new(
        ".",
        DiskPressureConfig::new(
            DiskPressureMode::Enforce,
            100,
            200,
            300,
            Duration::from_secs(1),
        )
        .unwrap(),
    );
    assert_eq!(monitor.observe_probe_result(Ok(100)), DiskPressure::Hard);
    assert!(matches!(
        RecoverySegmentBudget::sampled_for_test(monitor),
        Err(BootstrapSegmentAdmissionError)
    ));

    let monitor = recovery_monitor(100 + RECOVERY_SEGMENT_WRITE_SLACK_BYTES + 11);
    let mut budget = RecoverySegmentBudget::sampled_for_test(monitor.clone()).unwrap();
    assert_eq!(
        monitor.observe_probe_result(Err(io::Error::other("probe failed"))),
        DiskPressure::Unknown
    );
    assert_eq!(
        budget.admit_segment(segment(10)),
        Err(BootstrapSegmentAdmissionError)
    );
}

#[test]
fn only_a_tail_its_peers_or_this_disk_stopped_keeps_the_staged_snapshot() {
    assert!(keeps_the_staged_snapshot(&io::Error::other(
        StagedTailRecoveryError::Unavailable
    )));
    assert!(keeps_the_staged_snapshot(&io::Error::other(
        StagedTailRecoveryError::Host(crate::HostError::StoragePressure)
    )));
    assert!(keeps_the_staged_snapshot(&io::Error::other(
        StagedTailRecoveryError::Activation(ChainStoreError::SnapshotSlot(SnapshotSlotError::Io(
            io::Error::from(io::ErrorKind::StorageFull)
        )))
    )));
    assert!(!keeps_the_staged_snapshot(&io::Error::other(
        StagedTailRecoveryError::NoBridgePeer
    )));
    assert!(!keeps_the_staged_snapshot(&io::Error::other(
        StagedTailRecoveryError::TargetMismatch
    )));
    assert!(!keeps_the_staged_snapshot(&io::Error::other(
        "a snapshot segment failed its checks"
    )));
}

#[test]
fn only_a_failure_of_this_machine_keeps_the_download_from_the_genesis_fallback() {
    use tenrai_traidag::{DirectBootstrapSinkError as Direct, SnapshotPayloadSinkError as Payload};
    use tenrai_traidag_storage::{
        BootstrapInstallError, BootstrapRecoveryStreamError as Stream,
        LocalMaskedBootstrapBundlePackageSinkVerificationError as Verify,
        RocksSnapshotStateNodeSinkError as Sink,
    };
    let wrapped = |error: PeerBootstrapOpenError| io::Error::other(error);
    let installed = |error: ChainStoreError| {
        wrapped(PeerBootstrapOpenError::Install(
            PeerBootstrapInstallError::Chain(error),
        ))
    };
    let inserted = |error: Sink| {
        ChainStoreError::LocalPeerSnapshotVerification(Verify::Recovery(Stream::Direct(
            Direct::Snapshot(Payload::Insert(error)),
        )))
    };
    let room = crate::SnapshotRoomError {
        step: crate::SnapshotRoomStep::Check,
        needed: 2,
        free: 1,
        path: "data".into(),
    };

    assert!(keeps_the_download(&io::Error::from(
        io::ErrorKind::StorageFull
    )));
    assert!(keeps_the_download(&installed(
        ChainStoreError::SnapshotNodeSink(Sink::LocalReadFailure)
    )));
    assert!(keeps_the_download(&wrapped(PeerBootstrapOpenError::Chain(
        ChainStoreError::SnapshotNodeSink(Sink::LocalReadFailure)
    ))));
    assert!(keeps_the_download(&installed(inserted(Sink::Io(
        io::Error::from(io::ErrorKind::StorageFull)
    )))));
    assert!(keeps_the_download(&installed(
        ChainStoreError::SnapshotRecovery(BootstrapInstallError::RecoveryHistoryFloorOverflow)
    )));
    assert!(keeps_the_download(&installed(
        ChainStoreError::SnapshotRoom(room)
    )));
    assert!(keeps_the_download(&wrapped(
        PeerBootstrapOpenError::Download(PeerBootstrapError::Admission(
            BootstrapSegmentAdmissionError
        ))
    )));
    assert!(keeps_the_download(&wrapped(
        PeerBootstrapOpenError::Transport(io::Error::from(io::ErrorKind::StorageFull))
    )));

    assert!(!keeps_the_download(&installed(inserted(
        Sink::DuplicateNode
    ))));
    assert!(!keeps_the_download(&installed(
        ChainStoreError::SnapshotNodeSink(Sink::ClosureMismatch)
    )));
    assert!(!keeps_the_download(&wrapped(
        PeerBootstrapOpenError::NoNewerSnapshot
    )));
    assert!(!keeps_the_download(&wrapped(
        PeerBootstrapOpenError::Download(PeerBootstrapError::NoOffer)
    )));
    assert!(!keeps_the_download(&wrapped(
        PeerBootstrapOpenError::Transport(io::Error::other("the peers went away"))
    )));
    assert!(!keeps_the_download(&io::Error::other("no snapshot")));
}

#[test]
fn too_little_free_memory_is_told_apart_from_a_full_disk_and_from_missing_peers() {
    use tenrai_traidag_storage::{
        BootstrapBundlePackageError as Package, BootstrapMetadataAdmissionError as Memory,
    };
    let wrapped = |error: PeerBootstrapOpenError| io::Error::other(error);
    let download = |error: PeerBootstrapError| wrapped(PeerBootstrapOpenError::Download(error));

    assert!(memory_is_short(&wrapped(
        PeerBootstrapOpenError::Transport(io::Error::other(Memory::Busy))
    )));
    assert!(memory_is_short(&download(PeerBootstrapError::Package(
        Package::MetadataAdmission(Memory::Busy)
    ))));

    assert!(!memory_is_short(&io::Error::from(
        io::ErrorKind::StorageFull
    )));
    assert!(!memory_is_short(&wrapped(
        PeerBootstrapOpenError::Transport(io::Error::from(io::ErrorKind::StorageFull))
    )));
    assert!(!memory_is_short(&download(PeerBootstrapError::NoOffer)));
}
