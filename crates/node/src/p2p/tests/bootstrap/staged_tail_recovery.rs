use super::*;

#[test]
fn a_pruned_validator_recovers_its_signed_head_from_a_full_peer() {
    use crate::{
        StorageConfig, StorageMode,
        chain::{
            bootstrap::ChainStore,
            engine::{
                CutEngine, EngineLock,
                tests::{directory, engine, manifest, seats},
            },
            snapshot_fixture::stage_snapshot,
        },
        identity::mldsa::load_or_create_mldsa_identity,
        p2p::{
            identity::load_or_create_host_key,
            resync_tests::{peer_entry, spawn_swarm, stop},
            saturated::copy_tree,
            staged_tail_client::TailHello,
            swarm_socket_tests::{Transport, exclusive, listen_addr, runtime},
        },
    };
    use std::sync::Arc;

    let _guard = exclusive();
    let root = directory("validator-signed-recovery");
    let snapshot_path = root.join("snapshot-source");
    let target_path = root.join("pruned-validator");
    let full_path = root.join("full-source");
    let storage = StorageConfig {
        mode: StorageMode::Pruned,
        ..StorageConfig::default()
    };
    let manifest = manifest();
    let (rules, genesis) = manifest.build().unwrap();
    let key = seats()[0].seed.public_key();

    let mut snapshot = engine(&snapshot_path);
    for _ in 0..4 {
        snapshot.advance().unwrap();
    }
    drop(snapshot);
    copy_tree(&snapshot_path, &target_path);

    let target = ChainStore::open_with_storage_mode(&target_path, &manifest, storage).unwrap();
    let mut signer = CutEngine::new(target, seats()).unwrap();
    for _ in 0..5 {
        signer.advance().unwrap();
    }
    let head = signer.chain().finalized_head().unwrap();
    let predecessor = signer.chain().database_path().to_path_buf();
    assert!(
        signer
            .chain()
            .store()
            .has_validator_signer_continuity(key.as_bytes())
            .unwrap()
    );
    drop(signer);
    copy_tree(&target_path, &full_path);

    let snapshot = CutEngine::new(
        ChainStore::open(&snapshot_path, &manifest).unwrap(),
        Vec::new(),
    )
    .unwrap();
    let staged = stage_snapshot(
        &snapshot,
        genesis.clone(),
        &target_path,
        &root.join("package"),
        storage,
        |continuation| continuation,
    )
    .unwrap();
    let (chain, mut activation) = staged.into_parts();
    assert_eq!(chain.finalized_head().unwrap().height(), 4);
    assert_eq!(
        activation.target().unwrap(),
        RecoveryTarget::from_head(head)
    );
    assert!(predecessor.is_dir());
    let staged_host = NodeHost::new(Arc::new(EngineLock::new(
        CutEngine::new(chain.clone(), Vec::new()).unwrap(),
    )));
    let full = ChainStore::open_with_storage_mode(&full_path, &manifest, StorageConfig::default())
        .unwrap();
    let full_host = NodeHost::new(Arc::new(EngineLock::new(
        CutEngine::new(full, Vec::new()).unwrap(),
    )));
    let expected_roots = full_host.finalized_roots().unwrap();
    assert_eq!(full_host.head().unwrap(), head);

    let runtime = runtime();
    runtime.block_on(async {
        let listen = listen_addr(Transport::Tcp);
        let peer = peer_entry(&full_path, &listen);
        let swarm = spawn_swarm(full_host, full_path, listen, Vec::new(), "bootstrap");
        let from = staged_host.head().unwrap();
        let id = peer.peer_id;
        let chain_id = staged_host.chain_id().unwrap();
        let client = StagedTailClient::spawn(
            chain_id,
            genesis.descriptor().genesis_id(),
            rules,
            TailHello::new(
                chain_id,
                from.height(),
                from.cut_id(),
                staged_host.sync_history_anchor_floor().unwrap(),
                staged_host.storage_capability(),
                staged_host.rules_announcement(),
            ),
            load_or_create_host_key(&target_path).unwrap(),
            load_or_create_mldsa_identity(&target_path).unwrap(),
            vec![peer],
        )
        .unwrap();
        let recovered = time::timeout(
            Duration::from_secs(30),
            recover_staged_tail(&client, &[id], &staged_host, &mut activation),
        )
        .await;
        drop(client);
        stop(swarm).await;
        assert_eq!(recovered.unwrap().unwrap(), RecoveryTarget::from_head(head));
    });
    assert_eq!(staged_host.finalized_roots().unwrap(), expected_roots);
    assert!(predecessor.is_dir());
    activation.activate_for_chain(&chain).unwrap();
    assert!(
        chain
            .store()
            .has_validator_signer_continuity(key.as_bytes())
            .unwrap()
    );
    let selected = chain.database_path().to_path_buf();
    assert_ne!(selected, predecessor);
    drop((chain, staged_host, activation, snapshot));
    runtime.shutdown_timeout(Duration::from_secs(5));

    let reopened = ChainStore::open_with_storage_mode(&target_path, &manifest, storage).unwrap();
    assert_eq!(reopened.finalized_head().unwrap(), head);
    assert_eq!(reopened.database_path(), selected);
    assert!(
        reopened
            .store()
            .has_validator_signer_continuity(key.as_bytes())
            .unwrap()
    );
    drop(reopened);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn work_response_must_cover_every_requested_id() {
    let requested = [Hash384([1; 48]), Hash384([2; 48])];
    assert!(!work_covers(&requested, &[]));
}

#[test]
fn untrusted_hello_height_only_sets_a_bounded_prefix_request() {
    assert_eq!(prefix_request_maximum(8, u64::MAX), Some(MAX_CUTS));
    assert_eq!(prefix_request_maximum(8, 8), None);
    assert_eq!(prefix_request_maximum(9, 8), None);
}

#[test]
fn duplicate_pins_are_rejected_before_recovery() {
    let peer = PeerId::random();
    assert!(matches!(
        require_ordered_peers(&[peer, peer]),
        Err(StagedTailRecoveryError::DuplicatePeer)
    ));
}

#[test]
fn busy_peers_are_retryable_but_rejections_are_not() {
    let peer = PeerId::random();
    let mut unusable = HashSet::new();
    assert!(matches!(
        classify_request_failure("work", StagedTailError::Busy, &peer, &mut unusable),
        RequestFailure::Busy
    ));
    assert!(!unusable.contains(&peer));
    assert!(matches!(
        classify_request_failure("work", StagedTailError::Rejected, &peer, &mut unusable),
        RequestFailure::Skip
    ));
    assert!(unusable.contains(&peer));
}

#[test]
fn busy_retries_have_a_finite_backoff() {
    assert_eq!(busy_retry_delay(0), Some(Duration::from_secs(1)));
    assert_eq!(busy_retry_delay(1), Some(Duration::from_secs(2)));
    assert_eq!(busy_retry_delay(2), Some(Duration::from_secs(4)));
    assert_eq!(busy_retry_delay(3), None);
}

#[test]
fn exhausted_busy_retries_stay_distinct_from_no_bridge_peer() {
    let peer = PeerId::random();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("test runtime starts");
    let mut retry = BusyPeerRetry {
        candidates: vec![peer],
        round: BUSY_RETRY_DELAYS.len(),
    };
    assert!(matches!(
        runtime.block_on(retry.retry(vec![peer], Vec::new())),
        BusyRetryOutcome::StillBusy
    ));
}

#[test]
fn an_unreachable_peer_is_asked_again_and_not_left_out() {
    let peer = PeerId::random();
    let mut unusable = HashSet::new();
    assert!(matches!(
        classify_request_failure("cuts", StagedTailError::Unavailable, &peer, &mut unusable),
        RequestFailure::Unavailable
    ));
    assert!(!unusable.contains(&peer));
}

#[test]
fn peers_still_unreachable_after_the_last_wait_end_as_unavailable() {
    let (gone, busy) = (PeerId::random(), PeerId::random());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("test runtime starts");
    let mut retry = BusyPeerRetry {
        candidates: vec![gone, busy],
        round: BUSY_RETRY_DELAYS.len(),
    };
    assert!(matches!(
        runtime.block_on(retry.retry(Vec::new(), vec![gone])),
        BusyRetryOutcome::StillUnavailable
    ));
    assert!(matches!(
        runtime.block_on(retry.retry(vec![busy], vec![gone])),
        BusyRetryOutcome::StillBusy
    ));
    assert!(StagedTailRecoveryError::Unavailable.is_transient());
    assert!(!StagedTailRecoveryError::NoBridgePeer.is_transient());
    assert!(!StagedTailRecoveryError::TargetMismatch.is_transient());
}
