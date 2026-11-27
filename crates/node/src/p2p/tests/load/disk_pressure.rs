use crate::chain::engine::EngineLock;
use crate::{
    DiskPressure, DiskPressureConfig, DiskPressureMode, DiskPressureMonitor, StorageCapability,
    chain::{
        bootstrap::ChainStore,
        engine::{
            CutEngine,
            tests::{directory, manifest, seats},
        },
    },
    identity::mldsa::load_or_create_mldsa_identity,
    p2p::{
        host::NodeHost,
        identity::load_or_create_host_key,
        metrics::MessageClass,
        resync_tests::{
            CATCH_UP, never_accused, peer_entry, reach, seed_with_work, spawn_swarm, stop,
        },
        staged_tail_client::{StagedTailClient, StagedTailError, TailHello},
        swarm::trace,
        swarm_socket_tests::{Transport, exclusive, identity, listen_addr, open, runtime},
    },
};
use libp2p::PeerId;
use std::{
    sync::{Arc, mpsc},
    time::Duration,
};

const DEFER_TIMEOUT: Duration = Duration::from_secs(20);

async fn wait_for_queued_cut_deferral(node: &NodeHost, local_peer: PeerId) -> bool {
    tokio::time::timeout(DEFER_TIMEOUT, async {
        loop {
            let queued = trace::tail(local_peer, 128)
                .iter()
                .any(|entry| entry.contains("CutsReceived"));
            if queued && node.metrics().deferred(MessageClass::CutAnnounce) > 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .is_ok()
}

async fn wait_for_tail_hello(
    client: &StagedTailClient,
    peer: PeerId,
) -> Result<TailHello, StagedTailError> {
    tokio::time::timeout(DEFER_TIMEOUT, async {
        loop {
            match client.hello(peer).await {
                Ok(hello) => return Ok(hello),
                Err(
                    StagedTailError::Busy
                    | StagedTailError::Unavailable
                    | StagedTailError::Rejected,
                ) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(error) => return Err(error),
            }
        }
    })
    .await
    .unwrap_or(Err(StagedTailError::Unavailable))
}

#[test]
fn disk_pressure_defers_certified_sync_without_accusing_the_peer() {
    let _guard = exclusive();
    let server_path = directory("disk-pressure-server");
    let client_path = directory("disk-pressure-client");
    let expected = seed_with_work(&server_path);
    let server_peer = identity(&server_path).peer_id;
    let client_peer = identity(&client_path).peer_id;
    let monitor = DiskPressureMonitor::new(
        &client_path,
        DiskPressureConfig::new(
            DiskPressureMode::Enforce,
            10,
            20,
            30,
            Duration::from_secs(1),
        )
        .expect("valid disk-pressure thresholds"),
    );
    assert_eq!(monitor.observe_probe_result(Ok(1)), DiskPressure::Hard);
    trace::reset();

    let runtime = runtime();
    let outcome = runtime.block_on(async {
        let server_listen = listen_addr(Transport::Tcp);
        let server = spawn_swarm(
            open(&server_path),
            server_path.clone(),
            server_listen.clone(),
            Vec::new(),
            "bootstrap",
        );
        tokio::time::sleep(Duration::from_millis(300)).await;

        let store = ChainStore::open(&client_path, &manifest()).expect("client store opens");
        let engine = CutEngine::new(store, seats()).expect("client engine starts");
        let client =
            NodeHost::with_disk_pressure(Arc::new(EngineLock::new(engine)), monitor.clone());
        let client_swarm = spawn_swarm(
            client.clone(),
            client_path.clone(),
            listen_addr(Transport::Tcp),
            vec![peer_entry(&server_path, &server_listen)],
            "standard",
        );

        let deferred = wait_for_queued_cut_deferral(&client, client_peer).await;
        let frozen = client.head().expect("client head remains readable");
        assert_eq!(
            frozen.height(),
            0,
            "a deferred cut must not change the head"
        );
        assert!(
            !trace::tail(client_peer, 128)
                .iter()
                .any(|entry| entry.contains("CutApplied")),
            "a queued cut was applied while durable commits were paused"
        );

        assert_eq!(monitor.observe_probe_result(Ok(31)), DiskPressure::Healthy);
        let caught_up = reach(&client, expected.height(), CATCH_UP).await;
        let head = client.head().expect("client head remains readable");

        stop(client_swarm).await;
        stop(server).await;
        (deferred, caught_up, head)
    });
    runtime.shutdown_timeout(Duration::from_secs(5));

    let _ = std::fs::remove_dir_all(&server_path);
    let _ = std::fs::remove_dir_all(&client_path);
    assert!(outcome.0, "the client never deferred a certified cut");
    assert!(
        outcome.1,
        "the client did not resume after storage recovered; stopped at {} of {}",
        outcome.2.height(),
        expected.height()
    );
    assert_eq!(outcome.2, expected, "replayed state must match the source");
    never_accused(&[server_peer, client_peer]);
}

/// Serving only reads, so a node short of disk still answers peers that catch up from it.
#[test]
fn disk_pressure_keeps_serving_authenticated_history() {
    let _guard = exclusive();
    let server_path = directory("disk-pressure-serve-server");
    let client_path = directory("disk-pressure-serve-client");
    let expected = seed_with_work(&server_path);
    let monitor = DiskPressureMonitor::new(
        &server_path,
        DiskPressureConfig::new(
            DiskPressureMode::Enforce,
            10,
            20,
            30,
            Duration::from_secs(1),
        )
        .expect("valid disk-pressure thresholds"),
    );
    assert_eq!(monitor.observe_probe_result(Ok(1)), DiskPressure::Hard);
    trace::reset();

    let runtime = runtime();
    let outcome = runtime.block_on(async {
        let server_listen = listen_addr(Transport::Tcp);
        let server = NodeHost::with_disk_pressure(open(&server_path).shared_engine(), monitor);
        let server_peer = identity(&server_path).peer_id;
        let chain_id = server.chain_id().expect("server chain ID");
        let rules = server.rules().expect("server rules");
        let previous = server
            .cuts_from(expected.height() - 1, 1)
            .expect("previous cut is retained")
            .into_iter()
            .next()
            .expect("previous cut exists")
            .candidate
            .id();
        let server_swarm = spawn_swarm(
            server.clone(),
            server_path.clone(),
            server_listen.clone(),
            Vec::new(),
            "bootstrap",
        );
        tokio::time::sleep(Duration::from_millis(300)).await;

        let client = StagedTailClient::spawn(
            chain_id,
            server
                .chain_store()
                .expect("server chain store")
                .genesis()
                .genesis_id(),
            rules,
            TailHello::new(
                chain_id,
                expected.height() - 1,
                previous,
                0,
                StorageCapability::default(),
                server.rules_announcement(),
            ),
            load_or_create_host_key(&client_path).expect("client transport key"),
            load_or_create_mldsa_identity(&client_path).expect("client node identity"),
            vec![peer_entry(&server_path, &server_listen)],
        )
        .expect("staged client starts");

        let hello = wait_for_tail_hello(&client, server_peer).await;
        let cuts = client
            .cuts(server_peer, expected.height(), previous, 1)
            .await;
        let work = client
            .work(server_peer, vec![tenrai_primitives::Hash384([1; 48])])
            .await;
        let metrics = server.metrics();
        let trace = trace::tail(server_peer, 64);
        stop(server_swarm).await;
        (
            hello,
            cuts,
            work,
            metrics.rejected_busy(MessageClass::CutRange),
            metrics.rejected_busy(MessageClass::WorkBody),
            trace,
        )
    });
    runtime.shutdown_timeout(Duration::from_secs(5));

    let _ = std::fs::remove_dir_all(&server_path);
    let _ = std::fs::remove_dir_all(&client_path);
    assert!(
        outcome.0.is_ok(),
        "node authentication and hello must stay available: {:?}; server trace: {:?}",
        outcome.0,
        outcome.5
    );
    assert!(
        matches!(&outcome.1, Ok(cuts) if cuts.len() == 1),
        "cut request result: {:?}; server trace: {:?}",
        outcome.1.as_ref().map(Vec::len),
        outcome.5
    );
    assert!(
        !matches!(outcome.2, Err(StagedTailError::Busy)),
        "work request result: {:?}; server trace: {:?}",
        outcome.2.as_ref().map(Vec::len),
        outcome.5
    );
    assert_eq!(
        (outcome.3, outcome.4),
        (0, 0),
        "nothing was refused as busy"
    );
}

/// Serving history reads the store and never takes the engine lock finality writes under.
#[test]
fn historical_sync_does_not_wait_behind_a_finality_writer() {
    let _guard = exclusive();
    let server_path = directory("history-serve-engine-lock-server");
    let client_path = directory("history-serve-engine-lock-client");
    let expected = seed_with_work(&server_path);
    trace::reset();

    let runtime = runtime();
    let outcome = runtime.block_on(async {
        let server_listen = listen_addr(Transport::Tcp);
        let server = open(&server_path);
        let server_peer = identity(&server_path).peer_id;
        let chain_id = server.chain_id().expect("server chain ID");
        let rules = server.rules().expect("server rules");
        let previous = server
            .cuts_from(expected.height() - 1, 1)
            .expect("previous cut is retained")
            .into_iter()
            .next()
            .expect("previous cut exists")
            .candidate
            .id();
        let server_swarm = spawn_swarm(
            server.clone(),
            server_path.clone(),
            server_listen.clone(),
            Vec::new(),
            "bootstrap",
        );
        tokio::time::sleep(Duration::from_millis(300)).await;

        let client = StagedTailClient::spawn(
            chain_id,
            server
                .chain_store()
                .expect("server chain store")
                .genesis()
                .genesis_id(),
            rules,
            TailHello::new(
                chain_id,
                expected.height() - 1,
                previous,
                0,
                StorageCapability::default(),
                server.rules_announcement(),
            ),
            load_or_create_host_key(&client_path).expect("client transport key"),
            load_or_create_mldsa_identity(&client_path).expect("client node identity"),
            vec![peer_entry(&server_path, &server_listen)],
        )
        .expect("staged client starts");
        let hello = wait_for_tail_hello(&client, server_peer).await;
        assert!(hello.is_ok(), "the tail hello failed: {hello:?}");

        let engine = server.shared_engine();
        let (locked, wait_for_lock) = mpsc::sync_channel(1);
        let (release, wait_for_release) = mpsc::sync_channel(1);
        let holder = std::thread::spawn(move || {
            let _writer = engine.write().expect("engine writer lock");
            locked.send(()).expect("lock state reaches test");
            let _ = wait_for_release.recv();
        });
        wait_for_lock
            .recv_timeout(Duration::from_secs(5))
            .expect("writer lock is held");

        let during = tokio::time::timeout(
            Duration::from_secs(5),
            client.cuts(server_peer, expected.height(), previous, 1),
        )
        .await;
        release.send(()).expect("writer lock is released");
        holder.join().expect("writer thread exits");
        let after = client
            .cuts(server_peer, expected.height(), previous, 1)
            .await;
        stop(server_swarm).await;
        (during, after)
    });
    runtime.shutdown_timeout(Duration::from_secs(5));

    let _ = std::fs::remove_dir_all(&server_path);
    let _ = std::fs::remove_dir_all(&client_path);
    assert!(
        matches!(&outcome.0, Ok(Ok(cuts)) if cuts.len() == 1),
        "the range was not served while finality held the engine: {:?}",
        outcome
            .0
            .as_ref()
            .map(|served| served.as_ref().map(Vec::len))
    );
    assert_eq!(
        outcome
            .1
            .expect("range is served after the writer releases")
            .len(),
        1
    );
}
