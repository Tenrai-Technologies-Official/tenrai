use crate::StorageConfig;
use crate::chain::bootstrap::ChainStore;
use crate::chain::engine::CutEngine;
use crate::chain::engine::EngineLock;
use crate::chain::engine::tests::{directory, engine, manifest, mine_to, seats};
use crate::genesis::manifest::GenesisManifest;
use crate::p2p::host::{CommittedRoots, NodeHost};
use crate::p2p::swarm::trace;
use crate::p2p::swarm::{SwarmPeer, run_public_swarm};
pub(crate) use crate::p2p::swarm_socket_tests::open;
use crate::p2p::swarm_socket_tests::{
    Transport, config, copy_store, exclusive, identity, listen_addr, open_with_storage, pinned,
    runtime, try_open,
};
use libp2p::Multiaddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tenrai_traidag::FinalizedHead;

pub(crate) const CATCH_UP: Duration = Duration::from_secs(60);
pub(crate) const CUTS: usize = 24;
const LIVE_TAIL_CUTS: usize = 12;
const MAX_SYNC_CUT_BACKLOG: u64 = 8;

pub(crate) fn seed_with_work(path: &PathBuf) -> FinalizedHead {
    seed_with_work_to(path, CUTS)
}

pub(crate) fn seed_with_work_to(path: &PathBuf, cuts: usize) -> FinalizedHead {
    assert!(cuts >= 2, "the fixture needs a mined work successor");
    let mut node = engine(path);
    node.advance().unwrap();
    mine_to(&mut node, 2, [7; 40], 0);
    for _ in 1..cuts {
        node.advance().unwrap();
    }
    let head = node.chain().finalized_head().unwrap();
    drop(node);
    head
}

pub(crate) fn seeded_roots(path: &PathBuf) -> CommittedRoots {
    let node = open(path);
    node.finalized_roots().unwrap()
}

pub(crate) fn peer_entry(path: &PathBuf, listen: &Multiaddr) -> SwarmPeer {
    let identity = identity(path);
    SwarmPeer {
        peer_id: identity.peer_id,
        node_identity: identity.node_identity,
        addresses: vec![pinned(listen, identity.peer_id)],
    }
}

pub(crate) fn spawn_swarm(
    host: NodeHost,
    dir: PathBuf,
    listen: Multiaddr,
    bootstrap: Vec<SwarmPeer>,
    role: &'static str,
) -> tokio::task::JoinHandle<()> {
    let discover = !bootstrap.is_empty();
    tokio::spawn(async move {
        let _ = run_public_swarm(host, dir, config(vec![listen], bootstrap, role, discover)).await;
    })
}

pub(crate) async fn reach(host: &NodeHost, height: u64, budget: Duration) -> bool {
    tokio::time::timeout(budget, async {
        loop {
            if host.head().unwrap().height() >= height {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .is_ok()
}

async fn sees_trace(peer: libp2p::PeerId, needle: &str, budget: Duration) -> bool {
    tokio::time::timeout(budget, async {
        loop {
            if trace::tail(peer, 2_048)
                .iter()
                .any(|line| line.contains(needle))
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .is_ok()
}

/// A restarted node waits for the previous process to let go of the store.
pub(crate) async fn reopen(path: &PathBuf) -> NodeHost {
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        match try_open(path) {
            Ok(host) => return host,
            Err(error) if std::time::Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(100)).await;
                let _ = error;
            }
            Err(error) => panic!("the store never became available again: {error}"),
        }
    }
}

async fn reopen_pruned(path: &PathBuf) -> NodeHost {
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        match ChainStore::open_with_storage_mode(
            path,
            &manifest(),
            StorageConfig::pruned(1).unwrap(),
        ) {
            Ok(store) => {
                let engine = CutEngine::new(store, seats()).expect("the pruned engine reopens");
                return NodeHost::new(Arc::new(EngineLock::new(engine)));
            }
            Err(_) if std::time::Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(error) => panic!("the pruned store never reopened: {error}"),
        }
    }
}

pub(crate) fn retain_from(path: &PathBuf, floor: u64) {
    retain_from_with(path, &manifest(), floor);
}

/// The same for a chain of `manifest`.
pub(crate) fn retain_from_with(path: &PathBuf, manifest: &GenesisManifest, floor: u64) {
    let store =
        ChainStore::open_with_storage_mode(path, manifest, StorageConfig::pruned(1).unwrap())
            .expect("the pruned store opens");
    for height in 1..floor {
        assert!(store.store().forget_history_at(height).unwrap());
    }
    store
        .note_unservable_history(floor - 1)
        .expect("the missing prefix is recorded");
    assert_eq!(store.sync_history_anchor_floor().unwrap(), floor - 1);
    assert_eq!(store.storage_status().unwrap().body_history_floor, floor);
}

pub(crate) async fn stop(handle: tokio::task::JoinHandle<()>) {
    handle.abort();
    let _ = handle.await;
    tokio::time::sleep(Duration::from_millis(200)).await;
}

pub(crate) struct Resumed {
    pub(crate) head: FinalizedHead,
    pub(crate) roots: ([u8; 48], [u8; 48], [u8; 48]),
}

pub(crate) fn finished(host: &NodeHost) -> Resumed {
    Resumed {
        head: host.head().unwrap(),
        roots: host.finalized_roots().unwrap(),
    }
}

fn client_restarts(transport: Transport, label: &str, resume_at: u64) -> Resumed {
    let server_path = directory(&format!("{label}-server"));
    let client_path = directory(&format!("{label}-client"));
    let expected = seed_with_work(&server_path);
    let expected_roots = seeded_roots(&server_path);
    assert!(resume_at < expected.height(), "the restart must interrupt");
    let client_peer = identity(&client_path).peer_id;
    trace::reset();

    let runtime = runtime();
    let resumed = runtime.block_on(async {
        let server_listen = listen_addr(transport);
        let peer = peer_entry(&server_path, &server_listen);
        let server = spawn_swarm(
            open(&server_path),
            server_path.clone(),
            server_listen,
            Vec::new(),
            "bootstrap",
        );
        tokio::time::sleep(Duration::from_millis(300)).await;

        {
            let client = open(&client_path);
            let first = spawn_swarm(
                client.clone(),
                client_path.clone(),
                listen_addr(transport),
                vec![peer.clone()],
                "standard",
            );
            assert!(
                reach(&client, resume_at, CATCH_UP).await,
                "the client never reached the interruption point"
            );
            let at_restart = client.head().unwrap().height();
            stop(first).await;
            assert!(
                at_restart < expected.height(),
                "the client finished before it could be interrupted"
            );
        }

        let client = reopen(&client_path).await;
        let second = spawn_swarm(
            client.clone(),
            client_path.clone(),
            listen_addr(transport),
            vec![peer],
            "standard",
        );
        let reached = reach(&client, expected.height(), CATCH_UP).await;
        let resumed = finished(&client);
        stop(second).await;
        stop(server).await;
        assert!(
            reached,
            "the resumed client stalled at {} of {}
{}",
            resumed.head.height(),
            expected.height(),
            story(client_peer)
        );
        resumed
    });
    runtime.shutdown_timeout(Duration::from_secs(5));

    let reopened = ChainStore::open(&client_path, &manifest()).unwrap();
    assert_eq!(
        reopened.finalized_head().unwrap(),
        expected,
        "what survived the restart is what the server had"
    );
    drop(reopened);
    let _ = std::fs::remove_dir_all(&server_path);
    let _ = std::fs::remove_dir_all(&client_path);
    assert_eq!(resumed.head, expected);
    assert_eq!(resumed.roots, expected_roots);
    resumed
}

fn server_restarts(transport: Transport, label: &str, cut_off_at: u64) -> Resumed {
    let server_path = directory(&format!("{label}-server"));
    let client_path = directory(&format!("{label}-client"));
    let expected = seed_with_work(&server_path);
    let expected_roots = seeded_roots(&server_path);

    let runtime = runtime();
    let resumed = runtime.block_on(async {
        let server_listen = listen_addr(transport);
        let peer = peer_entry(&server_path, &server_listen);
        let first = spawn_swarm(
            open(&server_path),
            server_path.clone(),
            server_listen.clone(),
            Vec::new(),
            "bootstrap",
        );
        tokio::time::sleep(Duration::from_millis(300)).await;

        let client = open(&client_path);
        let client_swarm = spawn_swarm(
            client.clone(),
            client_path.clone(),
            listen_addr(transport),
            vec![peer],
            "standard",
        );
        assert!(
            reach(&client, cut_off_at, CATCH_UP).await,
            "the client never reached the cut-off point"
        );
        let at_cut_off = client.head().unwrap().height();
        stop(first).await;
        assert!(
            at_cut_off < expected.height(),
            "the client finished before the server went away"
        );

        let second = spawn_swarm(
            reopen(&server_path).await,
            server_path.clone(),
            server_listen,
            Vec::new(),
            "bootstrap",
        );
        let reached = reach(&client, expected.height(), CATCH_UP).await;
        let resumed = finished(&client);
        stop(client_swarm).await;
        stop(second).await;
        assert!(
            reached,
            "the client stalled at {} of {} after the server came back",
            resumed.head.height(),
            expected.height()
        );
        resumed
    });
    runtime.shutdown_timeout(Duration::from_secs(5));

    let _ = std::fs::remove_dir_all(&server_path);
    let _ = std::fs::remove_dir_all(&client_path);
    assert_eq!(resumed.head, expected);
    assert_eq!(resumed.roots, expected_roots);
    resumed
}

pub(crate) fn story(peer: libp2p::PeerId) -> String {
    let mut lines = trace::verdicts(peer);
    lines.push("...".to_string());
    lines.extend(trace::tail(peer, 20));
    lines.join(
        "
",
    )
}

#[test]
fn a_client_restarted_mid_catch_up_recovers_the_source_history() {
    let _guard = exclusive();
    for resume_at in [1, 5, 12] {
        client_restarts(
            Transport::Tcp,
            &format!("resync-tcp-{resume_at}"),
            resume_at,
        );
    }
}

#[test]
fn a_client_restarted_mid_catch_up_recovers_the_source_history_over_quic() {
    let _guard = exclusive();
    client_restarts(Transport::Quic, "resync-quic", 5);
}

#[test]
fn a_client_recovers_the_source_history_after_server_restart() {
    let _guard = exclusive();
    server_restarts(Transport::Tcp, "resync-server-tcp", 4);
}

#[test]
fn a_syncing_follower_converges_while_its_source_keeps_producing() {
    let _guard = exclusive();
    let server_path = directory("live-catchup-server");
    let client_path = directory("live-catchup-client");
    let seeded = seed_with_work(&server_path);
    let server_peer = identity(&server_path).peer_id;
    let client_peer = identity(&client_path).peer_id;
    trace::reset();

    let runtime = runtime();
    let outcome = runtime.block_on(async {
        let server_listen = listen_addr(Transport::Tcp);
        let peer = peer_entry(&server_path, &server_listen);
        let source = open(&server_path);
        let server = spawn_swarm(
            source.clone(),
            server_path.clone(),
            server_listen,
            Vec::new(),
            "bootstrap",
        );
        tokio::time::sleep(Duration::from_millis(300)).await;

        let client = open(&client_path);
        let client_swarm = spawn_swarm(
            client.clone(),
            client_path.clone(),
            listen_addr(Transport::Tcp),
            vec![peer],
            "standard",
        );
        let syncing = sees_trace(client_peer, "GetWorkSent", CATCH_UP).await;
        let before = client.head().unwrap();
        let source_before = source.head().unwrap();

        for _ in 0..LIVE_TAIL_CUTS {
            source.produce().expect("the live source advances");
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let expected = finished(&source);
        let reached = reach(&client, expected.head.height(), CATCH_UP).await;
        let follower = finished(&client);
        let pressure = client.metrics().pressure();
        stop(client_swarm).await;
        stop(server).await;
        (
            syncing,
            before,
            source_before,
            expected,
            reached,
            follower,
            pressure,
        )
    });
    runtime.shutdown_timeout(Duration::from_secs(5));

    let _ = std::fs::remove_dir_all(&server_path);
    let _ = std::fs::remove_dir_all(&client_path);
    assert!(outcome.0, "the client never started historical body sync");
    assert!(
        outcome.1.height() < outcome.2.height(),
        "the follower caught up before the live tail began: {} of {}\n{}",
        outcome.1.height(),
        outcome.2.height(),
        story(client_peer)
    );
    assert_eq!(
        outcome.3.head.height(),
        outcome.2.height() + LIVE_TAIL_CUTS as u64,
        "the source installed every live-tail cut after the follower began syncing"
    );
    assert!(
        outcome.4,
        "the follower stalled at {} of {}\n{}",
        outcome.5.head.height(),
        outcome.3.head.height(),
        story(client_peer)
    );
    assert_eq!(
        outcome.3.head.height(),
        seeded.height() + LIVE_TAIL_CUTS as u64
    );
    assert_eq!(outcome.5.head, outcome.3.head);
    assert_eq!(outcome.5.roots, outcome.3.roots);
    assert!(
        outcome.6.peak_pending_cuts > 0,
        "the live catch-up never exposed a historical sync backlog"
    );
    assert!(
        outcome.6.peak_pending_cuts <= MAX_SYNC_CUT_BACKLOG,
        "sync buffered {} cuts, above its bounded window of {MAX_SYNC_CUT_BACKLOG}",
        outcome.6.peak_pending_cuts
    );
    never_accused(&[server_peer, client_peer]);
}

#[test]
fn pruned_peer_restart_rebuilds_overlapping_window_and_live_tail() {
    const BASE_CUTS: usize = 8;
    const HISTORICAL_CUTS: usize = 24;
    const LIVE_TAIL: usize = 6;

    let _guard = exclusive();
    let base_path = directory("pruned-overlap-base");
    let source_path = directory("pruned-overlap-source");
    let client_path = directory("pruned-overlap-client");
    let base = seed_with_work_to(&base_path, BASE_CUTS);
    copy_store(&base_path, &source_path);
    copy_store(&base_path, &client_path);
    let floor = base.height() - 2;
    retain_from(&source_path, floor);
    retain_from(&client_path, floor);

    let source_peer = identity(&source_path).peer_id;
    let client_peer = identity(&client_path).peer_id;
    trace::reset();
    let runtime = runtime();
    let outcome = runtime.block_on(async {
        let source = open_with_storage(&source_path, StorageConfig::pruned(1).unwrap());
        for _ in 0..HISTORICAL_CUTS {
            source.produce().expect("the pruned source advances");
        }
        let source_listen = listen_addr(Transport::Tcp);
        let peer = peer_entry(&source_path, &source_listen);
        let server = spawn_swarm(
            source.clone(),
            source_path.clone(),
            source_listen,
            Vec::new(),
            "bootstrap",
        );
        tokio::time::sleep(Duration::from_millis(300)).await;

        let client = open_with_storage(&client_path, StorageConfig::pruned(1).unwrap());
        let first = spawn_swarm(
            client.clone(),
            client_path.clone(),
            listen_addr(Transport::Tcp),
            vec![peer.clone()],
            "standard",
        );
        let advertised_floor = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if client.network_status().peers.iter().any(|entry| {
                    entry.peer_id == source_peer.to_string()
                        && entry.authenticated
                        && entry.advertised_history_floor == Some(floor - 1)
                }) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .is_ok();
        stop(first).await;
        drop(client);

        let client = reopen_pruned(&client_path).await;
        let second = spawn_swarm(
            client.clone(),
            client_path.clone(),
            listen_addr(Transport::Tcp),
            vec![peer],
            "standard",
        );
        for _ in 0..LIVE_TAIL {
            source
                .produce()
                .expect("the pruned source produces the live tail");
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let expected = finished(&source);
        let reached = reach(&client, expected.head.height(), CATCH_UP).await;
        let follower = finished(&client);
        stop(second).await;
        stop(server).await;
        (advertised_floor, expected, reached, follower)
    });
    runtime.shutdown_timeout(Duration::from_secs(5));

    assert!(
        outcome.0,
        "the pruned source did not advertise its retained-history boundary"
    );
    assert!(
        outcome.2,
        "the restarted follower stalled at {} of {}\n{}",
        outcome.3.head.height(),
        outcome.1.head.height(),
        story(client_peer)
    );
    assert_eq!(outcome.3.head, outcome.1.head);
    assert_eq!(outcome.3.roots, outcome.1.roots);

    let reopened = ChainStore::open_with_storage_mode(
        &client_path,
        &manifest(),
        StorageConfig::pruned(1).unwrap(),
    )
    .unwrap();
    assert_eq!(reopened.finalized_head().unwrap(), outcome.1.head);
    assert_eq!(reopened.storage_status().unwrap().body_history_floor, floor);
    assert_eq!(reopened.sync_history_anchor_floor().unwrap(), floor - 1);
    drop(reopened);
    let _ = std::fs::remove_dir_all(&base_path);
    let _ = std::fs::remove_dir_all(&source_path);
    let _ = std::fs::remove_dir_all(&client_path);
}

fn three_followers_catch_up(transport: Transport, label: &str) {
    let server_path = directory(&format!("{label}-server"));
    let expected = seed_with_work(&server_path);
    let client_paths: Vec<PathBuf> = (0..3)
        .map(|index| directory(&format!("{label}-client{index}")))
        .collect();
    let client_peers: Vec<_> = client_paths
        .iter()
        .map(|path| identity(path).peer_id)
        .collect();
    trace::reset();

    let runtime = runtime();
    let outcome = runtime.block_on(async {
        let server_listen = listen_addr(transport);
        let peer = peer_entry(&server_path, &server_listen);
        let server = spawn_swarm(
            open(&server_path),
            server_path.clone(),
            server_listen,
            Vec::new(),
            "bootstrap",
        );
        tokio::time::sleep(Duration::from_millis(300)).await;

        let mut clients = Vec::new();
        let mut swarms = Vec::new();
        for path in &client_paths {
            let host = open(path);
            swarms.push(spawn_swarm(
                host.clone(),
                path.clone(),
                listen_addr(transport),
                vec![peer.clone()],
                "standard",
            ));
            clients.push(host);
        }

        let mut reached = Vec::new();
        for client in &clients {
            reached.push(reach(client, expected.height(), CATCH_UP).await);
        }
        let finished = clients.iter().map(finished).collect::<Vec<_>>();
        for swarm in swarms {
            stop(swarm).await;
        }
        stop(server).await;
        (reached, finished)
    });
    runtime.shutdown_timeout(Duration::from_secs(5));

    let _ = std::fs::remove_dir_all(&server_path);
    for path in &client_paths {
        let _ = std::fs::remove_dir_all(path);
    }
    for (index, reached) in outcome.0.iter().enumerate() {
        assert!(
            *reached,
            "follower{index} stalled at {} of {}\n{}",
            outcome.1[index].head.height(),
            expected.height(),
            story(client_peers[index])
        );
        assert_eq!(outcome.1[index].head, expected);
        assert_eq!(outcome.1[index].roots, outcome.1[0].roots);
    }
}

#[test]
fn three_followers_against_one_producer_all_catch_up_over_tcp() {
    let _guard = exclusive();
    three_followers_catch_up(Transport::Tcp, "fanin-tcp");
}

#[test]
fn three_followers_against_one_producer_all_catch_up_over_quic() {
    let _guard = exclusive();
    three_followers_catch_up(Transport::Quic, "fanin-quic");
}

pub(crate) fn never_accused(peers: &[libp2p::PeerId]) {
    for peer in peers {
        let accused = trace::verdicts(*peer)
            .into_iter()
            .filter(|line| line.contains("PeerQuarantined"))
            .collect::<Vec<_>>();
        assert!(
            accused.is_empty(),
            "an honest peer was quarantined:\n{}",
            accused.join("\n")
        );
    }
}

fn a_late_follower_joins(transport: Transport, label: &str) {
    let server_path = directory(&format!("{label}-server"));
    let expected = seed_with_work(&server_path);
    let client_paths: Vec<PathBuf> = (0..3)
        .map(|index| directory(&format!("{label}-client{index}")))
        .collect();
    let mut peers = vec![identity(&server_path).peer_id];
    peers.extend(client_paths.iter().map(|path| identity(path).peer_id));
    trace::reset();

    let runtime = runtime();
    let outcome = runtime.block_on(async {
        let server_listen = listen_addr(transport);
        let entry = peer_entry(&server_path, &server_listen);
        let server = spawn_swarm(
            open(&server_path),
            server_path.clone(),
            server_listen,
            Vec::new(),
            "bootstrap",
        );
        tokio::time::sleep(Duration::from_millis(300)).await;

        let mut clients = Vec::new();
        let mut swarms = Vec::new();
        for path in &client_paths[..2] {
            let host = open(path);
            swarms.push(spawn_swarm(
                host.clone(),
                path.clone(),
                listen_addr(transport),
                vec![entry.clone()],
                "standard",
            ));
            clients.push(host);
        }
        for client in &clients {
            assert!(
                reach(client, 3, CATCH_UP).await,
                "the first followers never got going"
            );
        }

        let late = open(&client_paths[2]);
        swarms.push(spawn_swarm(
            late.clone(),
            client_paths[2].clone(),
            listen_addr(transport),
            vec![entry],
            "standard",
        ));
        clients.push(late);

        let mut reached = Vec::new();
        for client in &clients {
            reached.push(reach(client, expected.height(), CATCH_UP).await);
        }
        let finished = clients.iter().map(finished).collect::<Vec<_>>();
        for swarm in swarms {
            stop(swarm).await;
        }
        stop(server).await;
        (reached, finished)
    });
    runtime.shutdown_timeout(Duration::from_secs(5));

    let _ = std::fs::remove_dir_all(&server_path);
    for path in &client_paths {
        let _ = std::fs::remove_dir_all(path);
    }
    never_accused(&peers);
    for (index, reached) in outcome.0.iter().enumerate() {
        assert!(
            *reached,
            "follower{index} stalled at {} of {}",
            outcome.1[index].head.height(),
            expected.height()
        );
        assert_eq!(outcome.1[index].head, expected);
    }
}

#[test]
fn a_follower_that_arrives_at_a_busy_producer_still_catches_up() {
    let _guard = exclusive();
    a_late_follower_joins(Transport::Tcp, "late-tcp");
    a_late_follower_joins(Transport::Quic, "late-quic");
}

#[test]
#[ignore = "load race test; run with --ignored --test-threads=1"]
fn a_late_follower_survives_repetition() {
    let _guard = exclusive();
    for round in 0..50 {
        a_late_follower_joins(Transport::Tcp, &format!("late-stress-{round}"));
    }
}
