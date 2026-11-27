//! Every kind of node syncs from every kind of node that holds the history it needs: from genesis,
//! from behind, across a restart and while the source keeps producing.

use crate::chain::bootstrap::ChainStore;
use crate::chain::engine::CutEngine;
use crate::chain::engine::EngineLock;
use crate::chain::engine::tests::{directory, manifest, mine_to, prepare_signer, seats};
use crate::chain::private_tests::{
    ACTIVATION, STATEMENT_ACCOUNTS, private_manifest, proven_enter, proven_exit, proven_transfer,
    registration,
};
use crate::genesis::manifest::GenesisManifest;
use crate::p2p::host::NodeHost;
use crate::p2p::resync_tests::{
    CATCH_UP, finished, peer_entry, reach, retain_from_with, seed_with_work_to, stop, story,
};
use crate::p2p::swarm::{SwarmPeer, run_public_swarm, trace};
use crate::p2p::swarm_socket_tests::{
    Transport, config, copy_store, exclusive, identity, listen_addr, runtime,
};
use crate::{StorageConfig, StorageMode};
use libp2p::{Multiaddr, PeerId};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Where a node that fell behind stopped.
const BEHIND_AT: usize = 12;
/// What the sources hold before a run starts.
const SOURCE_CUTS: usize = 24;
/// Bodies below this height are gone from a pruned source.
const PRUNED_FLOOR: u64 = 8;
const LIVE_TAIL: usize = 6;
/// A restarted node never stands still as long as anti-entropy (15 s) or a lost QUIC connection
/// (30 s) would leave it. How long the whole rest takes depends on how busy the machine is, a
/// wait on one of those timers does not.
const RESTART_STALL: Duration = Duration::from_secs(8);
/// How long a node without a source for its missing history is watched.
const NO_SOURCE_WATCH: Duration = Duration::from_secs(8);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Kind {
    Validator,
    Full,
    Archive,
    Pruned,
}

const KINDS: [Kind; 4] = [Kind::Validator, Kind::Full, Kind::Archive, Kind::Pruned];

impl Kind {
    fn storage(self) -> StorageConfig {
        match self {
            Self::Validator | Self::Full => StorageConfig::default(),
            Self::Archive => StorageConfig {
                mode: StorageMode::Archive,
                ..StorageConfig::default()
            },
            Self::Pruned => StorageConfig::pruned(1).unwrap(),
        }
    }
}

/// One chain for every run: `behind` stops at `BEHIND_AT`, `ahead` goes on to `SOURCE_CUTS`.
struct Chains {
    behind: PathBuf,
    ahead: PathBuf,
    manifest: GenesisManifest,
    /// The chain runs private transfers: accounts register below `BEHIND_AT`, above it and in
    /// the live tail, and every node ends with the same private rows.
    private: bool,
    /// A proven EXIT the source runs in the live tail, when the chain carries statements: an
    /// ENTER below `BEHIND_AT` and a transfer above it come before.
    tail_exit: Option<Vec<u8>>,
}

impl Chains {
    fn new(label: &str) -> Self {
        let behind = directory(&format!("{label}-behind"));
        let ahead = directory(&format!("{label}-ahead"));
        seed_with_work_to(&behind, BEHIND_AT);
        copy_store(&behind, &ahead);
        let host = open_as(&ahead, &manifest(), StorageConfig::default());
        for _ in BEHIND_AT..SOURCE_CUTS {
            host.produce().expect("the seed chain advances");
        }
        drop(host);
        Self {
            behind,
            ahead,
            manifest: manifest(),
            private: false,
            tail_exit: None,
        }
    }

    fn private(label: &str) -> Self {
        Self::private_with(label, false)
    }

    /// With real statements: proven by the production prover, so the tests that use it are ignored
    /// by default.
    fn private_with_statements(label: &str) -> Self {
        Self::private_with(label, true)
    }

    fn private_with(label: &str, statements: bool) -> Self {
        let behind = directory(&format!("{label}-behind"));
        let ahead = directory(&format!("{label}-ahead"));
        let manifest = private_manifest();
        tenrai_auth::remember_verified_signatures(
            tenrai_primitives::params::node::VERIFIED_SIGNATURE_ENTRIES,
        )
        .unwrap();
        let chain = ChainStore::open(&behind, &manifest).expect("the seed store opens");
        let mut seed = CutEngine::new(chain, seats()).expect("the seed engine opens");
        prepare_signer(&seed);
        seed.advance().unwrap();
        mine_to(&mut seed, 2, [7; 40], 0);
        while seed.chain().finalized_head().unwrap().height() < BEHIND_AT as u64 {
            let next = seed.chain().finalized_head().unwrap().height() + 1;
            if next > ACTIVATION && next % 4 == 1 {
                let (_, signed) = registration(&seed, [next as u8; 32]);
                seed.admit_private_registration(&signed).unwrap();
            }
            if statements && next == ACTIVATION + 2 {
                for entropy in STATEMENT_ACCOUNTS {
                    let (_, signed) = registration(&seed, entropy);
                    seed.admit_private_registration(&signed).unwrap();
                }
            }
            if statements && next == BEHIND_AT as u64 - 3 {
                seed.admit_private_enter(&proven_enter(&seed)).unwrap();
            }
            seed.advance().unwrap();
        }
        drop(seed);
        copy_store(&behind, &ahead);
        let host = open_as(&ahead, &manifest, StorageConfig::default());
        for height in BEHIND_AT + 1..=SOURCE_CUTS {
            if height % 4 == 1 {
                register_next(&host, height as u8);
            }
            if statements && height == BEHIND_AT + 4 {
                let engine = host.shared_engine();
                let engine = engine.read().unwrap();
                engine
                    .admit_private_transfer(&proven_transfer(&engine))
                    .unwrap();
            }
            host.produce().expect("the seed chain advances");
        }
        let tail_exit = statements.then(|| {
            let engine = host.shared_engine();
            let engine = engine.read().unwrap();
            assert_eq!(
                engine.private_nullifiers_from(0, 64).unwrap().len(),
                2,
                "the transfer ran"
            );
            proven_exit(&engine)
        });
        drop(host);
        Self {
            behind,
            ahead,
            manifest,
            private: true,
            tail_exit,
        }
    }
}

impl Drop for Chains {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.behind);
        let _ = std::fs::remove_dir_all(&self.ahead);
    }
}

/// Has the next cut of `host` register an account.
fn register_next(host: &NodeHost, marker: u8) {
    let engine = host.shared_engine();
    let engine = engine.read().unwrap();
    let (_, signed) = registration(&engine, [marker; 32]);
    engine.admit_private_registration(&signed).unwrap();
}

/// The private rows a node holds: records, notes and the nullifiers with their heights.
type PrivateRows = (
    Vec<tenrai_traidag_storage::Tsp2RecordRowRecord>,
    Vec<tenrai_traidag_storage::Tsp2NoteRowRecord>,
    Vec<(u64, tenrai_traidag::tsp2::Tsp2NoteNullifier)>,
);

fn private_rows(host: &NodeHost) -> PrivateRows {
    let engine = host.shared_engine();
    let engine = engine.read().unwrap();
    let nullifiers = engine.private_nullifiers_from(0, 64).unwrap();
    (
        engine.private_records_from(0, 64).unwrap(),
        engine.private_notes_from(0, 64).unwrap(),
        nullifiers
            .into_iter()
            .map(|row| (row.height, row.nullifier))
            .collect(),
    )
}

fn open_as(path: &Path, manifest: &GenesisManifest, storage: StorageConfig) -> NodeHost {
    let store = ChainStore::open_with_storage_mode(path, manifest, storage)
        .expect("the store opens in its storage mode");
    let engine = CutEngine::new(store, seats()).expect("the engine opens");
    NodeHost::new(Arc::new(EngineLock::new(engine)))
}

/// A restarted node waits for the previous process to let go of its store.
async fn reopen_as(path: &Path, manifest: &GenesisManifest, storage: StorageConfig) -> NodeHost {
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        match ChainStore::open_with_storage_mode(path, manifest, storage) {
            Ok(store) => {
                let engine = CutEngine::new(store, seats()).expect("the engine reopens");
                return NodeHost::new(Arc::new(EngineLock::new(engine)));
            }
            Err(_) if std::time::Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(error) => panic!("the store never reopened: {error}"),
        }
    }
}

/// A source copy of the seed chain in the source's storage mode.
fn source_store(chains: &Chains, label: &str, kind: Kind) -> PathBuf {
    let path = directory(label);
    copy_store(&chains.ahead, &path);
    if kind == Kind::Pruned {
        retain_from_with(&path, &chains.manifest, PRUNED_FLOOR);
    }
    path
}

fn spawn(
    host: NodeHost,
    dir: PathBuf,
    listen: Multiaddr,
    peers: Vec<SwarmPeer>,
    kind: Kind,
) -> tokio::task::JoinHandle<()> {
    let discover = !peers.is_empty();
    let mut config = config(vec![listen], peers, "standard", discover);
    config.validator = kind == Kind::Validator;
    tokio::spawn(async move {
        let _ = run_public_swarm(host, dir, config).await;
    })
}

/// The last connection and sync events of both sides, without the periodic ticks.
fn events(source: PeerId, client: PeerId) -> String {
    [("source", source), ("client", client)]
        .into_iter()
        .map(|(side, peer)| {
            let lines = trace::tail(peer, 4_096)
                .into_iter()
                .filter(|line| !line.contains(" Tick "))
                .collect::<Vec<_>>();
            let start = lines.len().saturating_sub(60);
            format!("--- {side}\n{}", lines[start..].join("\n"))
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Watches a node's head until `done` is set and returns the longest stretch it did not move.
async fn longest_stall(host: NodeHost, done: Arc<AtomicBool>) -> Duration {
    let mut last = (host.head().unwrap().height(), Instant::now());
    let mut longest = Duration::ZERO;
    while !done.load(Ordering::Relaxed) {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let height = host.head().unwrap().height();
        if height != last.0 {
            let now = Instant::now();
            longest = longest.max(now - last.1);
            last = (height, now);
        }
    }
    longest
}

fn quarantined(peers: &[PeerId]) -> Vec<String> {
    peers
        .iter()
        .flat_map(|peer| trace::verdicts(*peer))
        .filter(|line| line.contains("PeerQuarantined"))
        .collect()
}

/// A client from genesis or from `BEHIND_AT` syncs, restarts once halfway and follows a live tail
/// the source produces meanwhile.
fn catch_up(
    chains: &Chains,
    source_kind: Kind,
    client_kind: Kind,
    from_behind: bool,
    transport: Transport,
) -> Result<(), String> {
    let case = format!(
        "{source_kind:?} -> {client_kind:?} {}",
        if from_behind {
            "from behind"
        } else {
            "from genesis"
        }
    );
    let label = format!(
        "matrix-{source_kind:?}-{client_kind:?}-{}",
        u8::from(from_behind)
    )
    .to_lowercase();
    let source_path = source_store(chains, &format!("{label}-source"), source_kind);
    let client_path = directory(&format!("{label}-client"));
    if from_behind {
        copy_store(&chains.behind, &client_path);
    }
    let source_peer = identity(&source_path).peer_id;
    let client_peer = identity(&client_path).peer_id;
    trace::reset();

    let runtime = runtime();
    let outcome = runtime.block_on(async {
        // Give the standard node an explicit dial source.
        let client_listen = listen_addr(transport);
        let client_entry = peer_entry(&client_path, &client_listen);
        let source = open_as(&source_path, &chains.manifest, source_kind.storage());
        let source_listen = listen_addr(transport);
        let entry = peer_entry(&source_path, &source_listen);
        let server = spawn(
            source.clone(),
            source_path.clone(),
            source_listen,
            vec![client_entry],
            source_kind,
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            !server.is_finished(),
            "the {source_kind:?} source swarm stopped"
        );

        let client = open_as(&client_path, &chains.manifest, client_kind.storage());
        let start = client.head().unwrap().height();
        let first = spawn(
            client.clone(),
            client_path.clone(),
            client_listen,
            vec![entry.clone()],
            client_kind,
        );
        let halfway = start + (SOURCE_CUTS as u64 - start) / 2;
        let began = Instant::now();
        let got_going = reach(&client, halfway, CATCH_UP).await;
        let first_leg = began.elapsed();
        stop(first).await;
        drop(client);

        let client = reopen_as(&client_path, &chains.manifest, client_kind.storage()).await;
        let done = Arc::new(AtomicBool::new(false));
        let stalls = tokio::spawn(longest_stall(client.clone(), done.clone()));
        let second = spawn(
            client.clone(),
            client_path.clone(),
            listen_addr(transport),
            vec![entry],
            client_kind,
        );
        for tail in 0..LIVE_TAIL {
            if chains.private && tail == 1 {
                register_next(&source, 0xa1);
            }
            if let Some(exit) = chains.tail_exit.as_ref().filter(|_| tail == 2) {
                let engine = source.shared_engine();
                engine
                    .read()
                    .unwrap()
                    .admit_private_exit(exit)
                    .expect("the EXIT enters the pool");
            }
            source.produce().expect("the source keeps producing");
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let expected = finished(&source);
        let resumed = Instant::now();
        let reached = reach(&client, expected.head.height(), CATCH_UP).await;
        let second_leg = resumed.elapsed();
        done.store(true, Ordering::Relaxed);
        let stall = stalls.await.expect("the head watch ends");
        let follower = finished(&client);
        let rows = (private_rows(&source), private_rows(&client));
        stop(second).await;
        stop(server).await;
        (
            got_going, expected, reached, follower, first_leg, second_leg, stall, rows,
        )
    });
    runtime.shutdown_timeout(Duration::from_secs(5));
    let accused = quarantined(&[source_peer, client_peer]);
    let _ = std::fs::remove_dir_all(&source_path);
    let _ = std::fs::remove_dir_all(&client_path);

    let (got_going, expected, reached, follower, first_leg, second_leg, stall, rows) = outcome;
    let adopted = trace::tail(source_peer, 4_096)
        .iter()
        .any(|line| line.contains("DuplicateAdopted"));
    eprintln!(
        "{case}: halfway in {:.1} s, rest and live tail in {:.1} s, longest stall {:.1} s{}",
        first_leg.as_secs_f64(),
        second_leg.as_secs_f64(),
        stall.as_secs_f64(),
        if adopted {
            ", source took over the new connection"
        } else {
            ""
        }
    );
    if !got_going {
        return Err(format!(
            "{case}: never got halfway before the restart\n{}",
            events(source_peer, client_peer)
        ));
    }
    if !reached {
        return Err(format!(
            "{case}: stalled at {} of {}\n{}",
            follower.head.height(),
            expected.head.height(),
            events(source_peer, client_peer)
        ));
    }
    if follower.head != expected.head || follower.roots != expected.roots {
        return Err(format!("{case}: finished on another state than its source"));
    }
    if rows.0 != rows.1 || (chains.private && rows.0.0.is_empty()) {
        return Err(format!("{case}: holds other private rows than its source"));
    }
    if chains.tail_exit.is_some() && (rows.0.1.len() != 4 || rows.0.2.len() != 3) {
        return Err(format!(
            "{case}: the source holds {} notes and {} nullifiers, not the four and three of ENTER, transfer and EXIT",
            rows.0.1.len(),
            rows.0.2.len()
        ));
    }
    if stall > RESTART_STALL {
        return Err(format!(
            "{case}: stood still for {:.1} s after the restart\n{}",
            stall.as_secs_f64(),
            events(source_peer, client_peer)
        ));
    }
    if !accused.is_empty() {
        return Err(format!(
            "{case}: an honest peer was quarantined\n{}",
            accused.join("\n")
        ));
    }
    Ok(())
}

fn assert_all(failures: Vec<String>) {
    assert!(failures.is_empty(), "\n{}", failures.join("\n\n"));
}

/// Every node from genesis from every node with the full history.
fn from_genesis(chains: &Chains) {
    let mut failures = Vec::new();
    for source in [Kind::Validator, Kind::Full, Kind::Archive] {
        for client in KINDS {
            if let Err(failure) = catch_up(chains, source, client, false, Transport::Tcp) {
                eprintln!("{failure}");
                failures.push(failure);
            }
        }
    }
    assert_all(failures);
}

/// Every node that fell behind from every node.
fn from_behind(chains: &Chains) {
    let mut failures = Vec::new();
    for source in KINDS {
        for client in KINDS {
            if let Err(failure) = catch_up(chains, source, client, true, Transport::Quic) {
                eprintln!("{failure}");
                failures.push(failure);
            }
        }
    }
    assert_all(failures);
}

#[test]
fn every_node_syncs_from_genesis_from_every_node_with_full_history() {
    let _guard = exclusive();
    from_genesis(&Chains::new("matrix-genesis"));
}

#[test]
fn every_node_that_fell_behind_catches_up_from_every_node() {
    let _guard = exclusive();
    from_behind(&Chains::new("matrix-behind"));
}

/// The private items of every cut come along: each node fetches them from its source, checks
/// them and runs them, from genesis, from behind, across a restart and in the live tail.
#[test]
fn every_node_syncs_private_transfers_from_genesis_from_every_node_with_full_history() {
    let _guard = exclusive();
    from_genesis(&Chains::private("matrix-private-genesis"));
}

#[test]
fn every_node_that_fell_behind_catches_up_on_private_transfers_from_every_node() {
    let _guard = exclusive();
    from_behind(&Chains::private("matrix-private-behind"));
}

/// Real statements: an ENTER below the height a node fell behind at, a transfer above it and an
/// EXIT in the live tail, every one with a proof of the production prover that each node checks.
#[test]
#[ignore = "needs the production prover; proves three statements per chain"]
fn every_node_syncs_private_statements_from_genesis_from_every_node_with_full_history() {
    let _guard = exclusive();
    from_genesis(&Chains::private_with_statements(
        "matrix-statements-genesis",
    ));
}

#[test]
#[ignore = "needs the production prover; proves three statements per chain"]
fn every_node_that_fell_behind_catches_up_on_private_statements_from_every_node() {
    let _guard = exclusive();
    from_behind(&Chains::private_with_statements("matrix-statements-behind"));
}

/// A pruned peer cannot hand out what it dropped. The new node waits without blaming it and
/// syncs as soon as a node with the full history connects.
#[test]
fn a_new_node_waits_for_full_history_instead_of_blaming_a_pruned_peer() {
    let _guard = exclusive();
    let chains = Chains::new("matrix-pruned-only");
    let mut failures = Vec::new();
    for client_kind in KINDS {
        let label = format!("matrix-pruned-only-{client_kind:?}").to_lowercase();
        let pruned_path = source_store(&chains, &format!("{label}-pruned"), Kind::Pruned);
        let full_path = source_store(&chains, &format!("{label}-full"), Kind::Full);
        let client_path = directory(&format!("{label}-client"));
        let peers = [
            identity(&pruned_path).peer_id,
            identity(&full_path).peer_id,
            identity(&client_path).peer_id,
        ];
        trace::reset();

        let runtime = runtime();
        let outcome = runtime.block_on(async {
            let client_listen = listen_addr(Transport::Tcp);
            let client_entry = peer_entry(&client_path, &client_listen);
            let pruned = open_as(&pruned_path, &chains.manifest, Kind::Pruned.storage());
            assert_eq!(pruned.head().unwrap().height(), SOURCE_CUTS as u64);
            let pruned_listen = listen_addr(Transport::Tcp);
            let pruned_entry = peer_entry(&pruned_path, &pruned_listen);
            let pruned_swarm = spawn(
                pruned.clone(),
                pruned_path.clone(),
                pruned_listen,
                vec![client_entry.clone()],
                Kind::Pruned,
            );
            tokio::time::sleep(Duration::from_millis(300)).await;
            assert!(!pruned_swarm.is_finished(), "the pruned swarm stopped");

            let client = open_as(&client_path, &chains.manifest, client_kind.storage());
            let client_swarm = spawn(
                client.clone(),
                client_path.clone(),
                client_listen,
                vec![pruned_entry],
                client_kind,
            );
            let pruned_id = peers[0].to_string();
            let saw_pruned_peer = tokio::time::timeout(NO_SOURCE_WATCH, async {
                loop {
                    if client.network_status().peers.iter().any(|entry| {
                        entry.peer_id == pruned_id
                            && entry.authenticated
                            && entry.advertised_history_floor == Some(PRUNED_FLOOR - 1)
                    }) {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .is_ok();
            tokio::time::sleep(NO_SOURCE_WATCH).await;
            let waited_at = client.head().unwrap().height();

            let full = open_as(&full_path, &chains.manifest, Kind::Full.storage());
            let full_swarm = spawn(
                full.clone(),
                full_path.clone(),
                listen_addr(Transport::Tcp),
                vec![client_entry],
                Kind::Full,
            );
            let expected = finished(&full);
            let reached = reach(&client, expected.head.height(), CATCH_UP).await;
            let follower = finished(&client);
            stop(client_swarm).await;
            stop(full_swarm).await;
            stop(pruned_swarm).await;
            (saw_pruned_peer, waited_at, expected, reached, follower)
        });
        runtime.shutdown_timeout(Duration::from_secs(5));
        let accused = quarantined(&peers);
        for path in [&pruned_path, &full_path, &client_path] {
            let _ = std::fs::remove_dir_all(path);
        }

        let (saw_pruned_peer, waited_at, expected, reached, follower) = outcome;
        eprintln!(
            "pruned only -> {client_kind:?}: pruned peer seen {saw_pruned_peer}, waited at \
             {waited_at}, then {} of {}",
            follower.head.height(),
            expected.head.height()
        );
        if !saw_pruned_peer {
            failures.push(format!(
                "{client_kind:?}: never authenticated the pruned peer and its history floor"
            ));
        }
        if waited_at >= PRUNED_FLOOR {
            failures.push(format!(
                "{client_kind:?}: reached {waited_at} although the pruned peer starts at {PRUNED_FLOOR}"
            ));
        }
        if !reached || follower.head != expected.head || follower.roots != expected.roots {
            failures.push(format!(
                "{client_kind:?}: stalled at {} of {} after a full node connected\n{}",
                follower.head.height(),
                expected.head.height(),
                story(peers[2])
            ));
        }
        if !accused.is_empty() {
            failures.push(format!(
                "{client_kind:?}: an honest peer was quarantined\n{}",
                accused.join("\n")
            ));
        }
    }
    assert_all(failures);
}
