//! Exercise sync between full, archive and pruned nodes over real swarms.
//! Check history floors, snapshot fallback and switching away from a lost source.

use crate::chain::bootstrap::ChainStore;
use crate::chain::engine::CutEngine;
use crate::chain::engine::EngineLock;
use crate::chain::engine::tests::{directory, seats};
use crate::chain::restart_tests::{FundedManifest, funded_manifest_with};
use crate::chain::snapshot_bridge_tests::{
    DAY_CUTS, epoch_ends, genesis_anchor, grow, store_bridge,
};
use crate::chain::snapshot_limits::retention_limits;
use crate::chain::snapshot_packages::export_snapshot_package;
use crate::p2p::bootstrap_client::{
    SnapshotBridgeSource, WalkedBridges, WalkedBridgesError, test_roots, walked_bridges_path,
};
use crate::p2p::host::NodeHost;
use crate::p2p::resync_tests::{finished, peer_entry, reach, stop};
use crate::p2p::saturated::copy_tree;
use crate::p2p::snapshot_start_tests::{SYNCED, endpoints, listening, opened, options, sync};
use crate::p2p::swarm::{SwarmPeer, run_public_swarm};
use crate::p2p::swarm_socket_tests::{Transport, config, exclusive, listen_addr, runtime, trace};
use crate::{StorageConfig, StorageMode, try_start_compiled_mainnet_peer_bootstrap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tenrai_auth::MlDsa65KeygenSeed;
use tenrai_traidag::{
    CertifiedSnapshotBridge, CertifiedSnapshotBridgeLimits, FinalizedHead,
    next_snapshot_bridge_anchor_height,
};
use tenrai_traidag_storage::PruningPolicy;

#[path = "restored_sources.rs"]
mod restored_sources;

const ENDS: u64 = 3;
const HEIGHT: u64 = ENDS * DAY_CUTS + 3;
const PACKAGES: &str = "packages";
/// Cuts a source makes while a node starts from it.
const LIVE_CUTS: u64 = 12;
/// Where a node stays behind: past an epoch end the walk has to pass, and not at another.
const LEFT_AT: u64 = DAY_CUTS + 5;
/// A node left behind notices within its hold and a little.
const NOTICED: Duration = Duration::from_secs(120);

pub(crate) fn funded() -> FundedManifest {
    let mut funded = funded_manifest_with(MlDsa65KeygenSeed::from_bytes([0x6e; 32]), 1_000_000_000);
    funded.manifest.cuts_per_day = Some(DAY_CUTS);
    funded
}

fn archive() -> StorageConfig {
    StorageConfig {
        mode: StorageMode::Archive,
        ..StorageConfig::default()
    }
}

/// One day of history for the two kinds that let it go, so short days pass it by.
fn kinds() -> [(&'static str, StorageConfig); 3] {
    [
        ("archive", archive()),
        ("full", StorageConfig::full(1).unwrap()),
        ("pruned", StorageConfig::pruned(1).unwrap()),
    ]
}

fn on_a_node_stack(run: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(run)
        .unwrap()
        .join()
        .unwrap();
}

fn retention(chain: &ChainStore, storage: StorageConfig) {
    let Some(days) = storage.prune_days() else {
        return;
    };
    let policy = PruningPolicy::new(days, u32::try_from(86_400_000 / DAY_CUTS).unwrap()).unwrap();
    let limits = tenrai_traidag_storage::RetentionLimits {
        keep_private_rows: storage.keeps_private_rows(),
        ..retention_limits().unwrap()
    };
    let deadline = Instant::now() + SYNCED;
    loop {
        let outcome = chain
            .store()
            .maintain_retention(chain.genesis(), chain.rules(), policy, limits)
            .unwrap();
        if !outcome.pruning_pending() {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "retention stayed pending (deferred={}): {}",
            outcome.deferred(),
            chain
                .store()
                .history_retirement_gates(chain.genesis(), chain.rules())
                .unwrap()
        );
        if outcome.deferred() {
            // The responder publishes its provider gate asynchronously.
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// A chain of this kind past `ENDS` days, with a package and a bridge at each epoch end and its old
/// history gone as far as its kind lets it go. `left_at` stops it at that height first and copies
/// the store there, for a node that falls behind.
fn source(kind: &str, storage: StorageConfig, left_at: Option<(u64, &Path)>) -> PathBuf {
    source_of(kind, storage, left_at, ENDS)
}

pub(crate) fn source_of(
    kind: &str,
    storage: StorageConfig,
    left_at: Option<(u64, &Path)>,
    ends: u64,
) -> PathBuf {
    let height = ends * DAY_CUTS + 3;
    let funded = funded();
    let dir = directory(&format!("kinds-source-{kind}"));
    let chain = ChainStore::open_with_storage_mode(&dir, &funded.manifest, storage).unwrap();
    let mut engine = CutEngine::new(chain, seats()).unwrap();
    engine.keep_state_history_cuts(0);
    match left_at {
        // The node left behind follows without seats, so it holds no validator journal.
        Some((height, copy)) => {
            let left = ChainStore::open_with_storage_mode(copy, &funded.manifest, storage).unwrap();
            let mut follower = CutEngine::new(left, Vec::new()).unwrap();
            while engine.chain().finalized_head().unwrap().height() < height {
                let cut = engine.advance_detailed().unwrap();
                follower.apply_certified_cut(cut.payload).unwrap();
            }
        }
        None => {
            engine.advance().unwrap();
        }
    }
    for end in epoch_ends(engine.chain(), height) {
        grow(&mut engine, end);
        let chain = engine.chain();
        store_bridge(chain, end);
        export_snapshot_package(
            chain,
            chain.finalized_head().unwrap(),
            &dir.join(PACKAGES),
            &|| false,
        )
        .unwrap()
        .expect("each epoch end gets a package");
        retention(chain, storage);
    }
    grow(&mut engine, height);
    drop(engine);
    dir
}

/// Where the bridge path this store holds from genesis ends, each link checked as a wallet or the
/// next node would.
fn path_end(chain: &ChainStore) -> FinalizedHead {
    let limits = CertifiedSnapshotBridgeLimits::standard();
    let (genesis, rules, store) = (chain.genesis(), chain.rules(), chain.store());
    let mut anchor = genesis_anchor(chain);
    while let Some(key) = store
        .certified_snapshot_bridge_successor(anchor.head())
        .unwrap()
    {
        anchor = store
            .load_certified_snapshot_bridge_from_anchor(genesis, rules, anchor, key, limits)
            .unwrap()
            .expect("a successor names a stored link")
            .target();
    }
    anchor.head()
}

/// A client asks over the API: the node says where its history begins, refuses what lies before as
/// not held instead of unknown, and gives every wallet the bridges from genesis.
async fn says_what_it_holds(node: &NodeHost, snapshot: u64) {
    use axum::{
        body::{Body, to_bytes},
        extract::ConnectInfo,
        http::{Request, StatusCode},
    };
    use tower::ServiceExt;
    let router = crate::api::test_router(node.clone());
    let get = |path: String| {
        let router = router.clone();
        async move {
            let mut request = Request::get(path).body(Body::empty()).unwrap();
            request
                .extensions_mut()
                .insert(ConnectInfo(std::net::SocketAddr::from((
                    [127, 0, 0, 1],
                    40_000,
                ))));
            let response = router.oneshot(request).await.unwrap();
            let status = response.status();
            let body = to_bytes(response.into_body(), 1 << 24).await.unwrap();
            (
                status,
                serde_json::from_slice::<serde_json::Value>(&body).unwrap_or_default(),
            )
        }
    };
    let (status, storage) = get("/v1/storage".into()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(storage["complete_history"], false, "{storage}");
    assert_eq!(storage["started_from_snapshot"], snapshot, "{storage}");
    assert_eq!(storage["body_history_floor"], snapshot + 1, "{storage}");
    let (status, refused) = get(format!("/v1/cuts/{}", snapshot - 1)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(refused["code"], "not_found");
    assert_eq!(refused["reason"], "history_not_held", "{refused}");
    let first = node.chain_store().unwrap().genesis().finalized_head();
    let (status, bridge) = get(format!(
        "/v1/finality/bridge?after={}",
        hex::encode(first.encode())
    ))
    .await;
    assert_eq!(status, StatusCode::OK, "{bridge}");
    assert_eq!(bridge["source_height"], 0);
}

/// A wallet that reads an address from a node that started from a snapshot learns where that node's
/// history begins, and is told to read anew what holds outputs.
async fn says_what_it_holds_of_an_address(node: &NodeHost, snapshot: u64, address: &str) {
    use axum::{
        body::{Body, to_bytes},
        extract::ConnectInfo,
        http::{Request, StatusCode},
    };
    use tower::ServiceExt;
    let router = crate::api::test_router(node.clone());
    let peer = std::net::SocketAddr::from(([127, 0, 0, 1], 40_000));
    let mut read = Request::get(format!("/v1/address/{address}/history"))
        .body(Body::empty())
        .unwrap();
    read.extensions_mut().insert(ConnectInfo(peer));
    let response = router.clone().oneshot(read).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 1 << 24).await.unwrap();
    let page: serde_json::Value = serde_json::from_slice(&body).unwrap();
    // The address index starts where the node first ran it, which may lie a few cuts past the package.
    let from = page["history_from"].as_u64().unwrap();
    let head = node.head().unwrap().height();
    assert!(from > snapshot && from <= head + 1, "{page}");
    let mut scan = Request::post("/v1/address/changes")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({ "api_version": 1, "addresses": [address], "after_height": 0 })
                .to_string(),
        ))
        .unwrap();
    scan.extensions_mut().insert(ConnectInfo(peer));
    let response = router.oneshot(scan).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 1 << 24).await.unwrap();
    let changes: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(changes["resync"][0], address, "{changes}");
}

/// Nothing of a start from a snapshot stays beside the store it led to.
fn nothing_left_of_the_start(dir: &Path) {
    for name in [
        ".traidag-bridge-path",
        ".traidag-bridge-recovery",
        ".traidag-bootstrap-resume",
        ".traidag-bootstrap-resume.binding",
        ".traidag-bootstrap-resume.binding.tmp",
    ] {
        assert!(!dir.join(name).exists(), "{name} stayed");
    }
    assert_eq!(
        std::fs::read_dir(dir.join("traidag.slots"))
            .unwrap()
            .count(),
        1,
        "the store it runs on and nothing else"
    );
}

struct Serving {
    node: NodeHost,
    swarm: tokio::task::JoinHandle<()>,
    peer: SwarmPeer,
}

/// A source of this kind on a standard swarm that serves its packages, as every node does.
async fn serve(dir: &Path, storage: StorageConfig, ask: &[SwarmPeer]) -> Serving {
    let funded = funded();
    let chain = ChainStore::open_with_storage_mode(dir, &funded.manifest, storage).unwrap();
    let node = NodeHost::new(Arc::new(EngineLock::new(
        CutEngine::new(chain, seats()).unwrap(),
    )));
    serve_node(node, dir, ask).await
}

async fn serve_node(node: NodeHost, dir: &Path, ask: &[SwarmPeer]) -> Serving {
    let (listen, dial) = endpoints();
    let peer = peer_entry(&dir.to_path_buf(), &dial);
    // Only a bootstrap node can start a new network without peers.
    let role = if ask.is_empty() {
        "bootstrap"
    } else {
        "standard"
    };
    let mut settings = config(vec![listen.clone()], ask.to_vec(), role, true);
    settings.serve_snapshot_packages(dir.join(PACKAGES));
    let (serving, path) = (node.clone(), dir.to_path_buf());
    let swarm = tokio::spawn(async move {
        if let Err(error) = run_public_swarm(serving, path, settings).await {
            eprintln!("a swarm stopped: {error}");
        }
    });
    listening(&listen).await;
    Serving { node, swarm, peer }
}

fn trust() {
    let (_, genesis) = funded().manifest.build().unwrap();
    test_roots::trust(genesis.descriptor().genesis_id());
}

/// A fresh node of any kind starts from a node of any kind: it takes a state it can check, goes on
/// from there, and says that it holds nothing from before.
#[test]
#[ignore = "acceptance: nine pairs of real swarms on short days; minutes in a release build"]
fn every_kind_starts_from_every_kind_and_declares_what_it_holds() {
    let _guard = exclusive();
    trace();
    on_a_node_stack(|| {
        trust();
        for (source_kind, source_storage) in kinds() {
            let built = source(source_kind, source_storage, None);
            for (client_kind, client_storage) in kinds() {
                let started = Instant::now();
                let dir = directory(&format!("kinds-{source_kind}-to-{client_kind}"));
                let client = directory(&format!("kinds-{client_kind}-from-{source_kind}"));
                copy_tree(&built, &dir);
                runtime().block_on(starts_from(&dir, source_storage, &client, client_storage));
                eprintln!(
                    "{client_kind} from {source_kind}: PASS in {:.1} s",
                    started.elapsed().as_secs_f64()
                );
                let _ = std::fs::remove_dir_all(&dir);
                let _ = std::fs::remove_dir_all(&client);
            }
            let _ = std::fs::remove_dir_all(&built);
        }
    });
}

async fn starts_from(
    dir: &Path,
    source_storage: StorageConfig,
    client: &Path,
    client_storage: StorageConfig,
) {
    let funded = funded();
    let (rules, genesis) = funded.manifest.build().unwrap();
    let source = serve(dir, source_storage, &[]).await;
    let began_with = try_start_compiled_mainnet_peer_bootstrap(
        client,
        rules,
        genesis,
        client_storage,
        vec![source.peer.clone()],
        options(),
    )
    .await
    .unwrap()
    .expect("every kind serves a package and takes one");
    let node = NodeHost::new(began_with.into_parts().0);
    let chain = node.chain_store().unwrap();
    let snapshot = chain
        .recovery_snapshot_anchor()
        .expect("it started from a package");
    let ends = source.node.head().unwrap().height() / DAY_CUTS;
    assert!(
        snapshot.height() >= (ends - 1) * DAY_CUTS,
        "the newest package, not {}",
        snapshot.height()
    );
    assert!(
        path_end(&chain).height() >= snapshot.height(),
        "it took the bridges along"
    );
    nothing_left_of_the_start(client);
    says_what_it_holds(&node, snapshot.height()).await;
    let funds = tenrai_primitives::Address::new(tenrai_primitives::SpendLock::for_mldsa65(
        funded.owner.public_key().as_bytes(),
    ))
    .to_text(tenrai_primitives::AddressNetwork::Development);
    says_what_it_holds_of_an_address(&node, snapshot.height(), &funds).await;

    // Advertise the history actually retained for each storage mode.
    let status = chain.storage_status().unwrap();
    assert_eq!(status.mode, client_storage.mode);
    assert_eq!(status.body_history_floor, snapshot.height() + 1);
    assert!(
        !status.archive_capable,
        "no node that started from a snapshot holds it all"
    );

    let mut syncing = sync(&node, client, &source.peer);
    for _ in 0..LIVE_CUTS {
        source.node.produce().expect("the source produces");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let until = source.node.head().unwrap().height();
    assert!(
        reach(&node, until - 4, SYNCED).await,
        "the node syncs towards {until}"
    );

    // Reopen the node and check the same history and advertised floor.
    stop(syncing).await;
    drop((node, chain));
    let node = opened(client, &funded.manifest, client_storage).await;
    let status = node.chain_store().unwrap().storage_status().unwrap();
    assert_eq!(status.body_history_floor, snapshot.height() + 1);
    syncing = sync(&node, client, &source.peer);
    assert!(
        reach(&node, until, SYNCED).await,
        "the node syncs to {until}"
    );
    assert_eq!(
        (finished(&node).head, finished(&node).roots),
        (finished(&source.node).head, finished(&source.node).roots),
        "the same head and state"
    );
    stop(syncing).await;
    stop(source.swarm).await;
}

/// A node away for longer than all its peers keep goes for a snapshot by itself, whatever its kind.
/// Its old store stays until the new one is whole; nothing else of it stays. An archive that
/// holds it all never gives that up by itself: it waits, and says why.
#[test]
#[ignore = "acceptance: real swarms on short days, a hold of a minute per pair; minutes in a release build"]
fn a_node_left_behind_by_every_peer_goes_for_a_snapshot_by_itself() {
    let _guard = exclusive();
    trace();
    on_a_node_stack(|| {
        trust();
        for (source_kind, source_storage) in [kinds()[1], kinds()[2]] {
            for (client_kind, client_storage) in [kinds()[1], kinds()[2]] {
                let started = Instant::now();
                let client = directory(&format!("kinds-behind-{client_kind}-{source_kind}"));
                let built = source(source_kind, source_storage, Some((LEFT_AT, &client)));
                runtime().block_on(left_behind(&built, source_storage, &client, client_storage));
                eprintln!(
                    "{client_kind} behind {source_kind}: PASS in {:.1} s",
                    started.elapsed().as_secs_f64()
                );
                let _ = std::fs::remove_dir_all(&built);
                let _ = std::fs::remove_dir_all(&client);
            }
        }
        let client = directory("kinds-behind-whole-archive");
        let built = source("full-for-archive", kinds()[1].1, Some((LEFT_AT, &client)));
        runtime().block_on(whole_archive_stays(&built, &client));
        let _ = std::fs::remove_dir_all(&built);
        let _ = std::fs::remove_dir_all(&client);
    });
}

async fn left_behind(
    dir: &Path,
    source_storage: StorageConfig,
    client: &Path,
    client_storage: StorageConfig,
) {
    let funded = funded();
    let (rules, genesis) = funded.manifest.build().unwrap();
    let source = serve(dir, source_storage, &[]).await;
    assert!(
        source
            .node
            .chain_store()
            .unwrap()
            .storage_status()
            .unwrap()
            .body_history_floor
            > LEFT_AT + 1,
        "the source has let go of what comes next for the node"
    );
    let node = opened(client, &funded.manifest, client_storage).await;
    let old_head = node.head().unwrap();
    let mut notices = node.subscribe_history_recovery();
    let syncing = sync(&node, client, &source.peer);
    let notice = tokio::time::timeout(NOTICED, notices.recv())
        .await
        .expect("the node notices that no peer can bring it forward")
        .unwrap();
    assert_eq!(notice.local_head, old_head);
    assert_eq!(
        node.head().unwrap(),
        old_head,
        "and nothing moved until now"
    );
    stop(syncing).await;
    drop(node);

    // Exercise tenraid's restart path after the recovery notice.
    let replaced = crate::try_start_history_handoff_peer_bootstrap(
        client,
        rules,
        genesis,
        client_storage,
        vec![source.peer.clone()],
        options(),
    )
    .await
    .unwrap()
    .expect("the source serves a package past this node's head");
    let node = NodeHost::new(replaced.into_parts().0);
    let chain = node.chain_store().unwrap();
    let snapshot = chain
        .recovery_snapshot_anchor()
        .expect("it came from a package");
    assert!(snapshot.height() > old_head.height());
    assert_eq!(
        chain.storage_status().unwrap().body_history_floor,
        snapshot.height() + 1
    );
    assert!(
        path_end(&chain).height() >= snapshot.height(),
        "it took the bridges along"
    );
    nothing_left_of_the_start(client);
    let syncing = sync(&node, client, &source.peer);
    let until = source.node.head().unwrap().height();
    assert!(
        reach(&node, until, SYNCED).await,
        "the node syncs to {until}"
    );
    assert_eq!(
        finished(&node).roots,
        finished(&source.node).roots,
        "the same state"
    );
    stop(syncing).await;
    stop(source.swarm).await;
}

async fn whole_archive_stays(dir: &Path, client: &Path) {
    let funded = funded();
    let source = serve(dir, kinds()[1].1, &[]).await;
    let node = opened(client, &funded.manifest, archive()).await;
    let status = node.chain_store().unwrap().storage_status().unwrap();
    assert_eq!(status.body_history_floor, 0, "it holds all of it");
    let old_head = node.head().unwrap();
    let mut notices = node.subscribe_history_recovery();
    let syncing = sync(&node, client, &source.peer);
    assert!(
        tokio::time::timeout(NOTICED, notices.recv()).await.is_err(),
        "an archive with the whole history does not give it up by itself"
    );
    assert_eq!(node.head().unwrap(), old_head);
    stop(syncing).await;
    stop(source.swarm).await;
}
