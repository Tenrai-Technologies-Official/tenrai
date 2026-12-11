//! Complementary body holders keep their bounded read lanes open while both replay genuine QCs.
use crate::{
    chain::engine::{
        CutEngine, CutOutcome,
        tests::{
            advance_with_receipt, directory, mine_to, prepare_signer, receipt_for_current_head,
            seats,
        },
    },
    chain::snapshot_bridge_tests::short_day_manifest,
    identity::mldsa::load_or_create_mldsa_identity,
    p2p::{
        bootstrap_client::BootstrapClient,
        host::NodeHost,
        identity::load_or_create_host_key,
        resync_tests::{peer_entry, reach},
        staged_tail_client::{StagedTailClient, StagedTailError, TailHello},
        swarm::{SwarmPeer, run_public_swarm},
        swarm_socket_tests::{Transport, config, exclusive, listen_addr, open_with, runtime},
    },
};
use std::{path::PathBuf, sync::Arc, time::Duration};
use tenrai_primitives::Hash384;
/// An epoch's first cut carries the seats' handoff to the incoming committee, as `advance` does.
fn advance_into_the_next_epoch(producer: &mut CutEngine) -> CutOutcome {
    let receipt = receipt_for_current_head(producer);
    let build = producer
        .build_receipt_candidate(producer.development_transition_proof().unwrap(), receipt)
        .unwrap();
    let certificate = producer.certify_build(&build).unwrap();
    let prepared = producer
        .prepare_certified_candidate(build, certificate)
        .unwrap();
    producer.install_candidate(prepared).unwrap()
}
/// The epoch ends of a day of 2.5 s cuts are 34,560 cuts apart; the bridge tests' short day is 512.
fn short_day_engine(path: &PathBuf) -> CutEngine {
    let chain = crate::chain::bootstrap::ChainStore::open(path, &short_day_manifest()).unwrap();
    let engine = CutEngine::new(chain, seats()).unwrap();
    prepare_signer(&engine);
    engine
}
fn server(
    node: NodeHost,
    path: PathBuf,
    address: libp2p::Multiaddr,
    peers: Vec<SwarmPeer>,
    role: &str,
    packages: bool,
) -> tokio::task::JoinHandle<std::io::Result<()>> {
    let mut settings = config(vec![address], peers, role, false);
    if packages {
        settings.serve_snapshot_packages(path.join("packages"));
    }
    tokio::spawn(run_public_swarm(node, path, settings))
}
async fn backlog(
    nodes: &[NodeHost],
    peers: &[SwarmPeer],
    jobs: &[tokio::task::JoinHandle<std::io::Result<()>>],
) {
    let outcome = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            assert!(
                jobs.iter().all(|job| !job.is_finished()),
                "a fixture swarm exited before its certified catchup plan started",
            );
            if nodes.iter().all(NodeHost::has_verified_backlog_for_test) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await;
    if outcome.is_err() {
        for (node, peer) in nodes.iter().zip(peers) {
            eprintln!(
                "head={:?} verified={:?} backlog={} network={:?}\n{}",
                node.head(),
                node.verified_sync_height(),
                node.has_verified_backlog_for_test(),
                node.network_status(),
                crate::p2p::resync_tests::story(peer.peer_id),
            );
        }
    }
    outcome.expect(
        "both real runner sessions own a verified QC plan and still need complementary bodies",
    );
}
async fn hello(client: &StagedTailClient, peer: libp2p::PeerId) {
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            match client.hello(peer).await {
                Ok(_) => return,
                Err(StagedTailError::Busy | StagedTailError::Unavailable) => {
                    tokio::time::sleep(Duration::from_millis(25)).await
                }
                Err(error) => panic!("actual tail handshake refused: {error}"),
            }
        }
    })
    .await
    .expect("actual authenticated TCP tail session");
}
async fn one_work(
    client: &StagedTailClient,
    peer: libp2p::PeerId,
    id: Hash384,
) -> crate::chain::follow::RawWorkPayload {
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            match client.work(peer, vec![id]).await {
                Ok(mut rows) => {
                    assert_eq!(rows.len(), 1);
                    let row = rows.remove(0);
                    assert_eq!(row.header.block_id(), id);
                    return row;
                }
                Err(StagedTailError::Busy) => tokio::time::sleep(Duration::from_millis(25)).await,
                Err(error) => panic!("known complementary work was not served: {error}"),
            }
        }
    })
    .await
    .expect("bounded body read must not be vetoed by the provider's own verified backlog")
}
#[test]
#[ignore = "four-direction authenticated TCP history plus immutable metadata during two genuine backlogs; run serially"]
fn complementary_full_nodes_serve_history_and_immutable_metadata_while_they_both_catch_up() {
    let _guard = exclusive();
    std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(run_on_node_stack)
        .unwrap()
        .join()
        .unwrap();
}
fn run_on_node_stack() {
    let source_path = directory("serve-sync-source");
    let paths = [directory("serve-sync-a"), directory("serve-sync-b")];
    let tail_path = directory("serve-sync-tail");
    let package_client_path = directory("serve-sync-bootstrap");
    let mut producer = short_day_engine(&source_path);
    let boundary =
        tenrai_traidag::next_snapshot_bridge_anchor_height(producer.chain().rules(), 0).unwrap();
    assert!(boundary > 1);
    crate::chain::snapshot_bridge_tests::grow(&mut producer, boundary - 1);
    let predecessor = producer.chain().finalized_head().unwrap();
    let first = advance_with_receipt(&mut producer).payload;
    let baseline = producer.chain().finalized_head().unwrap();
    assert_eq!(baseline.height(), boundary);
    crate::p2p::bootstrap_client::test_roots::trust(producer.chain().genesis().genesis_id());
    crate::chain::snapshot_bridge_tests::store_bridge(producer.chain(), boundary);
    crate::chain::snapshot_packages::export_snapshot_package(
        producer.chain(),
        baseline,
        &source_path.join("packages"),
        &|| false,
    )
    .unwrap()
    .expect("the authenticated epoch boundary owns a real immutable package");
    drop(producer);
    // Every path is created by this fixture; closed RocksDB and private mask files copy together.
    for path in &paths {
        crate::p2p::swarm_socket_tests::copy_store(&source_path, path);
    }
    let mut producer = short_day_engine(&source_path);
    let next_height = boundary.checked_add(1).unwrap();
    mine_to(&mut producer, next_height, [7; 40], 0);
    mine_to(&mut producer, next_height, [8; 40], 1);
    let next = advance_into_the_next_epoch(&mut producer).payload;
    let works = next.registrations.clone();
    assert_eq!(works.len(), 2);
    let target = producer.chain().finalized_head().unwrap();
    drop(producer);
    let rt = runtime();
    rt.block_on(async {
        let manifest = short_day_manifest();
        let source = open_with(&source_path, &manifest);
        let nodes = [
            open_with(&paths[0], &manifest),
            open_with(&paths[1], &manifest),
        ];
        let held = nodes
            .iter()
            .zip(&paths)
            .map(|(node, path)| {
                assert_eq!(node.head().unwrap(), baseline);
                metadata::preflight(node, &path.join("packages"), baseline)
            })
            .collect::<Vec<_>>();
        for (index, node) in nodes.iter().enumerate() {
            node.submit_live_work(works[index].header.clone(), works[index].body.clone())
                .unwrap();
        }
        let ids = [works[0].header.block_id(), works[1].header.block_id()];
        assert_eq!(nodes[0].has_work(&ids).unwrap(), [true, false]);
        assert_eq!(nodes[1].has_work(&ids).unwrap(), [false, true]);
        source.pause_history_work_for_test(true);
        let addresses = [
            listen_addr(Transport::Tcp),
            listen_addr(Transport::Tcp),
            listen_addr(Transport::Tcp),
        ];
        let source_peer = peer_entry(&source_path, &addresses[0]);
        let peers = [
            peer_entry(&paths[0], &addresses[1]),
            peer_entry(&paths[1], &addresses[2]),
        ];
        let jobs = [
            server(
                source.clone(),
                source_path.clone(),
                addresses[0].clone(),
                Vec::new(),
                "bootstrap",
                false,
            ),
            server(
                nodes[0].clone(),
                paths[0].clone(),
                addresses[1].clone(),
                vec![source_peer.clone()],
                "standard",
                true,
            ),
            server(
                nodes[1].clone(),
                paths[1].clone(),
                addresses[2].clone(),
                vec![source_peer],
                "standard",
                true,
            ),
        ];
        backlog(&nodes, &peers, &jobs).await;
        for node in &nodes {
            assert_eq!(
                node.head().unwrap().height(),
                first.candidate.commitment().height()
            );
            assert!(node.verified_sync_height().unwrap() > node.head().unwrap().height());
            assert!(!crate::api::sync_status(node, node.head().unwrap().height()).synced);
        }
        assert_eq!(nodes[0].has_work(&ids).unwrap(), [true, false]);
        assert_eq!(nodes[1].has_work(&ids).unwrap(), [false, true]);
        let chain = nodes[0].chain_store().unwrap();
        let head = nodes[0].head().unwrap();
        let local = TailHello::new(
            head.chain_id(),
            head.height(),
            head.cut_id(),
            0,
            crate::StorageCapability::default(),
            nodes[0].rules_announcement(),
        );
        let (client, tail_task) = StagedTailClient::spawn_owned_for_test(
            head.chain_id(),
            chain.genesis().genesis_id(),
            chain.rules(),
            local,
            load_or_create_host_key(&tail_path).unwrap(),
            load_or_create_mldsa_identity(&tail_path).unwrap(),
            peers.to_vec(),
        )
        .unwrap();
        // Four real request directions, all while both providers have independently verified backlog.
        for (index, peer) in peers.iter().enumerate() {
            hello(&client, peer.peer_id).await;
            let cuts = tokio::time::timeout(
                Duration::from_secs(20),
                client.cuts(peer.peer_id, boundary, predecessor.cut_id(), 1),
            )
            .await
            .unwrap()
            .expect("retained certified header must remain serveable");
            assert_eq!(cuts.len(), 1);
            assert_eq!(cuts[0].candidate.id(), first.candidate.id());
            let row = one_work(&client, peer.peer_id, ids[index]).await;
            assert_eq!(row.body.payload_root(), works[index].body.payload_root());
            assert!(nodes.iter().all(NodeHost::has_verified_backlog_for_test));
        }
        drop(client);
        tokio::time::timeout(Duration::from_secs(5), tail_task)
            .await
            .expect("owned tail task drained")
            .unwrap();
        let memory = Arc::new(
            tenrai_traidag_storage::BootstrapMetadataReservation::try_reserve(32 * 1024 * 1024)
                .unwrap(),
        );
        let (bootstrap, bootstrap_task) = BootstrapClient::spawn_owned(
            head.chain_id(),
            load_or_create_host_key(&package_client_path).unwrap(),
            load_or_create_mldsa_identity(&package_client_path).unwrap(),
            peers.to_vec(),
            memory,
        )
        .unwrap();
        for (peer, metadata) in peers.iter().zip(&held) {
            metadata::check_over_tcp(&bootstrap, peer.peer_id, metadata).await;
            assert!(nodes.iter().all(NodeHost::has_verified_backlog_for_test));
        }
        drop(bootstrap);
        tokio::time::timeout(Duration::from_secs(5), bootstrap_task)
            .await
            .expect("owned bootstrap task drained")
            .unwrap();
        source.pause_history_work_for_test(false);
        for node in &nodes {
            assert!(reach(node, target.height(), Duration::from_secs(60)).await);
            assert_eq!(
                node.finalized_roots().unwrap(),
                source.finalized_roots().unwrap()
            );
        }
        assert!(
            jobs.iter().all(|job| !job.is_finished()),
            "serving/catchup did not terminate a swarm"
        );
        for job in jobs {
            job.abort();
            let _ = job.await;
        }
    });
    drop(rt);
    for path in [
        source_path,
        paths[0].clone(),
        paths[1].clone(),
        tail_path,
        package_client_path,
    ] {
        let _ = std::fs::remove_dir_all(path);
    }
}

#[path = "history_while_syncing/alternate.rs"]
mod alternate;
#[path = "history_while_syncing/metadata.rs"]
mod metadata;
