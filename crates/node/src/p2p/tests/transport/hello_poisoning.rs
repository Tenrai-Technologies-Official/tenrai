//! Two real authenticated TCP peers may invent heights, never quorum certificates.
use crate::chain::engine::tests::directory;
use crate::p2p::{
    host::NodeHost,
    resync_tests::peer_entry,
    swarm::{SwarmPeer, run_public_swarm},
    swarm_socket_tests::{Transport, config, exclusive, listen_addr, open, runtime},
};
use std::{path::PathBuf, time::Duration};
fn spawned(
    node: NodeHost,
    path: PathBuf,
    address: libp2p::Multiaddr,
    peers: Vec<SwarmPeer>,
) -> tokio::task::JoinHandle<std::io::Result<()>> {
    tokio::spawn(run_public_swarm(
        node,
        path,
        config(vec![address], peers, "standard", true),
    ))
}
#[test]
#[ignore = "real authenticated three-node TCP adversarial status test; run serially"]
fn two_self_authenticated_height_claims_and_empty_ranges_cannot_halt_ingress_or_trigger_recovery() {
    let _guard = exclusive();
    let victim_path = directory("hello-poison-victim");
    let toxic_paths = [directory("hello-poison-a"), directory("hello-poison-b")];
    let rt = runtime();
    rt.block_on(async {
        let victim = open(&victim_path);
        let toxic = [open(&toxic_paths[0]), open(&toxic_paths[1])];
        let addresses = [
            listen_addr(Transport::Tcp),
            listen_addr(Transport::Tcp),
            listen_addr(Transport::Tcp),
        ];
        let victim_peer = peer_entry(&victim_path, &addresses[0]);
        let poison_peers = [
            peer_entry(&toxic_paths[0], &addresses[1]),
            peer_entry(&toxic_paths[1], &addresses[2]),
        ];
        assert_ne!(poison_peers[0].node_identity, poison_peers[1].node_identity);
        toxic[0].claim_hello_for_test(u64::MAX, 0);
        toxic[1].claim_hello_for_test(u64::MAX, u64::MAX);
        let mut notices = victim.subscribe_history_recovery();
        let original = victim.head().unwrap();
        let jobs = [
            spawned(
                victim.clone(),
                victim_path.clone(),
                addresses[0].clone(),
                poison_peers.to_vec(),
            ),
            spawned(
                toxic[0].clone(),
                toxic_paths[0].clone(),
                addresses[1].clone(),
                vec![victim_peer.clone()],
            ),
            spawned(
                toxic[1].clone(),
                toxic_paths[1].clone(),
                addresses[2].clone(),
                vec![victim_peer],
            ),
        ];
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                let status = victim.network_status();
                let poisoned = status
                    .peers
                    .iter()
                    .filter(|peer| peer.authenticated && peer.finalized_height == Some(u64::MAX))
                    .count();
                if poisoned == 2 {
                    break;
                }
                assert!(
                    jobs.iter().all(|job| !job.is_finished()),
                    "an actual swarm stopped"
                );
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("both distinct identities authenticate over TCP and advertise their false heights");
        let peer = victim.swarm_peer().unwrap();
        tokio::time::timeout(Duration::from_secs(35), async {
            loop {
                if crate::p2p::swarm::trace::tail(peer, 4096)
                    .iter()
                    .any(|row| row.contains("EmptyCutRange"))
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("the selected toxic source actually served an empty range");
        // Beyond the real 60s history hold, neither status nor a failed bridge probe authorizes exit.
        tokio::time::sleep(Duration::from_secs(65)).await;
        let sync = crate::api::sync_status(&victim, original.height());
        assert!(sync.synced);
        assert_eq!((sync.behind_by, sync.best_peer_height), (0, None));
        assert!(!victim.sync_continues_after(original.height()));
        assert_eq!(victim.verified_sync_height(), None);
        assert!(matches!(
            notices.try_recv(),
            Err(tokio::sync::broadcast::error::TryRecvError::Empty)
        ));
        assert_eq!(victim.head().unwrap(), original);
        for job in jobs {
            job.abort();
            let _ = job.await;
        }
    });
    drop(rt);
    // The paths are exclusively created test-owned stores, after all runtime workers closed.
    let _ = std::fs::remove_dir_all(victim_path);
    for path in toxic_paths {
        let _ = std::fs::remove_dir_all(path);
    }
}

#[test]
#[ignore = "real four-node TCP proof-gated Pruned recovery behind two toxic identities; run serially"]
fn toxic_can_serve_claims_cannot_veto_a_later_honest_pruned_recovery_proof() {
    let _guard = exclusive();
    std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(toxic_veto_on_node_stack)
        .unwrap()
        .join()
        .unwrap();
}
fn toxic_veto_on_node_stack() {
    use crate::{
        StorageConfig,
        p2p::{node_kinds_tests, snapshot_start_tests::opened},
    };
    let storage = StorageConfig::pruned(1).unwrap();
    // Existing acceptance fixture publishes real checked packages/bridges and actually prunes raw history.
    let provider_path = node_kinds_tests::source_of("toxic-veto-honest", storage, None, 3);
    let victim_path = directory("toxic-veto-victim");
    let poison_paths = [directory("toxic-veto-a"), directory("toxic-veto-b")];
    let rt = runtime();
    rt.block_on(async {
        let funded = node_kinds_tests::funded();
        let victim = opened(&victim_path, &funded.manifest, StorageConfig::default()).await;
        let poison = [
            opened(&poison_paths[0], &funded.manifest, StorageConfig::default()).await,
            opened(&poison_paths[1], &funded.manifest, StorageConfig::default()).await,
        ];
        let provider = opened(&provider_path, &funded.manifest, storage).await;
        assert!(provider.storage_status().unwrap().body_history_floor > 1);
        let original = victim.head().unwrap();
        let mut notices = victim.subscribe_history_recovery();
        let addresses = [
            listen_addr(Transport::Tcp),
            listen_addr(Transport::Tcp),
            listen_addr(Transport::Tcp),
            listen_addr(Transport::Tcp),
        ];
        let victim_peer = peer_entry(&victim_path, &addresses[0]);
        let poison_peers = [
            peer_entry(&poison_paths[0], &addresses[1]),
            peer_entry(&poison_paths[1], &addresses[2]),
        ];
        let honest = peer_entry(&provider_path, &addresses[3]);
        for node in &poison {
            node.claim_hello_for_test(u64::MAX, 0);
        }
        let victim_job = spawned(
            victim.clone(),
            victim_path.clone(),
            addresses[0].clone(),
            vec![poison_peers[0].clone(), poison_peers[1].clone(), honest],
        );
        let poison_jobs = [
            spawned(
                poison[0].clone(),
                poison_paths[0].clone(),
                addresses[1].clone(),
                vec![victim_peer.clone()],
            ),
            spawned(
                poison[1].clone(),
                poison_paths[1].clone(),
                addresses[2].clone(),
                vec![victim_peer.clone()],
            ),
        ];
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                if victim
                    .network_status()
                    .peers
                    .iter()
                    .filter(|peer| peer.authenticated && peer.finalized_height == Some(u64::MAX))
                    .count()
                    == 2
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("both lying can-serve identities connected before the honest provider");
        assert_eq!(victim.verified_sync_height(), None);
        assert!(matches!(
            notices.try_recv(),
            Err(tokio::sync::broadcast::error::TryRecvError::Empty)
        ));
        let provider_job = spawned(
            provider.clone(),
            provider_path.clone(),
            addresses[3].clone(),
            vec![victim_peer],
        );
        let notice = tokio::time::timeout(Duration::from_secs(120), notices.recv())
            .await
            .expect("an honest later Pruned source cannot be vetoed by HELLO claims")
            .unwrap();
        assert_eq!(notice.local_head, original);
        assert_eq!(victim.head().unwrap(), original);
        let verified = victim
            .verified_sync_height()
            .expect("a rooted bridge really verified");
        assert!(verified > original.height() && verified <= provider.head().unwrap().height());
        assert_ne!(verified, u64::MAX);
        for job in [victim_job, provider_job] {
            job.abort();
            let _ = job.await;
        }
        for job in poison_jobs {
            job.abort();
            let _ = job.await;
        }
    });
    drop(rt);
    for path in [
        victim_path,
        provider_path,
        poison_paths[0].clone(),
        poison_paths[1].clone(),
    ] {
        let _ = std::fs::remove_dir_all(path);
    }
}
