//! Exact inventory hints select bodies; the genuine cut plan still verifies and executes them.
use super::*;
use crate::{chain::engine::tests::engine, p2p::swarm_socket_tests::open};

#[test]
#[ignore = "authenticated TCP complementary body catchup with the higher QC source unable to serve bodies; run serially"]
fn complementary_lower_head_full_nodes_complete_verified_sync_without_body_help_from_the_qc_source()
{
    let _guard = exclusive();
    std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(run)
        .unwrap()
        .join()
        .unwrap();
}

fn run() {
    let source_path = directory("sync-complement-source");
    let paths = [
        directory("sync-complement-a"),
        directory("sync-complement-b"),
    ];
    let mut producer = engine(&source_path);
    let first = advance_with_receipt(&mut producer).payload;
    mine_to(&mut producer, 2, [7; 40], 0);
    mine_to(&mut producer, 2, [8; 40], 1);
    let next = advance_with_receipt(&mut producer).payload;
    assert_eq!(next.registrations.len(), 2);
    let target = producer.chain().finalized_head().unwrap();
    drop(producer);
    let rt = runtime();
    rt.block_on(async {
        let source = open(&source_path);
        let nodes = [open(&paths[0]), open(&paths[1])];
        let ids = next
            .registrations
            .iter()
            .map(|work| work.header.block_id())
            .collect::<Vec<_>>();
        for (index, node) in nodes.iter().enumerate() {
            node.submit_cut(first.announcement()).unwrap();
            let work = &next.registrations[index];
            node.submit_live_work(work.header.clone(), work.body.clone())
                .unwrap();
            // This real read barrier holds both genuine runner plans active before either can finish.
            node.pause_history_work_for_test(true);
        }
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
                vec![source_peer.clone(), peers[1].clone()],
                "standard",
                false,
            ),
            server(
                nodes[1].clone(),
                paths[1].clone(),
                addresses[2].clone(),
                vec![source_peer, peers[0].clone()],
                "standard",
                false,
            ),
        ];
        backlog(&nodes, &peers, &jobs).await;
        for node in &nodes {
            assert_eq!(
                node.head().unwrap().height(),
                first.candidate.commitment().height()
            );
            assert_eq!(node.verified_sync_height(), Some(target.height()));
            assert!(!crate::api::sync_status(node, node.head().unwrap().height()).synced);
        }
        assert_eq!(nodes[0].has_work(&ids).unwrap(), [true, false]);
        assert_eq!(nodes[1].has_work(&ids).unwrap(), [false, true]);
        for node in &nodes {
            node.pause_history_work_for_test(false);
        }
        // The higher source remains unable to serve either canonical or compact bodies.
        // Only the two lower-head peers hold the complementary valid work.
        for node in &nodes {
            assert!(reach(node, target.height(), Duration::from_secs(60)).await);
            assert_eq!(
                node.finalized_roots().unwrap(),
                source.finalized_roots().unwrap()
            );
            assert_eq!(node.head().unwrap(), target);
        }
        assert!(matches!(
            source.works(&ids),
            Err(crate::p2p::host::HostError::Busy)
        ));
        assert!(jobs.iter().all(|job| !job.is_finished()));
        for job in jobs {
            job.abort();
            let _ = job.await;
        }
    });
    drop(rt);
    for path in [source_path, paths[0].clone(), paths[1].clone()] {
        let _ = std::fs::remove_dir_all(path);
    }
}
