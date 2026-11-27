//! A block a node held while a peer was away reaches that peer when it connects: no announcement
//! told it of the block, and no proposer names a block that too few validators hold.

use crate::p2p::compact_admission_tests::Node;
use crate::p2p::compact_relay_tests::{holds, met};
use crate::p2p::compact_work::LiveWork;
use crate::p2p::host::{Acceptance, LiveWorkAdmission};
use crate::p2p::resync_tests::{never_accused, peer_entry, spawn_swarm, stop};
use crate::p2p::swarm_socket_tests::{Transport, exclusive, identity, listen_addr, runtime};
use std::time::Duration;

#[test]
fn a_block_held_while_a_peer_was_away_reaches_it_when_it_connects() {
    let _guard = exclusive();
    let (mut source, first) = Node::funded("pending-work-source").twin("pending-work-first");
    let (first, late) = first.twin("pending-work-late");
    let block = source.peer_block(Vec::new());
    let block_id = block.header.block_id();
    let (source_host, source_engine, source_path, _) = source.host();
    let (first_host, first_engine, first_path, _) = first.host();
    let (late_host, late_engine, late_path, _) = late.host();
    let peers = [
        identity(&source_path).peer_id,
        identity(&first_path).peer_id,
        identity(&late_path).peer_id,
    ];

    let runtime = runtime();
    let arrived = runtime.block_on(async {
        let source_listen = listen_addr(Transport::Quic);
        let first_listen = listen_addr(Transport::Quic);
        let late_listen = listen_addr(Transport::Quic);
        let source_entry = peer_entry(&source_path, &source_listen);
        let first_entry = peer_entry(&first_path, &first_listen);
        let source_swarm = spawn_swarm(
            source_host.clone(),
            source_path.clone(),
            source_listen,
            vec![first_entry],
            "standard",
        );
        let first_swarm = spawn_swarm(
            first_host.clone(),
            first_path.clone(),
            first_listen,
            vec![source_entry.clone()],
            "standard",
        );
        assert!(met(&source_host).await, "the first two nodes never met");
        assert!(matches!(
            source_host.try_submit_live_work(LiveWork::Full(block)),
            LiveWorkAdmission::Accepted(Acceptance::Accepted)
        ));
        assert!(
            holds(&first_host, block_id).await,
            "the connected peer never got the block"
        );

        // The announcement went out before this node came: it hears of the block only if
        // someone tells it of what is pending.
        let late_swarm = spawn_swarm(
            late_host.clone(),
            late_path.clone(),
            late_listen,
            vec![source_entry],
            "standard",
        );
        assert!(met(&late_host).await, "the late node never met the others");
        let arrived = holds(&late_host, block_id).await;
        stop(late_swarm).await;
        stop(first_swarm).await;
        stop(source_swarm).await;
        arrived
    });
    runtime.shutdown_timeout(Duration::from_secs(5));
    assert!(
        arrived,
        "the node that connected late never got the pending block"
    );
    never_accused(&peers);

    drop((source_host, source_engine, first_host, first_engine));
    drop((late_host, late_engine));
    for path in [&source_path, &first_path, &late_path] {
        let _ = std::fs::remove_dir_all(path);
    }
}
