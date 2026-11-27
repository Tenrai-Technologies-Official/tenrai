//! Keep the pinned session through a status refresh while replaying a snapshot tail.

use crate::{
    StorageCapability,
    chain::engine::tests::directory,
    identity::mldsa::load_or_create_mldsa_identity,
    p2p::{
        identity::load_or_create_host_key,
        resync_tests::{peer_entry, seed_with_work, spawn_swarm, stop},
        staged_tail_client::{StagedTailClient, StagedTailError, TailHello},
        swarm::{SYNC_ANTI_ENTROPY_INTERVAL, trace},
        swarm_socket_tests::{Transport, exclusive, identity, listen_addr, open, runtime},
    },
};
use std::time::Duration;

#[test]
fn a_tail_session_outlasts_the_peers_status_refresh() {
    let _guard = exclusive();
    let server_path = directory("tail-refresh-server");
    let client_path = directory("tail-refresh-client");
    let expected = seed_with_work(&server_path);
    trace::reset();

    let runtime = runtime();
    let outcome = runtime.block_on(async {
        let server_listen = listen_addr(Transport::Tcp);
        let server = open(&server_path);
        let server_peer = identity(&server_path).peer_id;
        let chain_id = server.chain_id().expect("server chain ID");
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
            server.rules().expect("server rules"),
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

        let hello = tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                match client.hello(server_peer).await {
                    Err(StagedTailError::Busy | StagedTailError::Unavailable) => {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                    answered => return answered,
                }
            }
        })
        .await
        .unwrap_or(Err(StagedTailError::Unavailable));
        // The peer refreshes the session's status once in this wait.
        tokio::time::sleep(SYNC_ANTI_ENTROPY_INTERVAL + Duration::from_secs(5)).await;
        let cuts = client
            .cuts(server_peer, expected.height(), previous, 1)
            .await;
        let trace = trace::tail(server_peer, 64);
        stop(server_swarm).await;
        (hello, cuts, trace)
    });
    runtime.shutdown_timeout(Duration::from_secs(5));
    let _ = std::fs::remove_dir_all(&server_path);
    let _ = std::fs::remove_dir_all(&client_path);

    let (hello, cuts, trace) = outcome;
    assert!(hello.is_ok(), "the tail session opens: {hello:?}");
    assert!(
        trace.iter().any(|entry| entry.contains("AntiEntropy")),
        "the peer refreshed the session's status: {trace:?}"
    );
    assert!(
        matches!(&cuts, Ok(cuts) if cuts.len() == 1),
        "the tail request after the refresh: {:?}; server trace: {trace:?}",
        cuts.as_ref().map(Vec::len)
    );
}
