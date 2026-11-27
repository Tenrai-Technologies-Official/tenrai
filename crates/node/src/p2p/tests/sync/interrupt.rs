use crate::chain::engine::tests::directory;
use crate::p2p::resync_tests::{
    CATCH_UP, Resumed, finished, never_accused, open, peer_entry, reach, reopen, seed_with_work,
    seeded_roots, spawn_swarm, stop,
};
use crate::p2p::swarm::trace;
use crate::p2p::swarm_socket_tests::{Transport, exclusive, identity, listen_addr, runtime};
use std::time::Duration;

const CUTS_IN_FLIGHT: &str = "SyncRequestSent          Cuts";
const WORK_IN_FLIGHT: &str = "GetWorkSent";
const CUT_APPLIED: &str = "CutApplied";

#[derive(Clone, Copy)]
enum Cut {
    Client,
    Server,
}

async fn wait_for(peer: libp2p::PeerId, needle: &str, budget: Duration) -> bool {
    tokio::time::timeout(budget, async {
        loop {
            if trace::tail(peer, 2048)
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

fn interrupted_at(transport: Transport, label: &str, needle: &str, cut: Cut) -> Resumed {
    let server_path = directory(&format!("{label}-server"));
    let client_path = directory(&format!("{label}-client"));
    let expected = seed_with_work(&server_path);
    let expected_roots = seeded_roots(&server_path);
    let client_peer = identity(&client_path).peer_id;
    let peers = [identity(&server_path).peer_id, client_peer];
    trace::reset();

    let runtime = runtime();
    let outcome = runtime.block_on(async {
        let server_listen = listen_addr(transport);
        let entry = peer_entry(&server_path, &server_listen);
        let mut server = spawn_swarm(
            open(&server_path),
            server_path.clone(),
            server_listen.clone(),
            Vec::new(),
            "bootstrap",
        );
        tokio::time::sleep(Duration::from_millis(300)).await;

        let mut client = open(&client_path);
        let mut client_swarm = spawn_swarm(
            client.clone(),
            client_path.clone(),
            listen_addr(transport),
            vec![entry.clone()],
            "standard",
        );
        let saw = wait_for(client_peer, needle, CATCH_UP).await;

        match cut {
            Cut::Client => {
                stop(client_swarm).await;
                client = {
                    drop(client);
                    reopen(&client_path).await
                };
                client_swarm = spawn_swarm(
                    client.clone(),
                    client_path.clone(),
                    listen_addr(transport),
                    vec![entry],
                    "standard",
                );
            }
            Cut::Server => {
                stop(server).await;
                server = spawn_swarm(
                    reopen(&server_path).await,
                    server_path.clone(),
                    server_listen,
                    Vec::new(),
                    "bootstrap",
                );
            }
        }

        let reached = reach(&client, expected.height(), CATCH_UP).await;
        let outcome = finished(&client);
        stop(client_swarm).await;
        stop(server).await;
        (saw, reached, outcome)
    });
    runtime.shutdown_timeout(Duration::from_secs(5));

    let _ = std::fs::remove_dir_all(&server_path);
    let _ = std::fs::remove_dir_all(&client_path);
    assert!(outcome.0, "the run never reached {needle}");
    never_accused(&peers);
    assert!(
        outcome.1,
        "the interrupted client stalled at {} of {}",
        outcome.2.head.height(),
        expected.height()
    );
    assert_eq!(outcome.2.head, expected);
    assert_eq!(outcome.2.roots, expected_roots);
    outcome.2
}

fn peer_switch(transport: Transport, label: &str) -> Resumed {
    let first_path = directory(&format!("{label}-first"));
    let second_path = directory(&format!("{label}-second"));
    let client_path = directory(&format!("{label}-client"));
    let expected = seed_with_work(&first_path);
    let expected_roots = seeded_roots(&first_path);
    crate::p2p::swarm_socket_tests::copy_store(&first_path, &second_path);
    let client_peer = identity(&client_path).peer_id;
    let peers = [
        identity(&first_path).peer_id,
        identity(&second_path).peer_id,
        client_peer,
    ];
    trace::reset();

    let runtime = runtime();
    let outcome = runtime.block_on(async {
        let first_listen = listen_addr(transport);
        let second_listen = listen_addr(transport);
        let first_entry = peer_entry(&first_path, &first_listen);
        let second_entry = peer_entry(&second_path, &second_listen);
        let first = spawn_swarm(
            open(&first_path),
            first_path.clone(),
            first_listen,
            Vec::new(),
            "bootstrap",
        );
        let second = spawn_swarm(
            open(&second_path),
            second_path.clone(),
            second_listen,
            Vec::new(),
            "bootstrap",
        );
        tokio::time::sleep(Duration::from_millis(300)).await;

        let client = open(&client_path);
        let client_swarm = spawn_swarm(
            client.clone(),
            client_path.clone(),
            listen_addr(transport),
            vec![first_entry, second_entry],
            "standard",
        );
        let saw = wait_for(client_peer, WORK_IN_FLIGHT, CATCH_UP).await;
        stop(first).await;

        let reached = reach(&client, expected.height(), CATCH_UP).await;
        let outcome = finished(&client);
        stop(client_swarm).await;
        stop(second).await;
        (saw, reached, outcome)
    });
    runtime.shutdown_timeout(Duration::from_secs(5));

    for path in [&first_path, &second_path, &client_path] {
        let _ = std::fs::remove_dir_all(path);
    }
    assert!(outcome.0, "the client never started fetching bodies");
    never_accused(&peers);
    assert!(
        outcome.1,
        "the client stalled at {} of {} after its peer went away",
        outcome.2.head.height(),
        expected.height()
    );
    assert_eq!(outcome.2.head, expected);
    assert_eq!(outcome.2.roots, expected_roots);
    outcome.2
}

#[test]
fn a_restart_with_a_range_request_in_flight_resumes() {
    let _guard = exclusive();
    interrupted_at(Transport::Tcp, "cut-restart", CUTS_IN_FLIGHT, Cut::Client);
}

#[test]
fn a_restart_with_bodies_in_flight_resumes() {
    let _guard = exclusive();
    interrupted_at(Transport::Tcp, "work-restart", WORK_IN_FLIGHT, Cut::Client);
}

#[test]
fn a_restart_right_after_a_cut_was_applied_resumes() {
    let _guard = exclusive();
    interrupted_at(Transport::Tcp, "applied-restart", CUT_APPLIED, Cut::Client);
}

#[test]
fn a_disconnect_during_a_range_request_recovers() {
    let _guard = exclusive();
    interrupted_at(Transport::Tcp, "cut-drop", CUTS_IN_FLIGHT, Cut::Server);
}

#[test]
fn a_disconnect_during_a_body_request_recovers() {
    let _guard = exclusive();
    interrupted_at(Transport::Tcp, "work-drop", WORK_IN_FLIGHT, Cut::Server);
}

#[test]
fn a_peer_that_disappears_mid_range_is_replaced_by_another() {
    let _guard = exclusive();
    peer_switch(Transport::Tcp, "switch");
}
