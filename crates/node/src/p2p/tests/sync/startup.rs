use crate::chain::engine::tests::directory;
use crate::p2p::swarm::trace;
use crate::p2p::swarm::{SwarmPeer, run_public_swarm};
use crate::p2p::swarm_socket_tests::{
    Transport, config, exclusive, identity, listen_addr, open, pinned, runtime, seed,
};
use std::path::PathBuf;
use std::time::Duration;

// Followers arm within a fraction of a second; the margin covers a test machine whose
// disk stalls for seconds while the whole suite runs.
const ARM_TIMEOUT: Duration = Duration::from_secs(60);
const FOLLOWERS: usize = 3;

fn armed(peer: libp2p::PeerId) -> bool {
    trace::tail(peer, 512)
        .iter()
        .any(|line| line.contains("SyncRequestSent") && line.contains("Cuts"))
}

struct Arming {
    armed: Vec<bool>,
    last: Vec<Vec<String>>,
}

fn arm_followers(transport: Transport, label: &str) -> Arming {
    let server_path = directory(&format!("{label}-server"));
    let expected = seed(&server_path, 4);
    let server_identity = identity(&server_path);
    let server_listen = listen_addr(transport);
    let peer = SwarmPeer {
        peer_id: server_identity.peer_id,
        node_identity: server_identity.node_identity,
        addresses: vec![pinned(&server_listen, server_identity.peer_id)],
    };

    let follower_paths: Vec<PathBuf> = (0..FOLLOWERS)
        .map(|index| directory(&format!("{label}-follower{index}")))
        .collect();
    let follower_ids: Vec<_> = follower_paths
        .iter()
        .map(|path| identity(path).peer_id)
        .collect();

    trace::reset();
    let runtime = runtime();
    let armed = runtime.block_on(async {
        let server = open(&server_path);
        let server_dir = server_path.clone();
        tokio::spawn(async move {
            let _ = run_public_swarm(
                server,
                server_dir,
                config(vec![server_listen], Vec::new(), "bootstrap", false),
            )
            .await;
        });
        tokio::time::sleep(Duration::from_millis(300)).await;

        for path in &follower_paths {
            let host = open(path);
            let dir = path.clone();
            let settings = config(
                vec![listen_addr(transport)],
                vec![peer.clone()],
                "standard",
                true,
            );
            tokio::spawn(async move {
                let _ = run_public_swarm(host, dir, settings).await;
            });
        }

        let _ = tokio::time::timeout(ARM_TIMEOUT, async {
            loop {
                if follower_ids.iter().copied().all(armed) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await;
        follower_ids
            .iter()
            .copied()
            .map(|peer| (armed(peer), trace::tail(peer, 12)))
            .collect::<Vec<_>>()
    });
    runtime.shutdown_timeout(Duration::from_secs(2));

    let _ = expected;
    let _ = std::fs::remove_dir_all(&server_path);
    for path in &follower_paths {
        let _ = std::fs::remove_dir_all(path);
    }
    Arming {
        armed: armed.iter().map(|(armed, _)| *armed).collect(),
        last: armed.into_iter().map(|(_, last)| last).collect(),
    }
}

fn report(round: usize, result: &Arming) -> String {
    let mut lines = vec![format!("round {round} left a follower unarmed")];
    for (index, armed) in result.armed.iter().enumerate() {
        lines.push(format!("follower{index} armed={armed}"));
        if !armed {
            lines.extend(result.last[index].iter().map(|line| format!("  {line}")));
        }
    }
    lines.join("\n")
}

fn every_follower_arms(transport: Transport, label: &str, rounds: usize) {
    let _guard = exclusive();
    for round in 0..rounds {
        let result = arm_followers(transport, &format!("{label}-{round}"));
        assert!(
            result.armed.iter().all(|armed| *armed),
            "{}",
            report(round, &result)
        );
    }
}

#[test]
fn three_followers_all_reach_their_first_range_request_over_tcp() {
    every_follower_arms(Transport::Tcp, "arm-tcp", 3);
}

#[test]
fn three_followers_all_reach_their_first_range_request_over_quic() {
    every_follower_arms(Transport::Quic, "arm-quic", 3);
}

#[test]
#[ignore = "startup race test; run with --ignored --test-threads=1"]
fn the_startup_path_survives_repetition() {
    every_follower_arms(Transport::Tcp, "arm-stress", 50);
}
