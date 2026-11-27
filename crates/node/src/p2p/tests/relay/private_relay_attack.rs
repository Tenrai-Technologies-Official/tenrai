//! Peers flood a node over real connections with offers of private items nobody has, name the items of
//! an honest peer before it does, and send none of them: the honest items arrive all the same, and the
//! node stays up.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::chain::engine::tests::directory;
use crate::chain::engine::{CutEngine, EngineLock};
use crate::p2p::host::{NodeHost, PrivateLie, PrivateLies};
use crate::p2p::private_relay_tests::{ACTIVATION, open, private_manifest, registration};
use crate::p2p::resync_tests::{never_accused, peer_entry, reach, spawn_swarm, stop};
use crate::p2p::swarm::{PRIVATE_OFFERS_FOR_TEST, trace};
use crate::p2p::swarm_socket_tests::{Transport, exclusive, identity, listen_addr, runtime};
use tenrai_traidag::tsp2::cut_items::Tsp2ItemId;

/// Two of them name the same new items each, so that no peer alone offers them.
const LIARS: usize = 10;
const LIES: [PrivateLie; 3] = [
    PrivateLie::SendNothing,
    PrivateLie::Refuse,
    PrivateLie::NeverAnswer,
];
const MEET: Duration = Duration::from_secs(60);
const ARRIVE: Duration = Duration::from_secs(30);
const REGISTRATIONS: u8 = 8;

type Shared = Arc<EngineLock<CutEngine>>;

fn shared(engine: CutEngine) -> (Shared, NodeHost) {
    let engine = Arc::new(EngineLock::new(engine));
    let host = NodeHost::new(Arc::clone(&engine));
    (engine, host)
}

fn pooled(engine: &Shared) -> usize {
    engine.read().unwrap().private_pool_counts().1
}

async fn until(budget: Duration, mut reached: impl FnMut() -> bool) -> bool {
    tokio::time::timeout(budget, async {
        while !reached() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .is_ok()
}

fn authenticated(host: &NodeHost, peers: &[libp2p::PeerId]) -> usize {
    let status = host.network_status();
    peers
        .iter()
        .filter(|peer| {
            status
                .peers
                .iter()
                .any(|known| known.authenticated && known.peer_id == peer.to_string())
        })
        .count()
}

#[test]
fn honest_registrations_reach_a_node_that_lying_peers_flood() {
    let _guard = exclusive();
    crate::p2p::swarm_socket_tests::trace();
    let manifest = private_manifest();
    let path = |name: &str| directory(&format!("private-attack-{name}"));
    let (victim_path, honest_path) = (path("victim"), path("honest"));
    let liar_paths: Vec<PathBuf> = (0..LIARS)
        .map(|index| path(&format!("liar{index}")))
        .collect();
    let (mut victim, mut honest) = (open(&victim_path, &manifest), open(&honest_path, &manifest));
    for _ in 1..=ACTIVATION {
        victim
            .apply_certified_cut(honest.advance_detailed().unwrap().payload)
            .unwrap();
    }
    let signed: Vec<Vec<u8>> = (0..REGISTRATIONS)
        .map(|entropy| registration(&honest, 0x20 + entropy))
        .collect();
    let (victim, victim_host) = shared(victim);
    let (honest, honest_host) = shared(honest);
    let names: Vec<Tsp2ItemId> = signed
        .iter()
        .map(|signed| {
            let frame = crate::chain::private_tests::registration_frame(signed).unwrap();
            Tsp2ItemId::Registration(frame.id())
        })
        .collect();
    let liars: Vec<NodeHost> = (0_u8..)
        .zip(&liar_paths)
        .map(|(index, path)| {
            let (_, host) = shared(open(path, &manifest));
            host.lie_about_private_items_for_test(PrivateLies {
                answer: LIES[usize::from(index) % LIES.len()],
                group: index / 2,
                names: names.clone(),
            });
            host
        })
        .collect();
    let liar_peers: Vec<_> = liar_paths
        .iter()
        .map(|path| identity(path).peer_id)
        .collect();
    let (victim_peer, honest_peer) = (
        identity(&victim_path).peer_id,
        identity(&honest_path).peer_id,
    );

    trace::reset();
    let runtime = runtime();
    runtime.block_on(async {
        let (listen, honest_listen) = (listen_addr(Transport::Quic), listen_addr(Transport::Quic));
        let victim_entry = peer_entry(&victim_path, &listen);
        let victim_job = spawn_swarm(
            victim_host.clone(),
            victim_path.clone(),
            listen,
            vec![peer_entry(&honest_path, &honest_listen)],
            "standard",
        );
        let mut liar_jobs: Vec<_> = liars
            .iter()
            .zip(&liar_paths)
            .map(|(host, path)| {
                spawn_swarm(
                    host.clone(),
                    path.clone(),
                    listen_addr(Transport::Quic),
                    vec![victim_entry.clone()],
                    "standard",
                )
            })
            .collect();
        assert!(
            until(MEET, || authenticated(&victim_host, &liar_peers) == LIARS).await,
            "{} of {LIARS} lying peers connected",
            authenticated(&victim_host, &liar_peers)
        );
        // Some of what they offer is withdrawn whenever one of them was asked and did not send it.
        let flooded = (LIARS - 2) * PRIVATE_OFFERS_FOR_TEST;
        let full = || victim_host.private_offers_for_test() >= flooded;
        assert!(
            until(MEET, full).await,
            "the lying peers offer all they can: {} of {flooded}",
            victim_host.private_offers_for_test()
        );
        // The honest peer comes after them.
        let honest_job = spawn_swarm(
            honest_host.clone(),
            honest_path.clone(),
            honest_listen,
            vec![victim_entry],
            "standard",
        );
        assert!(until(MEET, || authenticated(&victim_host, &[honest_peer]) == 1).await);
        let mut waits = Vec::new();
        for (index, signed) in signed.iter().enumerate() {
            assert!(until(ARRIVE, full).await, "the flood goes on");
            honest
                .read()
                .unwrap()
                .admit_private_registration(signed)
                .unwrap();
            let offered = Instant::now();
            assert!(
                until(ARRIVE, || pooled(&victim) > index).await,
                "registration {index} never reached the flooded node; the others took {waits:?} ms"
            );
            waits.push(offered.elapsed().as_millis());
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        println!("registrations came after {waits:?} ms among {LIARS} lying peers");
        assert_eq!(
            authenticated(&victim_host, &liar_peers),
            LIARS,
            "the flood went on to the end"
        );
        assert!(!victim_job.is_finished(), "the flooded node runs on");

        // It follows a cut that names what came.
        let head = honest.write().unwrap().advance().unwrap();
        assert!(reach(&victim_host, head.height(), ARRIVE).await);
        assert_eq!(pooled(&victim), 0);

        for job in liar_jobs.drain(..) {
            stop(job).await;
        }
        assert!(
            until(MEET, || victim_host.private_offers_for_test() == 0).await,
            "their offers leave with them: {}",
            victim_host.private_offers_for_test()
        );
        assert!(!victim_job.is_finished());
        stop(honest_job).await;
        stop(victim_job).await;
    });
    runtime.shutdown_timeout(Duration::from_secs(5));
    never_accused(&[victim_peer, honest_peer]);
    {
        let (victim, honest) = (victim.read().unwrap(), honest.read().unwrap());
        assert_eq!(
            victim.chain().finalized_head().unwrap(),
            honest.chain().finalized_head().unwrap()
        );
        assert_eq!(
            victim.private_records_from(0, 16).unwrap().len(),
            usize::from(REGISTRATIONS)
        );
    }
    drop((victim, victim_host, honest, honest_host, liars));
    for path in liar_paths.iter().chain([&victim_path, &honest_path]) {
        let _ = std::fs::remove_dir_all(path);
    }
}
