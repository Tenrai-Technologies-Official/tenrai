use super::*;
use crate::chain::engine::EngineLock;
use libp2p::{Multiaddr, PeerId, multiaddr::Protocol};

#[test]
#[ignore = "acceptance: a pruned snapshot provider and a fresh node over QUIC"]
fn a_fresh_node_bootstraps_from_a_dns_only_pruned_seed() {
    let _guard = exclusive();
    trace();
    on_a_node_stack(|| {
        trust();
        let storage = kinds()[2].1;
        let provider = source_of("dns-seed", storage, None, 2);
        let client = directory("kinds-dns-client");
        runtime().block_on(start_from_dns_seed(&provider, &client, storage));
        let _ = std::fs::remove_dir_all(&client);
        let _ = std::fs::remove_dir_all(&provider);
    });
}

async fn start_from_dns_seed(dir: &Path, client: &Path, storage: StorageConfig) {
    let funded = funded();
    let chain = ChainStore::open_with_storage_mode(dir, &funded.manifest, storage).unwrap();
    assert!(chain.storage_status().unwrap().body_history_floor > 1);
    assert!(!crate::peer_book_path(client).exists());
    let source = NodeHost::new(Arc::new(EngineLock::new(
        CutEngine::new(chain, seats()).unwrap(),
    )));

    let listen = listen_addr(Transport::Quic);
    let port = quic_port(&listen);
    let mut provider = config(vec![listen], vec![], "bootstrap", true);
    provider.serve_snapshot_packages(dir.join(PACKAGES));
    let swarm = spawn_quic_swarm(&source, dir, provider);
    wait_for_quic_listener(port).await;

    let mut settings = config(
        vec![listen_addr(Transport::Quic)],
        vec![],
        "standard",
        false,
    );
    settings.address_peers.push(crate::AddressPeer {
        addresses: vec![
            format!("/dns4/localhost/udp/{port}/quic-v1")
                .parse()
                .unwrap(),
        ],
        sync: false,
    });
    let (rules, genesis) = funded.manifest.build().unwrap();
    let started = crate::try_start_configured_peer_snapshot(
        client,
        rules,
        genesis,
        storage,
        &settings,
        options(),
    )
    .await
    .unwrap()
    .expect("a fresh node can recover from the seed's DNS address alone");
    let node = NodeHost::new(started.into_parts().0);
    let snapshot = node
        .chain_store()
        .unwrap()
        .recovery_snapshot_anchor()
        .expect("the node installed a verified snapshot");
    assert!(snapshot.height() > 0);

    let (running, path) = (node.clone(), client.to_path_buf());
    let syncing = tokio::spawn(async move {
        run_public_swarm(running, path, settings)
            .await
            .expect("the client swarm runs");
    });
    let live = source.produce().expect("the source produces");
    assert!(reach(&node, live.height(), SYNCED).await);
    assert_eq!(finished(&node).head, live);
    assert_eq!(finished(&node).roots, finished(&source).roots);
    stop(syncing).await;
    stop(swarm).await;
}

#[test]
#[ignore = "acceptance: a full seed inbox, peer directory and pruned snapshot over QUIC"]
fn a_fresh_node_recovers_via_the_seed_directory_when_inbound_is_full() {
    let _guard = exclusive();
    trace();
    on_a_node_stack(|| {
        trust();
        let storage = kinds()[2].1;
        let provider = source_of("directory-provider", storage, None, 2);
        let seed = directory("directory-full-seed");
        let occupied = directory("directory-occupied-slot");
        let fresh = directory("directory-fresh-client");
        runtime().block_on(start_from_full_seed(
            &provider, &seed, &occupied, &fresh, storage,
        ));
        for path in [provider, seed, occupied, fresh] {
            let _ = std::fs::remove_dir_all(path);
        }
    });
}

async fn start_from_full_seed(
    provider_dir: &Path,
    seed_dir: &Path,
    occupied_dir: &Path,
    fresh_dir: &Path,
    storage: StorageConfig,
) {
    let funded = funded();
    let open = |path: &Path| {
        let chain = ChainStore::open_with_storage_mode(path, &funded.manifest, storage).unwrap();
        NodeHost::new(Arc::new(EngineLock::new(
            CutEngine::new(chain, Vec::new()).unwrap(),
        )))
    };
    let provider = open(provider_dir);
    assert!(
        provider
            .chain_store()
            .unwrap()
            .storage_status()
            .unwrap()
            .body_history_floor
            > 1
    );
    let provider_listen = listen_addr(Transport::Quic);
    let provider_port = quic_port(&provider_listen);
    let provider_peer = peer_entry(&provider_dir.to_path_buf(), &provider_listen);
    let mut provider_config = config(vec![provider_listen], vec![], "bootstrap", true);
    provider_config.serve_snapshot_packages(provider_dir.join(PACKAGES));
    let provider_swarm = spawn_quic_swarm(&provider, provider_dir, provider_config);
    wait_for_quic_listener(provider_port).await;

    let seed = open(seed_dir);
    let seed_listen = listen_addr(Transport::Quic);
    let seed_port = quic_port(&seed_listen);
    let directory_port = quic_port(&listen_addr(Transport::Quic));
    let seed_peer = peer_entry(&seed_dir.to_path_buf(), &seed_listen);
    let mut seed_config = config(
        vec![seed_listen.clone()],
        vec![provider_peer.clone()],
        "bootstrap",
        true,
    );
    seed_config
        .configure_capacity("bootstrap", Some(1), None)
        .unwrap();
    seed_config.set_seed_directory_port_for_test(directory_port);
    let seed_swarm = spawn_quic_swarm(&seed, seed_dir, seed_config);
    wait_for_quic_listener(seed_port).await;
    wait_for_quic_listener(directory_port).await;
    wait_for_authenticated_peer(&seed, provider_peer.peer_id, true).await;

    let occupied = open(occupied_dir);
    let occupied_listen = listen_addr(Transport::Quic);
    let occupied_peer = peer_entry(&occupied_dir.to_path_buf(), &occupied_listen);
    let occupied_config = config(vec![occupied_listen], vec![seed_peer], "standard", true);
    let occupied_swarm = spawn_quic_swarm(&occupied, occupied_dir, occupied_config);
    wait_for_authenticated_peer(&seed, occupied_peer.peer_id, false).await;

    assert!(!crate::peer_book_path(fresh_dir).exists());
    let mut fresh_config = config(vec![listen_addr(Transport::Quic)], vec![], "standard", true);
    fresh_config.address_peers.push(crate::AddressPeer {
        addresses: vec![seed_listen],
        sync: false,
    });
    fresh_config.set_seed_directory_port_for_test(directory_port);
    let (rules, genesis) = funded.manifest.build().unwrap();
    let started = crate::try_start_configured_peer_snapshot(
        fresh_dir,
        rules,
        genesis,
        storage,
        &fresh_config,
        options(),
    )
    .await
    .unwrap()
    .expect("the new node reaches a snapshot provider through the directory");
    let fresh = NodeHost::new(started.into_parts().0);
    assert!(
        fresh
            .chain_store()
            .unwrap()
            .recovery_snapshot_anchor()
            .is_some()
    );
    assert_eq!(finished(&fresh).head, finished(&provider).head);
    assert_eq!(finished(&fresh).roots, finished(&provider).roots);
    assert!(authenticated_peer(&seed, occupied_peer.peer_id, false));

    stop(occupied_swarm).await;
    stop(seed_swarm).await;
    stop(provider_swarm).await;
}

fn spawn_quic_swarm(
    node: &NodeHost,
    dir: &Path,
    mut settings: crate::PublicP2pConfig,
) -> tokio::task::JoinHandle<()> {
    settings.quic_only = true;
    let (node, dir) = (node.clone(), dir.to_path_buf());
    tokio::spawn(async move {
        run_public_swarm(node, dir, settings)
            .await
            .expect("the QUIC test swarm runs");
    })
}

fn quic_port(address: &Multiaddr) -> u16 {
    address
        .iter()
        .find_map(|protocol| match protocol {
            Protocol::Udp(port) => Some(port),
            _ => None,
        })
        .expect("a QUIC address has a UDP port")
}

async fn wait_for_quic_listener(port: u16) {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match std::net::UdpSocket::bind(("127.0.0.1", port)) {
                Ok(probe) => {
                    drop(probe);
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => break,
                Err(error) => panic!("cannot check QUIC listen port: {error}"),
            }
        }
    })
    .await
    .expect("the swarm listens on QUIC");
}

fn authenticated_peer(node: &NodeHost, peer: PeerId, outbound: bool) -> bool {
    let peer_id = peer.to_string();
    node.network_status().peers.iter().any(|entry| {
        entry.peer_id == peer_id && entry.authenticated && entry.outbound == Some(outbound)
    })
}

async fn wait_for_authenticated_peer(node: &NodeHost, peer: PeerId, outbound: bool) {
    tokio::time::timeout(Duration::from_secs(10), async {
        while !authenticated_peer(node, peer, outbound) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the test peer authenticates");
}

/// Nodes that keep only recent history carry a network by themselves: a new node starts from one of
/// them and syncs on, and when that source goes away the other one brings it to the head.
#[test]
#[ignore = "acceptance: real swarms on short days; minutes in a release build"]
fn pruned_nodes_alone_carry_a_new_node_and_it_survives_the_loss_of_its_source() {
    let _guard = exclusive();
    trace();
    on_a_node_stack(|| {
        trust();
        let storage = kinds()[2].1;
        let built = source("pruned-first", storage, None);
        let second_dir = directory("kinds-pruned-second");
        copy_tree(&built, &second_dir);
        for (client_kind, client_storage) in kinds() {
            let first = directory(&format!("kinds-pruned-first-{client_kind}"));
            let second = directory(&format!("kinds-pruned-second-{client_kind}"));
            let client = directory(&format!("kinds-pruned-client-{client_kind}"));
            copy_tree(&built, &first);
            copy_tree(&second_dir, &second);
            runtime().block_on(two_sources(
                &first,
                &second,
                storage,
                &client,
                client_storage,
            ));
            eprintln!("{client_kind} from pruned nodes alone: PASS");
            for path in [&first, &second, &client] {
                let _ = std::fs::remove_dir_all(path);
            }
        }
        let _ = std::fs::remove_dir_all(&built);
        let _ = std::fs::remove_dir_all(&second_dir);
    });
}

async fn two_sources(
    first: &Path,
    second: &Path,
    storage: StorageConfig,
    client: &Path,
    client_storage: StorageConfig,
) {
    let funded = funded();
    let (rules, genesis) = funded.manifest.build().unwrap();

    let producer = serve(first, storage, &[]).await;
    let follower = serve(second, storage, std::slice::from_ref(&producer.peer)).await;
    let began_with = try_start_compiled_mainnet_peer_bootstrap(
        client,
        rules,
        genesis,
        client_storage,
        vec![producer.peer.clone(), follower.peer.clone()],
        options(),
    )
    .await
    .unwrap()
    .expect("a pruned node serves its package");
    let node = NodeHost::new(began_with.into_parts().0);
    let settings = config(
        vec![listen_addr(Transport::Tcp)],
        vec![producer.peer.clone(), follower.peer.clone()],
        "standard",
        true,
    );
    let (running, path) = (node.clone(), client.to_path_buf());
    let syncing = tokio::spawn(async move {
        let _ = run_public_swarm(running, path, settings).await;
    });
    for _ in 0..LIVE_CUTS {
        producer.node.produce().expect("the source produces");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let until = producer.node.head().unwrap().height();
    assert!(
        reach(&follower.node, until, SYNCED).await,
        "the second source follows to {until}"
    );

    // The source this node may be syncing from goes away.
    stop(producer.swarm).await;
    assert!(
        reach(&node, until, SYNCED).await,
        "the other source brings it to {until}"
    );
    assert_eq!(
        finished(&node).roots,
        finished(&follower.node).roots,
        "the same state"
    );
    stop(syncing).await;
    stop(follower.swarm).await;
}

/// A node goes on serving when its stored links start far below the cuts it kept: what it checks
/// again before it serves a package must not need them.
#[test]
#[ignore = "acceptance: ten days of cuts; ten minutes in a release build"]
fn a_source_serves_long_after_it_let_go_of_the_cuts_its_newest_links_start_from() {
    let _guard = exclusive();
    trace();
    on_a_node_stack(|| {
        trust();
        let storage = kinds()[2].1;
        let built = source_of("long-path", storage, None, 11);
        for (client_kind, client_storage) in kinds() {
            let started = Instant::now();
            let dir = directory(&format!("kinds-long-{client_kind}-source"));
            let client = directory(&format!("kinds-long-{client_kind}-client"));
            copy_tree(&built, &dir);
            runtime().block_on(starts_from(&dir, storage, &client, client_storage));
            eprintln!(
                "{client_kind} from a source eleven days on: PASS in {:.1} s",
                started.elapsed().as_secs_f64()
            );
            let _ = std::fs::remove_dir_all(&dir);
            let _ = std::fs::remove_dir_all(&client);
        }
        let _ = std::fs::remove_dir_all(&built);
    });
}

/// Starts `client` from a package of `peers`, as soon as one of them serves one.
pub(super) async fn start_from(
    client: &Path,
    storage: StorageConfig,
    peers: &[SwarmPeer],
) -> NodeHost {
    let (rules, genesis) = funded().manifest.build().unwrap();
    let deadline = Instant::now() + SYNCED;
    loop {
        let started = try_start_compiled_mainnet_peer_bootstrap(
            client,
            rules,
            genesis.clone(),
            storage,
            peers.to_vec(),
            options(),
        )
        .await
        .unwrap();
        if let Some(started) = started {
            return NodeHost::new(started.into_parts().0);
        }
        assert!(
            Instant::now() < deadline,
            "no peer served a package in time"
        );
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// The producer goes through the next epoch end with its followers at the head, as on a chain at
/// its real rate: a node on its way to the head writes no package.
async fn pass_epoch_end(producer: &Serving, followers: &[&Serving]) -> FinalizedHead {
    let chain = producer.node.chain_store().unwrap();
    let end =
        next_snapshot_bridge_anchor_height(chain.rules(), producer.node.head().unwrap().height())
            .unwrap();
    while producer.node.head().unwrap().height() + 1 < end {
        producer.node.produce().expect("the source produces");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    for follower in followers {
        assert!(
            reach(&follower.node, end - 1, SYNCED).await,
            "a follower reaches {}",
            end - 1
        );
    }
    let head = producer.node.produce().expect("the source produces");
    for follower in followers {
        assert!(
            reach(&follower.node, end, SYNCED).await,
            "a follower reaches {end}"
        );
    }
    head
}

/// Waits until `serving` holds the bridge to `end` and its live responder published the package.
async fn serves_epoch_end(serving: &Serving, dir: &Path, end: FinalizedHead) {
    let chain = serving.node.chain_store().unwrap();
    let package = dir
        .join(PACKAGES)
        .join(format!("height-{:020}", end.height()));
    let deadline = Instant::now() + SYNCED;
    while !(package.exists()
        && path_end(&chain).height() >= end.height()
        && chain
            .store()
            .retained_provider_package()
            .unwrap()
            .is_some_and(|(height, _)| height == end.height()))
    {
        assert!(
            Instant::now() < deadline,
            "snapshot {} not ready (package={}, bridge_height={}, published_height={:?})",
            end.height(),
            package.exists(),
            path_end(&chain).height(),
            chain
                .store()
                .retained_provider_package()
                .unwrap()
                .map(|(height, _)| height)
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Restored nodes carry the next ones by themselves, generation after generation, and the sources
/// before them may go: nothing depends on a node that started from genesis.
#[test]
#[ignore = "acceptance: four generations of real swarms on short days; minutes in a release build"]
fn each_generation_of_restored_nodes_carries_the_next() {
    let _guard = exclusive();
    trace();
    on_a_node_stack(|| {
        trust();
        for (label, generations) in [
            (
                "pruned-only",
                [kinds()[2].1, kinds()[2].1, kinds()[2].1, kinds()[2].1],
            ),
            (
                "mixed",
                [kinds()[1].1, kinds()[2].1, kinds()[0].1, kinds()[1].1],
            ),
        ] {
            let started = Instant::now();
            let first = source(&format!("generations-{label}"), generations[0], None);
            let dirs = [
                directory(&format!("kinds-generation-{label}-1")),
                directory(&format!("kinds-generation-{label}-2")),
                directory(&format!("kinds-generation-{label}-3")),
            ];
            runtime().block_on(generations_on(&first, &dirs, generations));
            eprintln!(
                "{label} generations: PASS in {:.1} s",
                started.elapsed().as_secs_f64()
            );
            for dir in dirs.iter().chain([&first]) {
                let _ = std::fs::remove_dir_all(dir);
            }
        }
    });
}

async fn generations_on(first: &Path, dirs: &[PathBuf; 3], storage: [StorageConfig; 4]) {
    let producer = serve(first, storage[0], &[]).await;

    // The second starts from the only node that began at genesis.
    let node = start_from(&dirs[0], storage[1], std::slice::from_ref(&producer.peer)).await;
    let second = serve_node(node, &dirs[0], std::slice::from_ref(&producer.peer)).await;
    let end = pass_epoch_end(&producer, &[&second]).await;
    serves_epoch_end(&second, &dirs[0], end).await;
    retention(&second.node.chain_store().unwrap(), storage[1]);

    // The third starts from the second alone.
    let node = start_from(&dirs[1], storage[2], std::slice::from_ref(&second.peer)).await;
    let chain = node.chain_store().unwrap();
    assert_eq!(
        chain.recovery_snapshot_anchor(),
        Some(end),
        "the second's own package"
    );
    assert!(path_end(&chain).height() >= end.height());
    nothing_left_of_the_start(&dirs[1]);
    let third = serve_node(node, &dirs[1], std::slice::from_ref(&second.peer)).await;
    let end = pass_epoch_end(&producer, &[&second, &third]).await;
    serves_epoch_end(&third, &dirs[1], end).await;
    retention(&third.node.chain_store().unwrap(), storage[2]);

    // All before the third go away, the fourth knows only it.
    let head = producer.node.head().unwrap();
    assert!(
        reach(&third.node, head.height(), SYNCED).await,
        "the third reaches {}",
        head.height()
    );
    let roots = finished(&producer.node).roots;
    stop(producer.swarm).await;
    stop(second.swarm).await;
    let node = start_from(&dirs[2], storage[3], std::slice::from_ref(&third.peer)).await;
    let chain = node.chain_store().unwrap();
    assert_eq!(
        chain.recovery_snapshot_anchor(),
        Some(end),
        "the third's own package"
    );
    assert!(path_end(&chain).height() >= end.height());
    nothing_left_of_the_start(&dirs[2]);
    assert_eq!(
        chain.storage_status().unwrap().body_history_floor,
        end.height() + 1
    );
    let fourth = serve_node(node, &dirs[2], std::slice::from_ref(&third.peer)).await;
    assert!(
        reach(&fourth.node, head.height(), SYNCED).await,
        "the fourth reaches {}",
        head.height()
    );
    assert_eq!(
        finished(&fourth.node).head,
        head,
        "the same head as the node that began it"
    );
    assert_eq!(finished(&fourth.node).roots, roots, "and the same state");
    stop(fourth.swarm).await;
    stop(third.swarm).await;
}

/// A node that lacks a link it cannot judge any more fills the hole from a peer, checked from where
/// its path ends; what a peer forged goes back to it as a fault.
#[test]
#[ignore = "acceptance: real swarms on short days; minutes in a release build"]
fn a_hole_in_the_path_is_filled_from_a_peer_and_a_forged_link_refused() {
    let _guard = exclusive();
    trace();
    on_a_node_stack(|| {
        trust();
        runtime().block_on(hole_in_the_path());
    });
}

async fn hole_in_the_path() {
    let funded = funded();
    let pruned = kinds()[2].1;
    let whole = archive();
    let full_dir = directory("kinds-hole-whole");
    let holed_dir = directory("kinds-hole-holed");
    let chain = ChainStore::open_with_storage_mode(&full_dir, &funded.manifest, whole).unwrap();
    let mut whole_engine = CutEngine::new(chain, seats()).unwrap();
    let chain = ChainStore::open_with_storage_mode(&holed_dir, &funded.manifest, pruned).unwrap();
    let mut holed_engine = CutEngine::new(chain, seats()).unwrap();
    holed_engine.keep_state_history_cuts(0);
    holed_engine
        .chain()
        .store()
        .keep_private_values_for_test(DAY_CUTS / 8);
    whole_engine.advance().unwrap();
    holed_engine.advance().unwrap();
    // Refresh the required anchor window every 256 cuts before releasing the last epoch end.
    let height = HEIGHT + 256;
    let ends = epoch_ends(whole_engine.chain(), height);
    for (index, end) in ends.iter().enumerate() {
        grow(&mut whole_engine, *end);
        grow(&mut holed_engine, *end);
        store_bridge(whole_engine.chain(), *end);
        if index != 1 {
            store_bridge(holed_engine.chain(), *end);
        }
        retention(holed_engine.chain(), pruned);
    }
    grow(&mut whole_engine, height);
    grow(&mut holed_engine, height);
    assert_eq!(
        whole_engine.chain().finalized_head().unwrap(),
        holed_engine.chain().finalized_head().unwrap()
    );
    let newest_end = *ends.last().unwrap();
    assert_eq!(path_end(whole_engine.chain()).height(), newest_end);
    drop(whole_engine);
    let holed = holed_engine.chain().clone();
    retention(&holed, pruned);
    assert!(
        holed
            .store()
            .raw_certified_cut_at(holed.genesis(), holed.rules(), ends[0])
            .unwrap()
            .is_none(),
        "the node has to let go of the cut the missing link starts from: {}",
        holed
            .store()
            .history_retirement_gates(holed.genesis(), holed.rules())
            .unwrap(),
    );
    assert_eq!(
        path_end(&holed).height(),
        ends[0],
        "the hole stops the path"
    );
    drop(holed);
    let node = NodeHost::new(Arc::new(EngineLock::new(holed_engine)));
    let hub = node.snapshot_bridges().expect("a chain with a root");
    let chain = node.chain_store().unwrap();
    let whole_chain =
        ChainStore::open_with_storage_mode(&full_dir, &funded.manifest, whole).unwrap();
    let source = path_end(&chain);
    let (_, encoded) = whole_chain
        .store()
        .certified_snapshot_bridge_bytes_after(source)
        .unwrap()
        .expect("the whole node holds that link");
    drop(whole_chain);

    // A forged signature is the peer's fault and stores nothing. The node asks first: an answer to
    // nothing it asked is dropped unread.
    let asked = hub.check(&chain, |_, _| Ok(Vec::new())).unwrap();
    assert_eq!(asked.missing.map(|missing| missing.source), Some(source));
    let mut forged = encoded.clone();
    let last = forged.len() - 1;
    forged[last] ^= 1;
    let error = hub
        .pulled(&chain, source, &forged)
        .expect_err("a forged link is refused");
    assert!(error.is_peer_fault(), "{error}");
    assert_eq!(path_end(&chain), source);

    // The true link goes in by itself once the node asks a peer.
    let serving = serve(&full_dir, whole, &[]).await;
    let holed = serve_node(node, &holed_dir, std::slice::from_ref(&serving.peer)).await;
    let chain = holed.node.chain_store().unwrap();
    let deadline = Instant::now() + SYNCED;
    while path_end(&chain).height() < newest_end {
        assert!(
            Instant::now() < deadline,
            "the hole stays at {}",
            path_end(&chain).height()
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    stop(holed.swarm).await;
    stop(serving.swarm).await;
    let _ = std::fs::remove_dir_all(&full_dir);
    let _ = std::fs::remove_dir_all(&holed_dir);
}

/// A walk that broke off goes on from what still checks out, whatever happened to the file, and
/// ends in a store that holds every link.
#[test]
#[ignore = "acceptance: three days of cuts; minutes in a release build"]
fn a_walk_goes_on_from_what_checks_out_and_ends_in_the_store() {
    let _guard = exclusive();
    on_a_node_stack(|| {
        trust();
        let funded = funded();
        let (rules, genesis) = funded.manifest.build().unwrap();
        let descriptor = genesis.descriptor();
        let limits = CertifiedSnapshotBridgeLimits::standard();
        let root = SnapshotBridgeSource::compiled_genesis(rules, &genesis).unwrap();
        let built = source("walk-file", kinds()[1].1, None);
        let chain =
            ChainStore::open_with_storage_mode(&built, &funded.manifest, kinds()[1].1).unwrap();
        let mut links = Vec::new();
        let mut from = root;
        while let Some((_, encoded)) = chain
            .store()
            .certified_snapshot_bridge_bytes_after(from.head())
            .unwrap()
        {
            let bridge = CertifiedSnapshotBridge::decode(rules, &encoded, limits).unwrap();
            let (reached, _) = from.verify(rules, descriptor, &bridge, limits).unwrap();
            from = SnapshotBridgeSource::Anchor(reached);
            links.push((encoded, reached));
        }
        assert_eq!(links.len() as u64, ENDS);
        let last = from.head();
        drop(chain);

        let data = directory("kinds-walk-file");
        std::fs::create_dir_all(&data).unwrap();
        let open = |seen: &mut u64| {
            *seen = 0;
            WalkedBridges::open::<WalkedBridgesError>(
                &data,
                rules,
                descriptor,
                root,
                limits,
                |_| {
                    *seen += 1;
                    Ok(())
                },
            )
            .unwrap()
        };
        let mut seen = 0;
        let mut walked = open(&mut seen);
        assert_eq!(seen, 0, "nothing yet");
        assert_eq!(walked.end().head(), root.head());
        for (encoded, reached) in &links {
            walked.push(encoded, *reached).unwrap();
        }
        drop(walked);

        let walked = open(&mut seen);
        assert_eq!(seen, ENDS, "every link checks out");
        assert_eq!(walked.end().head(), last);
        drop(walked);

        // Discard the partial last record and resume from its predecessor.
        let file = walked_bridges_path(&data);
        let length = std::fs::metadata(&file).unwrap().len();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&file)
            .unwrap()
            .set_len(length - 9)
            .unwrap();
        let mut walked = open(&mut seen);
        assert_eq!(seen, ENDS - 1);
        assert_eq!(walked.end().head(), links[links.len() - 2].1.head());
        let (encoded, reached) = links.last().unwrap();
        walked.push(encoded, *reached).unwrap();
        drop(walked);
        assert_eq!(
            std::fs::metadata(&file).unwrap().len(),
            length,
            "the same record again"
        );

        // A corrupt second record invalidates the remaining suffix.
        let mut bytes = std::fs::read(&file).unwrap();
        let second = 4 + links[0].0.len() + 4 + links[1].0.len() / 2;
        bytes[second] ^= 1;
        std::fs::write(&file, bytes).unwrap();
        let mut walked = open(&mut seen);
        assert_eq!(seen, 1, "only what stands before it");
        assert_eq!(walked.end().head(), links[0].1.head());
        for (encoded, reached) in &links[1..] {
            walked.push(encoded, *reached).unwrap();
        }

        // The staging file stays after the complete path is committed, until a journal names the
        // slot and the download's leftovers go.
        let target = directory("kinds-walk-file-target");
        let store = ChainStore::open(&target, &funded.manifest).unwrap();
        walked.into_store(store.store(), rules, descriptor).unwrap();
        assert_eq!(path_end(&store), last);
        assert!(file.exists());
        crate::p2p::bootstrap_client::discard_download_stages(&data).unwrap();
        assert!(!file.exists());
        drop(store);
        for dir in [&built, &data, &target] {
            let _ = std::fs::remove_dir_all(dir);
        }
    });
}
