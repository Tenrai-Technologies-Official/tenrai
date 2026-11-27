use super::*;
use crate::chain::engine::EngineLock;

pub(super) const CATCH_UP_TIMEOUT: Duration = Duration::from_secs(60);

/// Each runs full swarms with their own sockets; in parallel they starve each other.
static SWARM_TESTS: Mutex<()> = Mutex::new(());

pub(crate) fn exclusive() -> std::sync::MutexGuard<'static, ()> {
    let guard = SWARM_TESTS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    // Let the previous swarm's sockets close before new ones are bound.
    std::thread::sleep(Duration::from_millis(500));
    guard
}

pub(crate) struct Identity {
    pub(crate) peer_id: libp2p::PeerId,
    pub(crate) node_identity: NodeIdentityId,
}

pub(crate) fn identity(data_dir: &PathBuf) -> Identity {
    std::fs::create_dir_all(data_dir).expect("the data directory exists");
    let host_key = crate::p2p::identity::load_or_create_host_key(data_dir).expect("a host key");
    let seed = load_or_create_mldsa_identity(data_dir).expect("an ML-DSA identity");
    Identity {
        peer_id: crate::p2p::identity::peer_id(&host_key),
        node_identity: NodeIdentityId::for_public_key(seed.public_key().as_bytes()),
    }
}

/// Authentication is channel-bound, so each transport needs its own exporter.
#[derive(Clone, Copy)]
pub(crate) enum Transport {
    Tcp,
    Quic,
}

/// A free loopback endpoint for one transport.
pub(crate) fn listen_addr(transport: Transport) -> Multiaddr {
    listen_addr_on(transport, "127.0.0.1")
}

/// A node admits two connections per source IP, so each node gets its own loopback address.
pub(crate) fn listen_addr_on(transport: Transport, host: &str) -> Multiaddr {
    match transport {
        Transport::Tcp => {
            let port = test_port(|port| {
                let listener = std::net::TcpListener::bind((host, port)).ok()?;
                listener.local_addr().ok().map(|address| address.port())
            });
            format!("/ip4/{host}/tcp/{port}")
        }
        Transport::Quic => {
            let port = test_port(|port| {
                let socket = std::net::UdpSocket::bind((host, port)).ok()?;
                socket.local_addr().ok().map(|address| address.port())
            });
            format!("/ip4/{host}/udp/{port}/quic-v1")
        }
    }
    .parse()
    .expect("a loopback multiaddress")
}

static NEXT_TEST_PORT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// TENRAI_TEST_PORTS (FIRST-LAST) keeps test processes that run side by side on ports of their own.
pub(crate) fn test_port(bind: impl Fn(u16) -> Option<u16>) -> u16 {
    let range = std::env::var("TENRAI_TEST_PORTS").ok().and_then(|range| {
        let (first, last) = range.split_once('-')?;
        Some((first.parse::<u16>().ok()?, last.parse::<u16>().ok()?))
    });
    let Some((first, last)) = range.filter(|(first, last)| first <= last) else {
        return bind(0).expect("a free loopback port");
    };
    let span = u32::from(last - first) + 1;
    for _ in 0..span {
        let offset = NEXT_TEST_PORT.fetch_add(1, std::sync::atomic::Ordering::Relaxed) % span;
        let port = first + u16::try_from(offset).expect("an offset within the range");
        if let Some(port) = bind(port) {
            return port;
        }
    }
    panic!("no free port in TENRAI_TEST_PORTS {first}-{last}");
}

pub(crate) fn config(
    listen: Vec<Multiaddr>,
    bootstrap: Vec<SwarmPeer>,
    role: &str,
    discover: bool,
) -> PublicP2pConfig {
    let mut config = PublicP2pConfig::new(listen, bootstrap, Vec::new());
    config.enable_upnp = false;
    // Loopback is a private scope, so an isolated test network has to opt in.
    config.allow_private_discovery = discover;
    config
        .configure_capacity(role, None, None)
        .expect("a known swarm role");
    // Every node dials from loopback, so lift the per-IP limit.
    config
        .set_connections_per_ip(32)
        .expect("a supported connection limit");
    config
}

/// A dial hint has to end with the identity it is pinned to.
pub(crate) fn pinned(address: &Multiaddr, peer_id: libp2p::PeerId) -> Multiaddr {
    let mut address = address.clone();
    address.push(libp2p::multiaddr::Protocol::P2p(peer_id));
    address
}

pub(crate) fn open_with_storage(path: &PathBuf, storage: StorageConfig) -> NodeHost {
    let store = ChainStore::open_with_storage_mode(path, &manifest(), storage)
        .expect("the store opens with its requested storage profile");
    let engine = CutEngine::new(store, seats()).expect("the storage profile builds an engine");
    NodeHost::new(Arc::new(EngineLock::new(engine)))
}

/// Fills a database with real certified cuts, then closes it again.
pub(crate) fn seed(path: &PathBuf, cuts: usize) -> FinalizedHead {
    let mut node = engine(path);
    for height in 0..cuts {
        if height == 1 {
            mine_to(&mut node, u64::try_from(height).unwrap() + 1, [7; 40], 0);
        }
        node.advance().unwrap();
    }
    let head = node.chain().finalized_head().unwrap();
    drop(node);
    head
}

pub(crate) fn trace() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("off")),
        )
        .with_test_writer()
        .try_init();
}

pub(crate) fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("a test runtime")
}

pub(super) struct Caught {
    pub(super) reached: bool,
    pub(super) head: FinalizedHead,
    pub(super) client_roots: ([u8; 48], [u8; 48], [u8; 48]),
    pub(super) server_roots: ([u8; 48], [u8; 48], [u8; 48]),
}

/// One full catch-up over the given transport.
fn catches_up_over(transport: Transport, label: &str) {
    catches_up_with(transport, QuicCongestionControl::default(), label);
}

fn catches_up_with(transport: Transport, control: QuicCongestionControl, label: &str) {
    let _guard = exclusive();
    let server_path = directory(&format!("{label}-server"));
    let client_path = directory(&format!("{label}-client"));
    let expected = seed(&server_path, 4);

    trace();
    let server_identity = identity(&server_path);
    let server_listen = listen_addr(transport);
    let peer = SwarmPeer {
        peer_id: server_identity.peer_id,
        node_identity: server_identity.node_identity,
        addresses: vec![pinned(&server_listen, server_identity.peer_id)],
    };

    let mut server_config = config(vec![server_listen], Vec::new(), "bootstrap", false);
    server_config.quic_congestion_control = control;
    let mut client_config = config(vec![listen_addr(transport)], vec![peer], "standard", true);
    client_config.quic_congestion_control = control;

    let runtime = runtime();
    let caught = runtime.block_on(async {
        // Reopened from disk, so everything served comes from persisted history.
        let server = open(&server_path);
        let serving = server.clone();
        let server_dir = server_path.clone();
        tokio::spawn(async move {
            if let Err(error) = run_public_swarm(serving, server_dir, server_config).await {
                eprintln!("server swarm ended: {error}");
            }
        });
        tokio::time::sleep(Duration::from_millis(500)).await;

        let client = open(&client_path);
        assert_eq!(
            client.head().unwrap().height(),
            0,
            "the client starts empty"
        );
        let dial_client = client.clone();
        let client_dir = client_path.clone();
        tokio::spawn(async move {
            if let Err(error) = run_public_swarm(dial_client, client_dir, client_config).await {
                eprintln!("client swarm ended: {error}");
            }
        });

        let reached = tokio::time::timeout(CATCH_UP_TIMEOUT, async {
            loop {
                if client.head().unwrap().height() == expected.height() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .is_ok();

        Caught {
            reached,
            head: client.head().unwrap(),
            client_roots: client.finalized_roots().unwrap(),
            server_roots: server.finalized_roots().unwrap(),
        }
    });
    runtime.shutdown_timeout(Duration::from_secs(5));

    assert!(
        caught.reached,
        "the client stalled at height {} of {}",
        caught.head.height(),
        expected.height()
    );
    assert_eq!(caught.head, expected, "same head, cut ID and state root");
    assert_eq!(
        caught.client_roots, caught.server_roots,
        "accounting, settlement and DAA roots all agree"
    );

    // What the client installed over the swarm has to survive its own restart.
    let reopened = ChainStore::open(&client_path, &manifest()).unwrap();
    assert_eq!(reopened.finalized_head().unwrap(), expected);
    drop(reopened);
    let _ = std::fs::remove_dir_all(&server_path);
    let _ = std::fs::remove_dir_all(&client_path);
}

#[test]
fn an_empty_node_catches_up_through_the_public_swarm_over_tcp() {
    catches_up_over(Transport::Tcp, "swarm-tcp");
}

#[test]
fn an_empty_node_catches_up_through_the_public_swarm_over_quic() {
    catches_up_over(Transport::Quic, "swarm-quic");
}

#[test]
fn an_empty_node_catches_up_over_quic_with_cubic() {
    catches_up_with(
        Transport::Quic,
        QuicCongestionControl::Cubic,
        "swarm-quic-cubic",
    );
}

#[test]
fn a_peer_that_is_not_pinned_is_refused_before_it_can_speak() {
    let _guard = exclusive();
    let path = directory("swarm-unpinned");
    let listen = listen_addr(Transport::Tcp);
    let stranger = identity(&directory("swarm-unpinned-stranger"));
    let config = config(
        vec![listen],
        vec![SwarmPeer {
            peer_id: stranger.peer_id,
            node_identity: stranger.node_identity,
            addresses: Vec::new(),
        }],
        "standard",
        true,
    );

    // A bootstrap entry without a dialable address is refused, not ignored.
    let runtime = runtime();
    let result = runtime.block_on(async {
        let node = open(&path);
        run_public_swarm(node, path.clone(), config).await
    });
    runtime.shutdown_timeout(Duration::from_secs(5));
    assert!(result.is_err(), "an unusable peer entry is rejected");
    let _ = std::fs::remove_dir_all(&path);
}

/// Copies a seeded database so two peers can start from the same history.
pub(crate) fn copy_store(from: &std::path::Path, to: &std::path::Path) {
    fn walk(from: &std::path::Path, to: &std::path::Path) {
        std::fs::create_dir_all(to).expect("the target directory exists");
        for entry in std::fs::read_dir(from).expect("the source directory is readable") {
            let entry = entry.expect("a directory entry");
            let target = to.join(entry.file_name());
            if entry.file_type().expect("a file type").is_dir() {
                walk(&entry.path(), &target);
            } else {
                copy_file(&entry.path(), &target);
            }
        }
    }
    walk(from, to);
}

/// The node refuses a mask key that others could read, so private files stay private.
pub(crate) fn copy_file(from: &std::path::Path, to: &std::path::Path) {
    let mut source = std::fs::File::open(from).expect("the file opens");
    if tenrai_platform::validate_private_file(&source).is_err() {
        std::fs::copy(from, to).expect("the file copies");
        return;
    }
    let mut target = tenrai_platform::create_private_file(to).expect("the private file is created");
    std::io::copy(&mut source, &mut target).expect("the private file copies");
}

#[test]
fn a_pruned_peer_cannot_bootstrap_an_empty_node() {
    let _guard = exclusive();
    let archive_path = directory("swarm-archive");
    let pruned_path = directory("swarm-pruned");
    let client_path = directory("swarm-pruned-client");
    let expected = seed(&archive_path, 4);
    copy_store(&archive_path, &pruned_path);

    // Same head, but the history for its first cut is pruned.
    {
        let store = ChainStore::open(&pruned_path, &manifest()).unwrap();
        assert!(store.store().forget_history_at(1).unwrap());
        drop(store);
    }
    let pruned = open(&pruned_path);
    assert_eq!(
        pruned.head().unwrap(),
        expected,
        "the pruned peer still reports the full head"
    );
    assert!(
        pruned.cuts_from(1, 8).unwrap().is_empty(),
        "but it cannot serve a range that starts in pruned history"
    );
    drop(pruned);

    // No progress, and nothing half-applied.
    let stalled = catch_up_against(&pruned_path, &client_path, expected, Transport::Tcp, 8);
    assert_eq!(stalled.height(), 0, "a gap installs nothing at all");

    let _ = std::fs::remove_dir_all(&archive_path);
    let _ = std::fs::remove_dir_all(&pruned_path);
    let _ = std::fs::remove_dir_all(&client_path);
}

/// Runs one session against a single peer and reports where the client ended.
fn catch_up_against(
    server_path: &PathBuf,
    client_path: &PathBuf,
    expected: FinalizedHead,
    transport: Transport,
    seconds: u64,
) -> FinalizedHead {
    let runtime = runtime();
    let head = runtime.block_on(async {
        let server = open(server_path);
        let listen = listen_addr(transport);
        let identity = identity(server_path);
        let peer = SwarmPeer {
            peer_id: identity.peer_id,
            node_identity: identity.node_identity,
            addresses: vec![pinned(&listen, identity.peer_id)],
        };
        let server_dir = server_path.clone();
        tokio::spawn(async move {
            let _ = run_public_swarm(
                server,
                server_dir,
                config(vec![listen], Vec::new(), "bootstrap", false),
            )
            .await;
        });
        tokio::time::sleep(Duration::from_millis(500)).await;

        let client = open(client_path);
        let dial_client = client.clone();
        let client_dir = client_path.clone();
        tokio::spawn(async move {
            let _ = run_public_swarm(
                dial_client,
                client_dir,
                config(vec![listen_addr(transport)], vec![peer], "standard", true),
            )
            .await;
        });

        let _ = tokio::time::timeout(Duration::from_secs(seconds), async {
            loop {
                if client.head().unwrap().height() == expected.height() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await;
        client.head().unwrap()
    });
    runtime.shutdown_timeout(Duration::from_secs(5));
    head
}

// Retains the storage profile chosen by the test.
pub(super) fn serve_host(host: NodeHost, path: &PathBuf, transport: Transport) -> SwarmPeer {
    let listen = listen_addr(transport);
    let identity = identity(path);
    let peer = SwarmPeer {
        peer_id: identity.peer_id,
        node_identity: identity.node_identity,
        addresses: vec![pinned(&listen, identity.peer_id)],
    };
    let dir = path.clone();
    tokio::spawn(async move {
        let _ = run_public_swarm(
            host,
            dir,
            config(vec![listen], Vec::new(), "bootstrap", false),
        )
        .await;
    });
    peer
}
