use super::seed_recovery::{DirectoryLookup, directory_server};
use super::*;

impl AddressPeer {
    pub(super) fn from_settings(settings: AddressPeerSettings) -> io::Result<Self> {
        let addresses = settings
            .addresses
            .into_iter()
            .map(|address| parse_multiaddr(address, "public peer address"))
            .collect::<io::Result<Vec<_>>>()?;
        Ok(Self {
            addresses,
            sync: settings.sync,
        })
    }
}

impl SwarmPeer {
    pub(super) fn from_settings(settings: PublicPeerSettings) -> io::Result<Self> {
        let peer_id = settings
            .peer_id
            .parse()
            .map_err(|_| invalid_input("public peer identity is malformed"))?;
        let node_identity = parse_node_identity(&settings.node_identity)?;
        let addresses = settings
            .addresses
            .into_iter()
            .map(|address| parse_multiaddr(address, "public peer address"))
            .collect::<io::Result<Vec<_>>>()?;
        Ok(Self {
            peer_id,
            node_identity,
            addresses,
        })
    }
}

/// Builds bounded pre-start snapshot recovery sources from trusted local bindings.
pub fn snapshot_recovery_sources(
    config: &PublicP2pConfig,
    data_dir: impl AsRef<Path>,
    chain_id: &str,
    local: crate::StorageMode,
) -> io::Result<Vec<SwarmPeer>> {
    PeerDiscovery::new(
        config.sync_peer.as_ref(),
        config.bootstrap_peers.iter(),
        &[],
        config.allow_private_discovery,
        data_dir.as_ref(),
        chain_id.to_owned(),
    )
    .map(|mut discovery| {
        discovery.set_local_kind(local);
        discovery.snapshot_recovery_sources()
    })
}

/// Runs the authenticated public swarm. The caller owns process lifetime.
pub async fn run_public_swarm(
    node: NodeHost,
    data_dir: impl AsRef<Path>,
    config: PublicP2pConfig,
) -> io::Result<()> {
    let chain_id = node.chain_id().map_err(host_error)?;
    let wire = super::super::wire::WireLimits::for_rules(node.rules().map_err(host_error)?);
    let metrics = node.metrics();
    let host_key = identity::load_or_create_host_key(data_dir.as_ref())?;
    let node_identity = crate::identity::mldsa::load_or_create_mldsa_identity(data_dir.as_ref())?;
    let local_peer_id = identity::peer_id(&host_key);
    let local_node_identity = NodeIdentityId::for_public_key(node_identity.public_key().as_bytes());
    config.validate(local_peer_id, local_node_identity)?;
    node.note_swarm_peer(local_peer_id);
    let mut discovery = PeerDiscovery::new(
        config.sync_peer.as_ref(),
        config.relay_peers.iter().chain(&config.bootstrap_peers),
        &config.address_peers,
        config.allow_private_discovery,
        data_dir.as_ref(),
        chain_id.to_hex(),
    )?;
    discovery.set_local_kind(node.storage_capability().mode);
    config.require_startup_source(discovery.has_authenticated_persisted_peer())?;
    let mut config = config;
    if config.snapshot_packages && config.snapshot_package_dir.is_none() {
        config.snapshot_package_dir = Some(
            data_dir
                .as_ref()
                .join(crate::chain::bootstrap::SNAPSHOT_PACKAGE_DIRECTORY),
        );
    }
    let bootstrap_responder = configured_bootstrap_responder(&node, &config)?;
    let behaviour_config = BehaviourConfig::with_connection_limits(
        config.enable_upnp,
        config.capacity.max_pending_inbound,
        config.capacity.max_pending_outbound,
        config.capacity.max_established_inbound,
        config.capacity.max_established_outbound,
    )
    .map_err(io_other)?;
    let behaviour_config = if bootstrap_responder.is_some() {
        behaviour_config.with_bootstrap_responder()
    } else {
        behaviour_config
    }
    .with_relay_service(config.relay_service);
    let book = node.validator_addresses();
    let pinned = config
        .sync_peer
        .iter()
        .chain(&config.relay_peers)
        .chain(&config.bootstrap_peers)
        .map(|peer| (peer.peer_id, peer.node_identity))
        .collect();
    let gate = Arc::new(PublicGate::new(pinned));
    let handshake = NodeHandshake::new(chain_id, node_identity, gate.clone());
    let directory = match directory_server(&config, &host_key, &handshake, chain_id, wire) {
        Ok(directory) => directory,
        Err(error) => {
            tracing::warn!(%error, "peer directory listener could not start");
            None
        }
    };
    let directory_lookup =
        DirectoryLookup::configured(&config, &host_key, &handshake, chain_id, wire);
    let mut quic_config = transport::with_congestion_control(
        transport::bounded_quic_config(transport::quic_config(&host_key).map_err(io_other)?),
        config.quic_congestion_control,
    );
    if let Some(bytes) = config
        .quic_receive_buffer_bytes
        .or_else(transport::default_quic_receive_buffer_bytes)
    {
        quic_config = quic_config.with_listen_receive_buffer_size(bytes);
    }
    let tcp_handshake = handshake.clone();
    let relay_handshake = handshake.clone();
    let quic_handshake = handshake.clone();
    let quic_only = config.quic_only;
    let mut swarm = SwarmBuilder::with_existing_identity(host_key)
        .with_tokio()
        .with_other_transport(move |keypair| {
            transport::tcp_transport_unless(
                quic_only,
                keypair,
                tcp_handshake,
                transport::bounded_yamux_config(),
            )
        })
        .map_err(io_other)?
        .with_other_transport(move |_| {
            transport::quic_transport(quic_config, quic_handshake, local_peer_id)
        })
        .map_err(io_other)?
        .with_dns()
        .map_err(io_other)?
        .with_relay_client(
            move |keypair: &libp2p::identity::Keypair| {
                AuthenticatedTls::new(keypair, relay_handshake)
            },
            transport::bounded_yamux_config,
        )
        .map_err(io_other)?
        .with_behaviour(
            |key, relay_client| -> Result<Behaviour, Box<dyn std::error::Error + Send + Sync>> {
                Behaviour::new(
                    key,
                    chain_id,
                    wire,
                    metrics,
                    relay_client,
                    behaviour_config,
                    book,
                )
                .map_err(|error| Box::new(error) as Box<dyn std::error::Error + Send + Sync>)
            },
        )
        .map_err(io_other)?
        .with_swarm_config(|swarm_config| {
            swarm_config
                .with_idle_connection_timeout(transport::DIRECT_IDLE_CONNECTION_TIMEOUT)
                .with_max_negotiating_inbound_streams(
                    transport::DIRECT_MAX_NEGOTIATING_INBOUND_STREAMS,
                )
                .with_substream_upgrade_protocol_override(transport::STREAM_NEGOTIATION)
        })
        .with_connection_timeout(transport::DIRECT_CONNECTION_TIMEOUT)
        .build();

    for address in &config.listen_addrs {
        swarm.listen_on(address.clone()).map_err(io_other)?;
    }
    for peer in &config.relay_peers {
        let address = peer
            .addresses
            .first()
            .expect("validated relay peer has an address")
            .clone()
            .with(Protocol::P2pCircuit);
        swarm.listen_on(address).map_err(io_other)?;
    }
    runner::run(
        node,
        &mut swarm,
        config,
        handshake.local_identity(),
        gate,
        runner::AuxiliaryServices {
            bootstrap_responder,
            directory,
            directory_lookup,
        },
        discovery,
    )
    .await
}

/// A provider writes a package into `snapshot_package_dir` at each epoch end it finalizes and
/// serves those its stored bridges reach.
fn configured_bootstrap_responder(
    node: &NodeHost,
    config: &PublicP2pConfig,
) -> io::Result<Option<Arc<BootstrapPackageResponder>>> {
    node.chain_store()
        .map_err(host_error)?
        .store()
        .require_retention_provider()
        .map_err(io_other)?;
    let Some(package_dir) = &config.snapshot_package_dir else {
        // A node that writes no packages keeps no hold or checkpoint for one.
        let chain = node.chain_store().map_err(host_error)?;
        if let Some(hold) = chain.store().package_export_hold().map_err(io_other)? {
            chain
                .store()
                .release_package_export_hold(hold.locator().height())
                .map_err(io_other)?;
        }
        chain
            .store()
            .remove_export_checkpoints_except(None)
            .map_err(io_other)?;
        return Ok(None);
    };
    std::fs::create_dir_all(package_dir)?;
    crate::chain::snapshot_packages::remove_interrupted_package(package_dir)?;
    // Verify packages off the swarm loop so peers can still connect.
    // Serve stored bridges and return busy for packages until verification finishes.
    let responder = Arc::new(match node.snapshot_bridges() {
        Some(_) => BootstrapPackageResponder::without_packages()
            .with_stored_bridges(node.chain_store().map_err(host_error)?)
            .checking_packages(),
        None => BootstrapPackageResponder::without_packages(),
    });
    publish_bootstrap_retention_provider(node, &responder)?;
    Ok(Some(responder))
}

/// Only the actual installed responder can authorize canonical-body retirement.
pub(in crate::p2p) fn publish_bootstrap_retention_provider(
    node: &NodeHost,
    responder: &BootstrapPackageResponder,
) -> io::Result<()> {
    let chain = node.chain_store().map_err(host_error)?;
    match responder.retention_package() {
        Some((target, manifest)) => chain
            .store()
            .publish_retention_provider(chain.genesis(), chain.rules(), target, manifest)
            .map_err(io_other),
        None => chain.store().defer_retention_provider().map_err(io_other),
    }
}

/// Builds the responder for the packages in `package_dir` that the newest stored bridges reach;
/// a chain this build holds no genesis root for has no bridges, so it serves nothing.
pub(in crate::p2p) fn load_bootstrap_responder(
    node: &NodeHost,
    package_dir: &std::path::Path,
) -> io::Result<Arc<BootstrapPackageResponder>> {
    let chain = node.chain_store().map_err(host_error)?;
    let raw_days = chain.storage_config().body_history_days().unwrap_or(2);
    let head = chain.finalized_head().map_err(io_other)?;
    let cadence = chain
        .rules()
        .at(head.height().saturating_add(1))
        .operating_work()
        .rate()
        .target_cut_interval_millis();
    let policy = tenrai_traidag_storage::PruningPolicy::new(raw_days, cadence).map_err(io_other)?;
    let compact = tenrai_traidag_storage::PruningPolicy::new(
        chain.storage_config().prune_days().unwrap_or(raw_days),
        cadence,
    )
    .map_err(io_other)?;
    chain
        .store()
        .configure_retention_transfer_policy(chain.genesis(), chain.rules(), policy, compact)
        .map_err(io_other)?;
    let Some(hub) = node.snapshot_bridges() else {
        tracing::info!(
            "no snapshot bridge hub here: this node serves no snapshot package and no bridge"
        );
        return Ok(Arc::new(BootstrapPackageResponder::without_packages()));
    };
    let served = load_served_snapshot_bridges(&chain, hub.genesis_anchor()).map_err(io_other)?;
    let heads = served.targets();
    tracing::info!(
        bridges = heads.len(),
        newest = heads.last().map(|head| head.height()),
        "snapshot bridges this node serves from its store"
    );
    let committees = served.committees().to_vec();
    let responder = BootstrapPackageResponder::load_with_verified_snapshot_bridges(
        package_dir,
        chain.rules(),
        chain.genesis(),
        PackageTrust {
            heads: &heads,
            committees: &committees,
        },
        crate::chain::snapshot_limits::bootstrap_package_limits().map_err(io_other)?,
        served.into_newest_bridges(),
        &chain
            .store()
            .retained_transfer_packages()
            .map_err(io_other)?,
    )
    .map_err(io_other)?;
    // A node that was away holds older packages than its history reaches: they are not served.
    let responder = responder.retaining_targets(|target| {
        chain
            .sync_history_anchor_floor()
            .is_ok_and(|floor| target.height() >= floor)
            && require_retained_snapshot_target(&chain, target)
                .inspect_err(|_| {
                    tracing::warn!(
                        height = target.height(),
                        "snapshot package not served: its cut is gone here"
                    );
                })
                .is_ok()
    });
    let mut responder = responder
        .require_installations(chain.store())
        .map_err(io_other)?;
    if let Err(error) = responder.include_import(
        &chain,
        &heads,
        crate::chain::snapshot_limits::bootstrap_package_limits().map_err(io_other)?,
    ) {
        tracing::warn!(%error, "could not load the imported snapshot package");
    }
    let responder = responder.with_stored_bridges(chain);
    tracing::info!(
        newest = ?responder.retention_package().map(|(target, _)| target.height()),
        "the newest snapshot package this node serves"
    );
    Ok(Arc::new(responder))
}

/// Limit checkpoint removal so discards leave bandwidth for the live store.
const CHECKPOINT_RELEASE_BYTES_PER_SECOND: u64 = 64 << 20;

/// Lets go of the export checkpoint of `height` on a thread of its own at low priority; `true`
/// once nothing of it is left.
pub(in crate::p2p) fn release_export_checkpoint(
    node: &NodeHost,
    height: u64,
    yields: &std::sync::atomic::AtomicBool,
) -> io::Result<bool> {
    let chain = node.chain_store().map_err(host_error)?;
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("checkpoint release".to_owned())
            .spawn_scoped(scope, || {
                tenrai_platform::step_back_this_thread();
                tenrai_platform::yield_disk_this_thread();
                chain.store().release_export_checkpoint(
                    height,
                    CHECKPOINT_RELEASE_BYTES_PER_SECOND,
                    yields,
                )
            })?
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
            .map_err(io_other)
    })
}

/// Verify off the swarm loop, then bind the exact package under the publication lock.
pub(in crate::p2p) fn check_snapshot_package(
    node: &NodeHost,
    package_dir: &std::path::Path,
    path: &std::path::Path,
) -> io::Result<crate::p2p::bootstrap_server::PackageCheck> {
    use crate::p2p::bootstrap_server::{PackageCheck, check_waiting_package};
    let chain = node.chain_store().map_err(host_error)?;
    let Some(hub) = node.snapshot_bridges() else {
        return Ok(PackageCheck::Later);
    };
    let served = load_served_snapshot_bridges(&chain, hub.genesis_anchor()).map_err(io_other)?;
    let (heads, committees) = (served.targets(), served.committees().to_vec());
    // The node's stop ends the check at its next write or read, as it ends an export.
    let stop = chain.store().whole_state_walk_stop();
    let package_limits =
        crate::chain::snapshot_limits::bootstrap_package_limits().map_err(io_other)?;
    let semantic_limits =
        crate::chain::snapshot_limits::snapshot_semantic_limits().map_err(io_other)?;
    let checked = std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("package check".to_owned())
            .spawn_scoped(scope, || {
                tenrai_platform::step_back_this_thread();
                tenrai_platform::yield_disk_this_thread();
                check_waiting_package(
                    package_dir,
                    path,
                    chain.rules(),
                    chain.genesis(),
                    PackageTrust {
                        heads: &heads,
                        committees: &committees,
                    },
                    crate::p2p::bootstrap_server::CheckLimits {
                        package: package_limits,
                        semantic: semantic_limits,
                    },
                    &stop,
                )
            })?
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
            .map_err(io_other)
    })?;
    if let PackageCheck::Checked {
        height,
        manifest,
        continuation,
    } = &checked
    {
        // As after an export: the directory stays while its install is recorded.
        let _packages = chain
            .store()
            .retention_package_lifecycle()
            .map_err(io_other)?;
        let package = tenrai_traidag_storage::BootstrapBundlePackage::open(
            path,
            chain.genesis(),
            chain.rules(),
            package_limits,
        )
        .map_err(io_other)?;
        let store = chain.store();
        if package.manifest_commitment() != *manifest
            || package.continuation().commitment() != *continuation
            || store
                .retention_provider_rejected(*height, *manifest)
                .map_err(io_other)?
            || store
                .installed_retention_manifest(*height)
                .map_err(io_other)?
                .is_some_and(|installed| installed != *manifest)
        {
            return Ok(PackageCheck::Changed);
        }
        store
            .record_retention_package_install(*height, *manifest)
            .map_err(io_other)?;
        store
            .note_checked_replacement(*height, *manifest, *continuation)
            .map_err(io_other)?;
    }
    Ok(checked)
}

pub(super) fn require_retained_snapshot_target(
    chain: &crate::chain::bootstrap::ChainStore,
    target: tenrai_traidag::FinalizedHead,
) -> io::Result<()> {
    chain
        .store()
        .finalized_state_at(
            chain.genesis(),
            chain.rules(),
            FinalizedStateLocator::new(target.height(), target.cut_id(), target.state_root()),
        )
        .map(|_| ())
        .map_err(|_| invalid_input("snapshot package target is not retained by this archive"))
}

pub(super) fn parse_multiaddr(value: String, field: &'static str) -> io::Result<Multiaddr> {
    value.parse().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{field} contains an invalid multiaddr"),
        )
    })
}

pub(super) fn parse_node_identity(value: &str) -> io::Result<NodeIdentityId> {
    let bytes = hex::decode(value)
        .map_err(|_| invalid_input("public peer node identity is not hexadecimal"))?;
    let bytes: [u8; super::super::node_auth::NODE_ID_BYTES] = bytes
        .try_into()
        .map_err(|_| invalid_input("public peer node identity has the wrong length"))?;
    Ok(NodeIdentityId::from_bytes(bytes))
}

pub(super) fn validate_peer(peer: &SwarmPeer) -> io::Result<()> {
    if peer.addresses.is_empty() || peer.addresses.len() > MAX_ADDRESSES_PER_PEER {
        return Err(invalid_input("public peer must have a bounded address set"));
    }
    let mut addresses = HashSet::new();
    for address in &peer.addresses {
        if !addresses.insert(address.clone()) {
            return Err(invalid_input("public peer addresses must be unique"));
        }
        validate_dial_address(address, Some(peer.peer_id))?;
    }
    Ok(())
}

pub(super) fn validate_listen_address(address: &Multiaddr) -> io::Result<()> {
    let mut has_transport = false;
    let mut has_quic = false;
    for protocol in address.iter() {
        match protocol {
            Protocol::Tcp(port) | Protocol::Udp(port) if port == 0 => {
                return Err(invalid_input("public listen address cannot use port zero"));
            }
            Protocol::Tcp(_) | Protocol::Udp(_) => has_transport = true,
            Protocol::QuicV1 => has_quic = true,
            Protocol::P2p(_) | Protocol::P2pCircuit => {
                return Err(invalid_input(
                    "public listen address cannot contain a peer route",
                ));
            }
            _ => {}
        }
    }
    if !has_transport || (has_quic && !address.iter().any(|item| matches!(item, Protocol::Udp(_))))
    {
        return Err(invalid_input(
            "public listen address has an unsupported transport",
        ));
    }
    Ok(())
}

pub(super) fn validate_dial_address(
    address: &Multiaddr,
    expected_peer: Option<PeerId>,
) -> io::Result<()> {
    let mut has_transport = false;
    let mut peer_in_address = None;
    for protocol in address.iter() {
        match protocol {
            Protocol::Ip4(ip) if ip.is_unspecified() => {
                return Err(invalid_input(
                    "public peer cannot use an unspecified IPv4 address",
                ));
            }
            Protocol::Ip6(ip) if ip.is_unspecified() => {
                return Err(invalid_input(
                    "public peer cannot use an unspecified IPv6 address",
                ));
            }
            Protocol::Tcp(0) | Protocol::Udp(0) => {
                return Err(invalid_input("public peer cannot use port zero"));
            }
            Protocol::Tcp(_) | Protocol::Udp(_) => has_transport = true,
            Protocol::P2p(peer) => peer_in_address = Some(peer),
            _ => {}
        }
    }
    if !has_transport {
        return Err(invalid_input(
            "public peer address has no supported transport",
        ));
    }
    if peer_in_address != expected_peer {
        return Err(invalid_input(match expected_peer {
            Some(_) => "peer address must end with its pinned identity",
            None => "a peer address without a node identity cannot name a peer ID",
        }));
    }
    Ok(())
}

pub(super) fn is_isolated_address(address: &Multiaddr) -> bool {
    let mut host = false;
    for protocol in address.iter() {
        match protocol {
            Protocol::Ip4(ip) => {
                host = true;
                if !is_isolated_ipv4(ip) {
                    return false;
                }
            }
            Protocol::Ip6(ip) => {
                host = true;
                if !is_isolated_ipv6(ip) {
                    return false;
                }
            }
            Protocol::Dns(_) | Protocol::Dns4(_) | Protocol::Dns6(_) | Protocol::Dnsaddr(_) => {
                return false;
            }
            _ => {}
        }
    }
    host
}

fn is_isolated_ipv4(address: Ipv4Addr) -> bool {
    address.is_private() || address.is_loopback() || address.is_link_local()
}

fn is_isolated_ipv6(address: Ipv6Addr) -> bool {
    address.is_unique_local() || address.is_loopback() || address.is_unicast_link_local()
}

pub(super) fn invalid_input(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

pub(super) fn bounded_connection_limit(
    requested: Option<u32>,
    ceiling: u32,
    field: &'static str,
    role: PublicSwarmRole,
) -> io::Result<u32> {
    let value = requested.unwrap_or(ceiling);
    if (1..=ceiling).contains(&value) {
        return Ok(value);
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!(
            "public_p2p.{field} must be between 1 and {ceiling} for the {} role",
            role.name()
        ),
    ))
}

pub(super) fn io_other(error: impl core::fmt::Display) -> io::Error {
    io::Error::other(error.to_string())
}
