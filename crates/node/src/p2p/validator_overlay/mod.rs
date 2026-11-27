#[path = "lanes/abstention.rs"]
mod abstention_lane;
mod announce;
mod authority;
#[path = "lanes/availability.rs"]
mod availability_lane;
mod behaviour;
mod config;
#[path = "lanes/consensus.rs"]
mod consensus_lane;
mod dialing;
mod forward_log;
mod forwarding;
mod gate;
#[path = "lanes/holdings.rs"]
mod holdings_lane;
mod reach;
mod relay_support;
mod relays;
#[path = "lanes/route.rs"]
mod route_lane;
mod route_update;
mod routes;
mod runner;

#[cfg(test)]
#[path = "tests/decentralized_finality.rs"]
mod decentralized_finality_tests;

pub(crate) use behaviour::MAX_VALIDATOR_PEERS;
pub use config::{ValidatorOverlayConfig, ValidatorOverlaySettings};
pub(crate) use route_update::{MAX_ROUTE_UPDATE_BYTES, RouteUpdate};

use crate::p2p::{
    availability::AvailabilityWireLimits,
    consensus::ConsensusWireLimits,
    handshake::NodeHandshake,
    host::{NodeHost, host_error},
    node_auth::NodeIdentityId,
    transport::{self, AuthenticatedTls},
};
use crate::{identity::mldsa, p2p::identity};
use announce::Announcer;
use gate::CommitteeGate;
use libp2p::{Swarm, SwarmBuilder};
use std::{io, path::Path, sync::Arc};
use tenrai_traidag::ValidatorOverlayEndpoint;
use tokio::{
    runtime::{Handle, Runtime},
    task::JoinHandle,
};

/// Threads of the overlay's own runtime. Its traffic is small: votes, proposals and reports.
const RUNTIME_THREADS: usize = 2;

/// Validator-overlay transport attached before production finality starts.
pub struct AttachedValidatorOverlay {
    runtime: OverlayRuntime,
    node: NodeHost,
    swarm: Swarm<behaviour::Behaviour>,
    local_identity: NodeIdentityId,
    gate: Arc<CommitteeGate>,
    reach: runner::OverlayReach,
    lanes: runner::FinalityLanes,
}

/// Runs finality traffic on dedicated threads. Can shut down from another runtime.
struct OverlayRuntime(Option<Runtime>);

impl OverlayRuntime {
    fn start() -> io::Result<Self> {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(RUNTIME_THREADS)
            .thread_name("validator-overlay")
            .on_thread_start(tenrai_platform::favor_this_thread)
            .enable_all()
            .build()
            .map(|runtime| Self(Some(runtime)))
    }

    fn handle(&self) -> &Handle {
        self.0
            .as_ref()
            .expect("the runtime leaves only with this value")
            .handle()
    }
}

impl Drop for OverlayRuntime {
    fn drop(&mut self) {
        if let Some(runtime) = self.0.take() {
            runtime.shutdown_background();
        }
    }
}

/// Creates the endpoint bytes a validator registers before joining the committee.
pub fn prepare_validator_overlay_endpoint(
    data_dir: impl AsRef<Path>,
    routes: &[String],
) -> io::Result<ValidatorOverlayEndpoint> {
    let data_dir = data_dir.as_ref();
    let host_key = identity::load_or_create_validator_overlay_host_key(data_dir)?;
    let node_identity = mldsa::load_or_create_validator_overlay_mldsa_identity(data_dir)?;
    let routes = routes
        .iter()
        .map(|route| config::parse_advertised_route(route))
        .collect::<Result<Vec<_>, _>>()?;
    let identity = crate::p2p::node_auth::NodeIdentityId::for_public_key(
        node_identity.public_key().as_bytes(),
    );
    ValidatorOverlayEndpoint::canonicalized(
        identity.to_bytes().to_vec(),
        identity::peer_id(&host_key).to_bytes(),
        routes,
    )
    .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))
}

/// Builds the direct committee transport and synchronously reserves its local channels.
pub fn attach_validator_overlay(
    node: NodeHost,
    data_dir: impl AsRef<Path>,
    config: ValidatorOverlayConfig,
) -> io::Result<AttachedValidatorOverlay> {
    let chain_id = node.chain_id().map_err(host_error)?;
    let rules = node.rules().map_err(host_error)?;
    let consensus_wire = ConsensusWireLimits::for_rules(rules);
    let availability_wire = AvailabilityWireLimits::for_rules(rules);
    let metrics = node.metrics();
    let host_key = identity::load_or_create_validator_overlay_host_key(data_dir.as_ref())?;
    let node_identity = mldsa::load_or_create_validator_overlay_mldsa_identity(data_dir.as_ref())?;
    let local_peer = identity::peer_id(&host_key);
    let local_node_identity = NodeIdentityId::for_public_key(node_identity.public_key().as_bytes());
    let gate = Arc::new(CommitteeGate::default());
    let handshake = NodeHandshake::new(chain_id, node_identity, gate.clone());
    let announcer = Announcer::new(
        handshake.signer(),
        chain_id,
        Some(&identity::validator_overlay_directory(data_dir.as_ref())),
    );
    let quic_config = transport::with_congestion_control(
        transport::overlay_quic_config(transport::quic_config(&host_key).map_err(io_other)?),
        config.quic_congestion_control(),
    );
    let tcp_handshake = handshake.clone();
    let relay_handshake = handshake.clone();
    let enable_upnp = config.enable_upnp();
    let quic_only = config.quic_only();
    let runtime = OverlayRuntime::start()?;
    let entered = runtime.handle().enter();
    let mut swarm = SwarmBuilder::with_existing_identity(host_key)
        .with_tokio()
        .with_other_transport(move |keypair| {
            transport::tcp_transport_unless(
                quic_only,
                keypair,
                tcp_handshake,
                transport::overlay_yamux_config(),
            )
        })
        .map_err(io_other)?
        .with_other_transport(move |_| {
            transport::quic_transport(quic_config, handshake, local_peer)
        })
        .map_err(io_other)?
        .with_dns()
        .map_err(io_other)?
        .with_relay_client(
            move |keypair: &libp2p::identity::Keypair| {
                AuthenticatedTls::new(keypair, relay_handshake)
            },
            transport::overlay_yamux_config,
        )
        .map_err(io_other)?
        .with_behaviour(
            |_key,
             relay_client|
             -> Result<behaviour::Behaviour, Box<dyn std::error::Error + Send + Sync>> {
                Ok(behaviour::Behaviour::new(
                    chain_id,
                    consensus_wire,
                    availability_wire,
                    metrics,
                    behaviour::BehaviourConfig::validator_overlay(),
                    relay_client,
                    enable_upnp,
                ))
            },
        )
        .map_err(io_other)?
        .with_swarm_config(|swarm_config| {
            swarm_config
                .with_idle_connection_timeout(transport::DIRECT_IDLE_CONNECTION_TIMEOUT)
                .with_max_negotiating_inbound_streams(
                    transport::OVERLAY_MAX_NEGOTIATING_INBOUND_STREAMS,
                )
                .with_substream_upgrade_protocol_override(transport::STREAM_NEGOTIATION)
        })
        .with_connection_timeout(transport::DIRECT_CONNECTION_TIMEOUT)
        .build();

    for address in config.listen_addrs() {
        swarm.listen_on(address.clone()).map_err(io_other)?;
    }
    drop(entered);
    let consensus_outbox = node.take_consensus_outbox().ok_or_else(|| {
        io::Error::other("validator overlay consensus outbox is already attached")
    })?;
    let consensus_results = node.take_consensus_ingress_results().ok_or_else(|| {
        io::Error::other("validator overlay consensus result receiver is already attached")
    })?;
    let availability_outbox = node.take_availability_outbox().ok_or_else(|| {
        io::Error::other("validator overlay availability outbox is already attached")
    })?;
    let availability_results = node.take_availability_ingress_results().ok_or_else(|| {
        io::Error::other("validator overlay availability result receiver is already attached")
    })?;
    Ok(AttachedValidatorOverlay {
        runtime,
        node,
        swarm,
        local_identity: local_node_identity,
        gate,
        reach: runner::OverlayReach {
            listen_addrs: config.listen_addrs().to_vec(),
            allow_private: config.allow_private_addresses(),
            announcer: Some(announcer),
        },
        lanes: runner::FinalityLanes {
            consensus_outbox,
            consensus_results,
            availability_outbox,
            availability_results,
        },
    })
}

/// Builds and runs the direct committee transport until it stops.
pub async fn run_validator_overlay(
    node: NodeHost,
    data_dir: impl AsRef<Path>,
    config: ValidatorOverlayConfig,
) -> io::Result<()> {
    attach_validator_overlay(node, data_dir, config)?
        .spawn()?
        .await
        .map_err(io::Error::other)?
}

impl AttachedValidatorOverlay {
    /// Starts the already attached overlay on its own runtime. The returned task ends when the
    /// transport stops or a local failure occurs, and stops the transport when it is dropped
    /// with its runtime.
    pub fn spawn(self) -> io::Result<JoinHandle<io::Result<()>>> {
        let caller = Handle::try_current()
            .map_err(|_| io::Error::other("validator overlay requires a Tokio runtime"))?;
        let Self {
            runtime,
            node,
            mut swarm,
            local_identity,
            gate,
            reach,
            lanes,
        } = self;
        let running = runtime.handle().spawn(async move {
            runner::run(node, &mut swarm, local_identity, gate, reach, lanes).await
        });
        Ok(caller.spawn(async move {
            let _runtime = runtime;
            match running.await {
                Ok(result) => result,
                Err(error) if error.is_panic() => std::panic::resume_unwind(error.into_panic()),
                Err(error) => Err(io::Error::other(error)),
            }
        }))
    }
}

fn io_other(error: impl std::error::Error + Send + Sync + 'static) -> io::Error {
    io::Error::other(error)
}

#[cfg(test)]
mod tests;
