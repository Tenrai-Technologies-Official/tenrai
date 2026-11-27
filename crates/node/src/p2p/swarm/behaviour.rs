use super::super::pending_sources::PendingPerSource;
use super::super::{
    P2P_WIRE_VERSION,
    codec::{
        BootstrapCodec, TenraiCodec, bootstrap_protocol_for_chain, protocol_for_chain,
        relay_protocol_for_chain,
    },
    wire::WireLimits,
};
use super::member_limits::MemberLimits;
use super::reachability::Reachability;
use super::relay_service;
use super::request_tracker::{MAX_PENDING_RELAY_REQUESTS_PER_PEER, MAX_PENDING_SYNC_PER_PEER};
use crate::p2p::validator_address::{self, AddressBook, AddressCodec};
use libp2p::{
    Multiaddr, PeerId, autonat, connection_limits, dcutr, identify, identity, ping, relay,
    request_response,
    swarm::{NetworkBehaviour, behaviour::toggle::Toggle},
    upnp,
};
use std::{sync::Arc, time::Duration};
use tenrai_primitives::Hash384;
use thiserror::Error;

// A reconnect or a simultaneous dial briefly holds two; the runner keeps one of them.
const MAX_CONNECTIONS_PER_PEER: u32 = 2;
const PENDING_PER_SOURCE: usize = 4;
const IDENTIFY_CACHE_SIZE: usize = 1_024;
const IDENTIFY_INTERVAL: Duration = Duration::from_secs(5 * 60);
const PING_INTERVAL: Duration = Duration::from_secs(20);
const PING_TIMEOUT: Duration = Duration::from_secs(30);
const SYNC_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
// Both ends of a connection send requests, and the stream limit counts both directions.
const SYNC_MAX_REQUEST_STREAMS_PER_CONNECTION: usize = 2 * MAX_PENDING_SYNC_PER_PEER;
pub(super) const RELAY_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const RELAY_MAX_REQUEST_STREAMS_PER_CONNECTION: usize = 2 * MAX_PENDING_RELAY_REQUESTS_PER_PEER;
const BOOTSTRAP_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
const BOOTSTRAP_MAX_REQUEST_STREAMS_PER_CONNECTION: usize = 1;
const ADDRESS_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
// A digest each way and a push each way.
pub(super) const ADDRESS_MAX_REQUEST_STREAMS_PER_CONNECTION: usize = 4;

#[path = "bootstrap_lane.rs"]
pub(super) mod bootstrap_lane;

/// Limits for an immutable bootstrap-package responder.
#[derive(Clone, Copy, Debug)]
pub(super) struct BootstrapResponderConfig {
    request_timeout: Duration,
    max_request_streams_per_connection: usize,
}

impl Default for BootstrapResponderConfig {
    fn default() -> Self {
        Self {
            request_timeout: BOOTSTRAP_REQUEST_TIMEOUT,
            max_request_streams_per_connection: BOOTSTRAP_MAX_REQUEST_STREAMS_PER_CONNECTION,
        }
    }
}

/// Bounds for one public swarm instance.
#[derive(Clone, Copy, Debug)]
pub(super) struct BehaviourConfig {
    pub(super) enable_upnp: bool,
    pub(super) relay_service: bool,
    pub(super) max_pending_inbound: u32,
    pub(super) max_pending_outbound: u32,
    pub(super) max_established_inbound: u32,
    pub(super) max_established_outbound: u32,
    pub(super) request_timeout: Duration,
    pub(super) max_request_streams_per_connection: usize,
    pub(super) relay_request_timeout: Duration,
    pub(super) max_relay_request_streams_per_connection: usize,
    bootstrap_responder: Option<BootstrapResponderConfig>,
}

impl Default for BehaviourConfig {
    fn default() -> Self {
        Self {
            enable_upnp: false,
            relay_service: false,
            max_pending_inbound: 16,
            max_pending_outbound: 8,
            max_established_inbound: 24,
            max_established_outbound: 8,
            request_timeout: SYNC_REQUEST_TIMEOUT,
            max_request_streams_per_connection: SYNC_MAX_REQUEST_STREAMS_PER_CONNECTION,
            relay_request_timeout: RELAY_REQUEST_TIMEOUT,
            max_relay_request_streams_per_connection: RELAY_MAX_REQUEST_STREAMS_PER_CONNECTION,
            bootstrap_responder: None,
        }
    }
}

#[derive(Debug, Error)]
pub(super) enum BehaviourConfigError {
    #[error("public swarm connection limits must be non-zero")]
    ZeroConnectionLimit,
    #[error("public swarm connection limit overflow")]
    ConnectionLimitOverflow,
    #[error("public swarm request timeout must be non-zero")]
    ZeroRequestTimeout,
    #[error("public swarm request stream limit must be non-zero")]
    ZeroRequestStreams,
    #[error("public swarm relay request timeout must be non-zero")]
    ZeroRelayRequestTimeout,
    #[error("public swarm relay request stream limit must be non-zero")]
    ZeroRelayRequestStreams,
    #[error("public swarm relay request timeout must be shorter than the sync timeout")]
    RelayTimeoutNotShorter,
    #[error("public swarm request stream limits exceed what one connection carries")]
    RequestStreamsExceedConnection,
    #[error("public swarm bootstrap request timeout must be non-zero")]
    ZeroBootstrapRequestTimeout,
    #[error("public swarm bootstrap request stream limit must be one")]
    InvalidBootstrapRequestStreams,
}

impl BehaviourConfig {
    pub(super) fn with_connection_limits(
        enable_upnp: bool,
        max_pending_inbound: u32,
        max_pending_outbound: u32,
        max_established_inbound: u32,
        max_established_outbound: u32,
    ) -> Result<Self, BehaviourConfigError> {
        let config = Self {
            enable_upnp,
            max_pending_inbound,
            max_pending_outbound,
            max_established_inbound,
            max_established_outbound,
            ..Self::default()
        };
        config.maximum_established()?;
        Ok(config)
    }

    pub(super) const fn with_relay_service(mut self, enabled: bool) -> Self {
        self.relay_service = enabled;
        self
    }

    /// Enables the bounded, inbound-only bootstrap package lane.
    pub(super) fn with_bootstrap_responder(mut self) -> Self {
        self.bootstrap_responder = Some(BootstrapResponderConfig::default());
        self
    }

    fn maximum_established(self) -> Result<u32, BehaviourConfigError> {
        if self.max_pending_inbound == 0
            || self.max_pending_outbound == 0
            || self.max_established_inbound == 0
            || self.max_established_outbound == 0
        {
            return Err(BehaviourConfigError::ZeroConnectionLimit);
        }
        if self.request_timeout.is_zero() {
            return Err(BehaviourConfigError::ZeroRequestTimeout);
        }
        if self.max_request_streams_per_connection == 0 {
            return Err(BehaviourConfigError::ZeroRequestStreams);
        }
        if self.relay_request_timeout.is_zero() {
            return Err(BehaviourConfigError::ZeroRelayRequestTimeout);
        }
        if self.max_relay_request_streams_per_connection == 0 {
            return Err(BehaviourConfigError::ZeroRelayRequestStreams);
        }
        if self.relay_request_timeout >= self.request_timeout {
            return Err(BehaviourConfigError::RelayTimeoutNotShorter);
        }
        // Sync keeps its streams however many relay requests are open: all fit one connection.
        if self
            .max_request_streams_per_connection
            .saturating_add(self.max_relay_request_streams_per_connection)
            .saturating_add(ADDRESS_MAX_REQUEST_STREAMS_PER_CONNECTION)
            .saturating_add(BOOTSTRAP_MAX_REQUEST_STREAMS_PER_CONNECTION)
            > super::super::transport::DIRECT_MAX_MULTIPLEXED_STREAMS
        {
            return Err(BehaviourConfigError::RequestStreamsExceedConnection);
        }
        if let Some(bootstrap) = self.bootstrap_responder {
            if bootstrap.request_timeout.is_zero() {
                return Err(BehaviourConfigError::ZeroBootstrapRequestTimeout);
            }
            if bootstrap.max_request_streams_per_connection
                != BOOTSTRAP_MAX_REQUEST_STREAMS_PER_CONNECTION
            {
                return Err(BehaviourConfigError::InvalidBootstrapRequestStreams);
            }
        }
        self.max_established_inbound
            .checked_add(self.max_established_outbound)
            .ok_or(BehaviourConfigError::ConnectionLimitOverflow)
    }
}

/// The public transport behaviour. Chain admission stays in the runner's session state.
#[derive(NetworkBehaviour)]
#[behaviour(prelude = "libp2p::swarm::derive_prelude")]
pub(super) struct Behaviour {
    // AutoNAT has to see a dial-back's handshake before the limits refuse it.
    pub(super) autonat: Reachability,
    pub(super) sources: PendingPerSource,
    pub(super) limits: MemberLimits,
    pub(super) identify: identify::Behaviour,
    pub(super) ping: ping::Behaviour,
    pub(super) sync: request_response::Behaviour<TenraiCodec>,
    pub(super) relay: request_response::Behaviour<TenraiCodec>,
    pub(super) addresses: request_response::Behaviour<AddressCodec>,
    pub(super) bootstrap: Toggle<request_response::Behaviour<BootstrapCodec>>,
    pub(super) dcutr: dcutr::Behaviour,
    pub(super) relay_client: relay::client::Behaviour,
    pub(super) relay_service: Toggle<relay::Behaviour>,
    pub(super) upnp: Toggle<upnp::tokio::Behaviour>,
}

impl Behaviour {
    pub(super) fn new(
        local_key: &identity::Keypair,
        chain_id: Hash384,
        wire: WireLimits,
        metrics: std::sync::Arc<super::super::metrics::SwarmMetrics>,
        relay_client: relay::client::Behaviour,
        config: BehaviourConfig,
        book: Arc<AddressBook>,
    ) -> Result<Self, BehaviourConfigError> {
        let maximum_established = config.maximum_established()?;
        let local_peer_id = PeerId::from(local_key.public());
        let limits = connection_limits::ConnectionLimits::default()
            .with_max_pending_incoming(Some(config.max_pending_inbound))
            .with_max_pending_outgoing(Some(config.max_pending_outbound))
            .with_max_established_incoming(Some(config.max_established_inbound))
            .with_max_established_outgoing(Some(config.max_established_outbound))
            .with_max_established_per_peer(Some(MAX_CONNECTIONS_PER_PEER))
            .with_max_established(Some(maximum_established));
        let identify = identify::Behaviour::new(
            identify::Config::new_with_signed_peer_record(
                format!("/tenrai/{chain_id}/node/{P2P_WIRE_VERSION}"),
                local_key,
            )
            .with_agent_version(format!("tenraid/{}", env!("CARGO_PKG_VERSION")))
            // Advertise addresses confirmed by AutoNAT or UPnP
            // and the explicit addresses of a test network.
            .with_hide_listen_addrs(true)
            .with_interval(IDENTIFY_INTERVAL)
            .with_push_listen_addr_updates(true)
            .with_cache_size(IDENTIFY_CACHE_SIZE),
        );
        let sync = request_response::Behaviour::with_codec(
            TenraiCodec::new(wire, metrics.clone()),
            [(
                protocol_for_chain(chain_id),
                request_response::ProtocolSupport::Full,
            )],
            request_response::Config::default()
                .with_request_timeout(config.request_timeout)
                .with_max_concurrent_streams(config.max_request_streams_per_connection),
        );
        let relay = request_response::Behaviour::with_codec(
            TenraiCodec::relay(wire, metrics.clone()),
            [(
                relay_protocol_for_chain(chain_id),
                request_response::ProtocolSupport::Full,
            )],
            request_response::Config::default()
                .with_request_timeout(config.relay_request_timeout)
                .with_max_concurrent_streams(config.max_relay_request_streams_per_connection),
        );
        let addresses = request_response::Behaviour::with_codec(
            AddressCodec::new(metrics.clone()),
            [(
                validator_address::protocol_for_chain(chain_id),
                request_response::ProtocolSupport::Full,
            )],
            request_response::Config::default()
                .with_request_timeout(ADDRESS_REQUEST_TIMEOUT)
                .with_max_concurrent_streams(ADDRESS_MAX_REQUEST_STREAMS_PER_CONNECTION),
        );
        let member_allowance = if config.relay_service {
            relay_service::MEMBER_CONNECTIONS
        } else {
            0
        };
        let relay_service = config.relay_service.then(|| {
            relay::Behaviour::new(local_peer_id, relay_service::config(Arc::clone(&book)))
        });
        let bootstrap = config.bootstrap_responder.map(|bootstrap| {
            request_response::Behaviour::with_codec(
                BootstrapCodec,
                [(
                    bootstrap_protocol_for_chain(chain_id),
                    request_response::ProtocolSupport::Inbound,
                )],
                request_response::Config::default()
                    .with_request_timeout(bootstrap.request_timeout)
                    .with_max_concurrent_streams(bootstrap.max_request_streams_per_connection),
            )
        });
        Ok(Self {
            autonat: Reachability::new(autonat::Behaviour::new(
                local_peer_id,
                autonat::Config::default(),
            )),
            sources: PendingPerSource::new(PENDING_PER_SOURCE),
            limits: MemberLimits::new(limits, book, member_allowance),
            identify,
            ping: ping::Behaviour::new(
                ping::Config::new()
                    .with_interval(PING_INTERVAL)
                    .with_timeout(PING_TIMEOUT),
            ),
            sync,
            relay,
            addresses,
            bootstrap: Toggle::from(bootstrap),
            dcutr: dcutr::Behaviour::new(local_peer_id),
            relay_client,
            relay_service: Toggle::from(relay_service),
            upnp: Toggle::from(config.enable_upnp.then(upnp::tokio::Behaviour::default)),
        })
    }

    /// Seeds are explicit so AutoNAT never becomes a source of chain trust.
    pub(super) fn add_autonat_server(&mut self, peer_id: PeerId, address: Option<Multiaddr>) {
        self.autonat.add_server(peer_id, address);
    }
}

#[cfg(test)]
#[path = "tests/discovery/behaviour.rs"]
mod tests;
