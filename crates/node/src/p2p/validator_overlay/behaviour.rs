use super::super::{
    availability::AvailabilityWireLimits,
    codec::{
        AvailabilityCodec, ConsensusCodec, RouteCodec, validator_availability_protocol_for_chain,
        validator_consensus_protocol_for_chain, validator_route_protocol_for_chain,
    },
    consensus::ConsensusWireLimits,
    metrics::SwarmMetrics,
    pending_sources::PendingPerSource,
};
use libp2p::{
    connection_limits, ping, relay, request_response,
    swarm::{NetworkBehaviour, behaviour::toggle::Toggle},
    upnp,
};
use std::{sync::Arc, time::Duration};
use tenrai_primitives::Hash384;

/// Every other member may connect at once, as after this validator restarted.
pub(crate) const MAX_VALIDATOR_PEERS: u32 =
    tenrai_primitives::params::staking::MAX_VALIDATOR_RECORDS;
pub(super) const MAX_RELAY_LINKS: u32 = 16;
const MAX_PENDING_INBOUND: u32 = MAX_VALIDATOR_PEERS;
const MAX_PENDING_OUTBOUND: u32 = MAX_VALIDATOR_PEERS + MAX_RELAY_LINKS;
const MAX_ESTABLISHED_INBOUND: u32 = MAX_VALIDATOR_PEERS;
const MAX_ESTABLISHED_OUTBOUND: u32 = MAX_VALIDATOR_PEERS + MAX_RELAY_LINKS;
const MAX_ESTABLISHED_TOTAL: u32 = MAX_VALIDATOR_PEERS + MAX_RELAY_LINKS;
// A reconnect or a simultaneous dial briefly holds two; the runner keeps one of them.
const MAX_CONNECTIONS_PER_PEER: u32 = 2;
const PENDING_PER_SOURCE: usize = 8;
// libp2p reports a ping failure only after two in a row, so a dead link shows after about 30 s.
const PING_INTERVAL: Duration = Duration::from_secs(5);
const PING_TIMEOUT: Duration = Duration::from_secs(10);
const CONSENSUS_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const CONSENSUS_MAX_CONCURRENT_STREAMS: usize = 32;
const AVAILABILITY_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const AVAILABILITY_MAX_CONCURRENT_STREAMS: usize = 32;
const ROUTE_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const ROUTE_MAX_CONCURRENT_STREAMS: usize = 4;

/// Fixed resource bounds for the direct validator overlay.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct BehaviourConfig {
    max_pending_inbound: u32,
    max_pending_outbound: u32,
    max_established_inbound: u32,
    max_established_outbound: u32,
    max_established_total: u32,
    consensus_request_timeout: Duration,
    consensus_max_concurrent_streams: usize,
    availability_request_timeout: Duration,
    availability_max_concurrent_streams: usize,
}

impl BehaviourConfig {
    pub(crate) const fn validator_overlay() -> Self {
        Self {
            max_pending_inbound: MAX_PENDING_INBOUND,
            max_pending_outbound: MAX_PENDING_OUTBOUND,
            max_established_inbound: MAX_ESTABLISHED_INBOUND,
            max_established_outbound: MAX_ESTABLISHED_OUTBOUND,
            max_established_total: MAX_ESTABLISHED_TOTAL,
            consensus_request_timeout: CONSENSUS_REQUEST_TIMEOUT,
            consensus_max_concurrent_streams: CONSENSUS_MAX_CONCURRENT_STREAMS,
            availability_request_timeout: AVAILABILITY_REQUEST_TIMEOUT,
            availability_max_concurrent_streams: AVAILABILITY_MAX_CONCURRENT_STREAMS,
        }
    }
}

impl Default for BehaviourConfig {
    fn default() -> Self {
        Self::validator_overlay()
    }
}

/// The direct transport used exclusively for validator authentication and finality traffic.
#[derive(NetworkBehaviour)]
#[behaviour(prelude = "libp2p::swarm::derive_prelude")]
pub(crate) struct Behaviour {
    pub(crate) sources: PendingPerSource,
    pub(crate) limits: connection_limits::Behaviour,
    pub(crate) ping: ping::Behaviour,
    pub(crate) consensus: request_response::Behaviour<ConsensusCodec>,
    pub(crate) availability: request_response::Behaviour<AvailabilityCodec>,
    pub(crate) routes: request_response::Behaviour<RouteCodec>,
    pub(crate) relay_client: relay::client::Behaviour,
    pub(crate) upnp: Toggle<upnp::tokio::Behaviour>,
}

impl Behaviour {
    pub(crate) fn new(
        chain_id: Hash384,
        consensus_wire: ConsensusWireLimits,
        availability_wire: AvailabilityWireLimits,
        metrics: Arc<SwarmMetrics>,
        config: BehaviourConfig,
        relay_client: relay::client::Behaviour,
        enable_upnp: bool,
    ) -> Self {
        let limits = connection_limits::ConnectionLimits::default()
            .with_max_pending_incoming(Some(config.max_pending_inbound))
            .with_max_pending_outgoing(Some(config.max_pending_outbound))
            .with_max_established_incoming(Some(config.max_established_inbound))
            .with_max_established_outgoing(Some(config.max_established_outbound))
            .with_max_established_per_peer(Some(MAX_CONNECTIONS_PER_PEER))
            .with_max_established(Some(config.max_established_total));
        let consensus = request_response::Behaviour::with_codec(
            ConsensusCodec::new(consensus_wire, metrics.clone()),
            [(
                validator_consensus_protocol_for_chain(chain_id),
                request_response::ProtocolSupport::Full,
            )],
            request_response::Config::default()
                .with_request_timeout(config.consensus_request_timeout)
                .with_max_concurrent_streams(config.consensus_max_concurrent_streams),
        );
        let routes = request_response::Behaviour::with_codec(
            RouteCodec::new(metrics.clone()),
            [(
                validator_route_protocol_for_chain(chain_id),
                request_response::ProtocolSupport::Full,
            )],
            request_response::Config::default()
                .with_request_timeout(ROUTE_REQUEST_TIMEOUT)
                .with_max_concurrent_streams(ROUTE_MAX_CONCURRENT_STREAMS),
        );
        let availability = request_response::Behaviour::with_codec(
            AvailabilityCodec::new(availability_wire, metrics),
            [(
                validator_availability_protocol_for_chain(chain_id),
                request_response::ProtocolSupport::Full,
            )],
            request_response::Config::default()
                .with_request_timeout(config.availability_request_timeout)
                .with_max_concurrent_streams(config.availability_max_concurrent_streams),
        );

        Self {
            sources: PendingPerSource::new(PENDING_PER_SOURCE),
            limits: connection_limits::Behaviour::new(limits),
            ping: ping::Behaviour::new(
                ping::Config::new()
                    .with_interval(PING_INTERVAL)
                    .with_timeout(PING_TIMEOUT),
            ),
            consensus,
            availability,
            routes,
            relay_client,
            upnp: Toggle::from(enable_upnp.then(upnp::tokio::Behaviour::default)),
        }
    }
}

#[cfg(test)]
#[path = "tests/behaviour.rs"]
mod tests;
