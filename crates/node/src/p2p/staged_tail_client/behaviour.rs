use super::super::{
    codec::{TenraiCodec, protocol_for_chain},
    wire::WireLimits,
};
use libp2p::{connection_limits, request_response, swarm::NetworkBehaviour};
use std::{sync::Arc, time::Duration};
use tenrai_primitives::Hash384;

use crate::p2p::metrics::SwarmMetrics;

pub(super) const STAGED_TAIL_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// The node's own request, and what the pinned peer asks it meanwhile: the status refresh of its
/// anti-entropy and its peer exchange. A stream over the bound is dropped, and the peer drops a
/// session whose status refresh failed.
const MAX_TAIL_STREAMS: usize = 3;

#[derive(NetworkBehaviour)]
#[behaviour(prelude = "libp2p::swarm::derive_prelude")]
pub(super) struct Behaviour {
    limits: connection_limits::Behaviour,
    pub(super) sync: request_response::Behaviour<TenraiCodec>,
}

impl Behaviour {
    pub(super) fn new(chain_id: Hash384, wire: WireLimits, metrics: Arc<SwarmMetrics>) -> Self {
        let limits = connection_limits::ConnectionLimits::default()
            .with_max_pending_incoming(Some(0))
            .with_max_pending_outgoing(Some(1))
            .with_max_established_incoming(Some(0))
            .with_max_established_outgoing(Some(1))
            .with_max_established_per_peer(Some(1))
            .with_max_established(Some(1));
        let sync = request_response::Behaviour::with_codec(
            TenraiCodec::new(wire, metrics),
            [(
                protocol_for_chain(chain_id),
                request_response::ProtocolSupport::Full,
            )],
            request_response::Config::default()
                .with_request_timeout(STAGED_TAIL_REQUEST_TIMEOUT)
                .with_max_concurrent_streams(MAX_TAIL_STREAMS),
        );
        Self {
            limits: connection_limits::Behaviour::new(limits),
            sync,
        }
    }
}
