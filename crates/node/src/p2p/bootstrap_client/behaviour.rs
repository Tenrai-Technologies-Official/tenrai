use super::super::codec::bootstrap_protocol_for_chain;
use super::admitted_codec::AdmittedBootstrapCodec;
use libp2p::{connection_limits, request_response, swarm::NetworkBehaviour};
use std::sync::Arc;
use std::time::Duration;
use tenrai_primitives::Hash384;
use tenrai_traidag_storage::BootstrapMetadataReservation;

use super::MAX_BOOTSTRAP_PEERS;

/// A chunk of 4 MiB from each of four providers within this needs about 9 Mbit/s.
pub(super) const BOOTSTRAP_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(NetworkBehaviour)]
#[behaviour(prelude = "libp2p::swarm::derive_prelude")]
pub(super) struct Behaviour {
    limits: connection_limits::Behaviour,
    pub(super) bootstrap: request_response::Behaviour<AdmittedBootstrapCodec>,
}

impl Behaviour {
    pub(super) fn new(
        chain_id: Hash384,
        memory: Option<Arc<BootstrapMetadataReservation>>,
    ) -> Self {
        let limits = connection_limits::ConnectionLimits::default()
            .with_max_pending_incoming(Some(0))
            .with_max_pending_outgoing(Some(MAX_BOOTSTRAP_PEERS as u32))
            .with_max_established_incoming(Some(0))
            .with_max_established_outgoing(Some(MAX_BOOTSTRAP_PEERS as u32))
            .with_max_established_per_peer(Some(1))
            .with_max_established(Some(MAX_BOOTSTRAP_PEERS as u32));
        let bootstrap = request_response::Behaviour::with_codec(
            AdmittedBootstrapCodec::new(memory),
            [(
                bootstrap_protocol_for_chain(chain_id),
                request_response::ProtocolSupport::Outbound,
            )],
            request_response::Config::default()
                .with_request_timeout(BOOTSTRAP_REQUEST_TIMEOUT)
                .with_max_concurrent_streams(1),
        );
        Self {
            limits: connection_limits::Behaviour::new(limits),
            bootstrap,
        }
    }
}
