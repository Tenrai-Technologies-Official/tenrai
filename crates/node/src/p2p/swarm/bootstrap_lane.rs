use super::super::session::PeerSession;
use super::Behaviour;
use crate::p2p::{
    bootstrap_wire::{BootstrapReject, BootstrapRequest, BootstrapResponse},
    codec::BootstrapCodecResponse,
};
use libp2p::{PeerId, Swarm, request_response};
use std::collections::HashMap;
use tracing::debug;

/// An authenticated request awaiting a bounded package-response worker.
pub(in super::super) struct BootstrapInbound {
    pub(in super::super) peer: PeerId,
    pub(in super::super) request_id: request_response::InboundRequestId,
    pub(in super::super) request: BootstrapRequest,
    pub(in super::super) channel: request_response::ResponseChannel<BootstrapCodecResponse>,
}

/// Gates the package lane on completed node authentication.
pub(in super::super) fn handle_event(
    swarm: &mut Swarm<Behaviour>,
    sessions: &HashMap<PeerId, PeerSession>,
    event: request_response::Event<BootstrapRequest, BootstrapCodecResponse>,
) -> Option<BootstrapInbound> {
    match event {
        request_response::Event::Message { peer, message, .. } => match message {
            request_response::Message::Request {
                request_id,
                request,
                channel,
            } => {
                if node_authenticated(sessions, peer) {
                    Some(BootstrapInbound {
                        peer,
                        request_id,
                        request,
                        channel,
                    })
                } else {
                    send_reject(swarm, peer, channel, BootstrapReject::Unavailable);
                    None
                }
            }
            request_response::Message::Response { .. } => {
                debug!(peer = %peer, "public swarm ignored an unexpected bootstrap response");
                None
            }
        },
        request_response::Event::OutboundFailure { peer, error, .. } => {
            debug!(peer = %peer, %error, "public swarm bootstrap request failed");
            None
        }
        request_response::Event::InboundFailure { peer, error, .. } => {
            debug!(peer = %peer, %error, "public swarm bootstrap response failed");
            None
        }
        request_response::Event::ResponseSent { .. } => None,
    }
}

/// Sends a package response after the runner has completed its bounded worker.
pub(in super::super) fn send_response(
    swarm: &mut Swarm<Behaviour>,
    peer: PeerId,
    channel: request_response::ResponseChannel<BootstrapCodecResponse>,
    response: BootstrapCodecResponse,
) -> bool {
    let Some(bootstrap) = swarm.behaviour_mut().bootstrap.as_mut() else {
        return false;
    };
    if bootstrap.send_response(channel, response).is_err() {
        debug!(peer = %peer, "public swarm bootstrap response channel closed");
        return false;
    }
    true
}

/// Refuses a request without opening the package or touching node state.
pub(in super::super) fn send_reject(
    swarm: &mut Swarm<Behaviour>,
    peer: PeerId,
    channel: request_response::ResponseChannel<BootstrapCodecResponse>,
    reject: BootstrapReject,
) {
    send_response(
        swarm,
        peer,
        channel,
        BootstrapResponse::Reject(reject).into(),
    );
}

fn node_authenticated(sessions: &HashMap<PeerId, PeerSession>, peer: PeerId) -> bool {
    sessions
        .get(&peer)
        .is_some_and(PeerSession::node_authenticated)
}
