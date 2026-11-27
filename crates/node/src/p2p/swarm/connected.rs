use super::{
    behaviour::Behaviour,
    runner::{RunnerState, disconnect_peer, local_hello, protocol_violation, send_or_disconnect},
};
use crate::p2p::{host::NodeHost, invalid_data};
use libp2p::{PeerId, Swarm};
use std::io;
use tracing::{debug, info};

/// Takes over a connection whose handshake proved an ML-DSA identity. `replacing` is set when
/// it takes the place of another connection to the same peer.
pub(super) fn connected(
    node: &NodeHost,
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    peer: PeerId,
    replacing: bool,
) {
    let Some(identity) = state.gate.identity(&peer) else {
        debug!(peer = %peer, "public swarm connection carries no proven identity");
        disconnect_peer(swarm, state, peer);
        return;
    };
    if !state.discovery.accepts_node_identity(peer, identity) {
        protocol_violation(
            swarm,
            state,
            peer,
            invalid_data("peer changed its pinned ML-DSA node identity"),
        );
        return;
    }
    if state.identity_is_active_elsewhere(peer, identity) {
        debug!(peer = %peer, "public swarm refused a duplicate ML-DSA node identity");
        disconnect_peer(swarm, state, peer);
        return;
    }
    let marked = state.sessions.get_mut(&peer).map(|session| {
        (
            session.mark_node_authenticated(identity),
            session.is_outbound(),
        )
    });
    let outbound = match marked {
        Some((Ok(()), outbound)) => outbound,
        Some((Err(error), _)) => {
            protocol_violation(swarm, state, peer, error);
            return;
        }
        None => return,
    };
    if !replacing {
        info!("peer {peer} connected");
    }
    state.addresses.session_started(swarm, peer);
    if !outbound {
        return;
    }
    match local_hello(node, state) {
        Ok(hello) => send_or_disconnect(swarm, state, peer, hello),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
            debug!(
                peer = %peer,
                "public swarm deferred its status handshake while local state is busy"
            );
        }
        Err(_) => disconnect_peer(swarm, state, peer),
    }
}
