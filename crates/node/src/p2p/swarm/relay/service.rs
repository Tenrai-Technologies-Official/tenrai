use super::peerbook::is_public_discovery_address;
use crate::p2p::{
    host::NodeHost,
    node_auth::NodeIdentityId,
    overlay_hints::{OverlayHints, RelayHint},
    validator_address::AddressBook,
};
use libp2p::{
    Multiaddr, PeerId, StreamProtocol, core::ConnectedPoint, multiaddr::Protocol, relay,
    swarm::ConnectionId,
};
use std::{
    collections::HashMap,
    num::NonZeroU32,
    sync::Arc,
    time::{Duration, Instant},
};
use tracing::{debug, info};

const COMMITTEE: usize = crate::p2p::validator_overlay::MAX_VALIDATOR_PEERS as usize;
pub(super) const MEMBER_CONNECTIONS: usize = 2 * COMMITTEE;
const MAX_CIRCUITS: usize = 1_024;
/// Ending a circuit drops a validator link.
const CIRCUIT_DURATION: Duration = Duration::from_secs(24 * 60 * 60);
const RESERVATION_DURATION: Duration = Duration::from_secs(60 * 60);
const MAX_RELAY_HINTS: usize = 16;

pub(crate) fn config(book: Arc<AddressBook>) -> relay::Config {
    relay::Config {
        max_reservations: MEMBER_CONNECTIONS,
        max_reservations_per_peer: 2,
        reservation_duration: RESERVATION_DURATION,
        reservation_rate_limiters: vec![Box::new(CommitteeOnly(Arc::clone(&book)))],
        max_circuits: MAX_CIRCUITS,
        max_circuits_per_peer: 2 * COMMITTEE,
        max_circuit_duration: CIRCUIT_DURATION,
        max_circuit_bytes: 0,
        circuit_src_rate_limiters: vec![Box::new(CommitteeOnly(book))],
    }
    .reservation_rate_per_peer(
        NonZeroU32::new(30).expect("non-zero"),
        Duration::from_secs(60),
    )
    .circuit_src_per_peer(
        NonZeroU32::new(128).expect("non-zero"),
        Duration::from_secs(1),
    )
}

struct CommitteeOnly(Arc<AddressBook>);

impl relay::RateLimiter for CommitteeOnly {
    fn try_next(&mut self, peer: PeerId, _: &Multiaddr, _: Instant) -> bool {
        self.0.member_identity(&peer).is_some()
    }
}

pub(super) struct RelayClients {
    book: Arc<AddressBook>,
    connections: HashMap<ConnectionId, PeerId>,
}

impl RelayClients {
    pub(super) fn new(book: Arc<AddressBook>) -> Self {
        Self {
            book,
            connections: HashMap::new(),
        }
    }

    /// `None` for a public peer, otherwise whether the member's connection stays.
    pub(super) fn established(
        &mut self,
        peer: PeerId,
        connection: ConnectionId,
        endpoint: &ConnectedPoint,
        proven: Option<NodeIdentityId>,
    ) -> Option<bool> {
        let registered = self.book.member_identity(&peer)?;
        if !endpoint.is_listener() || endpoint.is_relayed() || proven != Some(registered) {
            return Some(false);
        }
        self.connections.insert(connection, peer);
        Some(true)
    }

    pub(super) fn closed(&mut self, connection: ConnectionId) -> bool {
        self.connections.remove(&connection).is_some()
    }
}

#[allow(deprecated)]
pub(super) fn log_event(event: relay::Event) {
    match event {
        relay::Event::ReservationReqAccepted {
            src_peer_id,
            renewed: false,
        } => info!(validator = %src_peer_id, "a validator overlay reserved a relay slot here"),
        relay::Event::ReservationReqAccepted { renewed: true, .. } => {}
        relay::Event::StatusChanged {
            status: relay::Status::Enable,
        } => info!("other nodes reach this node; it relays for validators that they cannot reach"),
        relay::Event::StatusChanged {
            status: relay::Status::Disable,
        } => info!("this node relays for no validator until other nodes reach it again"),
        event => debug!(?event, "relay service"),
    }
}

pub(super) struct RelayHints {
    relays: HashMap<PeerId, (RelayHint, bool)>,
    public_address: Option<Multiaddr>,
    allow_private: bool,
    changed: bool,
}

impl RelayHints {
    pub(super) fn new(allow_private: bool) -> Self {
        Self {
            relays: HashMap::new(),
            public_address: None,
            allow_private,
            changed: false,
        }
    }

    pub(super) fn identified(
        &mut self,
        peer: PeerId,
        identity: Option<NodeIdentityId>,
        protocols: &[StreamProtocol],
        dialed: Option<&Multiaddr>,
        listening: &[Multiaddr],
    ) {
        let hint = identity.and_then(|identity| {
            hint(
                peer,
                identity,
                protocols,
                dialed,
                listening,
                self.allow_private,
            )
        });
        if self.relays.get(&peer) == hint.as_ref() {
            return;
        }
        match hint {
            Some(hint) => self.relays.insert(peer, hint),
            None => self.relays.remove(&peer),
        };
        self.changed = true;
    }

    pub(super) fn disconnected(&mut self, peer: &PeerId) {
        self.changed |= self.relays.remove(peer).is_some();
    }

    pub(super) fn reachable(&mut self, address: Option<Multiaddr>) {
        if self.public_address != address {
            self.public_address = address;
            self.changed = true;
        }
    }

    pub(super) fn publish(&mut self, node: &NodeHost) {
        if !std::mem::take(&mut self.changed) {
            return;
        }
        let mut relays = self.relays.values().collect::<Vec<_>>();
        relays.sort_by_key(|(hint, dialed)| (!dialed, hint.peer));
        node.overlay_hints().publish(OverlayHints {
            relays: relays
                .into_iter()
                .take(MAX_RELAY_HINTS)
                .map(|(hint, _)| hint.clone())
                .collect(),
            public_address: self.public_address.clone(),
        });
    }
}

/// `true` when this node dialed the address itself.
fn hint(
    peer: PeerId,
    identity: NodeIdentityId,
    protocols: &[StreamProtocol],
    dialed: Option<&Multiaddr>,
    listening: &[Multiaddr],
    allow_private: bool,
) -> Option<(RelayHint, bool)> {
    if !protocols.contains(&relay::HOP_PROTOCOL_NAME) {
        return None;
    }
    let usable = |address: &&Multiaddr| {
        !address
            .iter()
            .any(|item| matches!(item, Protocol::P2pCircuit))
            && (allow_private || is_public_discovery_address(address))
    };
    let quic = |address: &&Multiaddr| address.iter().any(|item| item == Protocol::QuicV1);
    let (address, dialed) = match dialed.filter(usable) {
        Some(address) => (address, true),
        None => (
            listening
                .iter()
                .filter(usable)
                .find(quic)
                .or_else(|| listening.iter().find(usable))?,
            false,
        ),
    };
    Some((
        RelayHint {
            peer,
            identity,
            address: without_peer(address),
        },
        dialed,
    ))
}

fn without_peer(address: &Multiaddr) -> Multiaddr {
    address
        .iter()
        .filter(|item| !matches!(item, Protocol::P2p(_)))
        .collect()
}

#[cfg(test)]
#[path = "../tests/relay/relay_service.rs"]
mod tests;
