use super::behaviour::Behaviour;
use crate::p2p::{node_auth::NodeIdentityId, overlay_hints::RelayHint};
use libp2p::{
    Multiaddr, PeerId, Swarm, core::transport::ListenerId, multiaddr::Protocol, swarm::ConnectionId,
};
use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    time::{Duration, Instant},
};
use tracing::{debug, info};

const RESERVATIONS: usize = 2;
const RETRY_BASE: Duration = Duration::from_secs(30);
const RETRY_MAX: Duration = Duration::from_secs(10 * 60);

#[derive(Default)]
pub(super) struct Relays {
    reservations: HashMap<ListenerId, Reservation>,
    failures: HashMap<PeerId, Failure>,
    /// Named in other members' records.
    named: HashSet<PeerId>,
    hinted: HashMap<PeerId, NodeIdentityId>,
    links: HashMap<ConnectionId, PeerId>,
}

struct Reservation {
    relay: PeerId,
    identity: NodeIdentityId,
    network: Option<Vec<u8>>,
    circuits: Vec<Multiaddr>,
}

struct Failure {
    count: u32,
    retry_at: Instant,
}

impl Relays {
    pub(super) fn maintain(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        hints: &[RelayHint],
        local_peer: &PeerId,
        now: Instant,
    ) -> bool {
        let reservations = &self.reservations;
        self.failures.retain(|peer, _| {
            hints.iter().any(|hint| hint.peer == *peer)
                || reservations
                    .values()
                    .any(|reservation| reservation.relay == *peer)
        });
        let mut started = false;
        while self.reservations.len() < RESERVATIONS {
            let Some(hint) = self.next_relay(hints, local_peer, now) else {
                break;
            };
            let address = hint
                .address
                .clone()
                .with(Protocol::P2p(hint.peer))
                .with(Protocol::P2pCircuit);
            match swarm.listen_on(address) {
                Ok(listener) => {
                    debug!(relay = %hint.peer, "validator overlay asks a relay for a slot");
                    self.reservations.insert(
                        listener,
                        Reservation {
                            relay: hint.peer,
                            identity: hint.identity,
                            network: network(&hint.address),
                            circuits: Vec::new(),
                        },
                    );
                    started = true;
                }
                Err(error) => {
                    debug!(relay = %hint.peer, %error, "validator overlay could not use a relay");
                    self.failed(hint.peer, now);
                }
            }
        }
        started
    }

    fn next_relay<'a>(
        &self,
        hints: &'a [RelayHint],
        local_peer: &PeerId,
        now: Instant,
    ) -> Option<&'a RelayHint> {
        let taken = self
            .reservations
            .values()
            .map(|reservation| reservation.relay)
            .collect::<HashSet<_>>();
        let networks = self
            .reservations
            .values()
            .filter_map(|reservation| reservation.network.clone())
            .collect::<HashSet<_>>();
        let free = hints
            .iter()
            .filter(|hint| {
                hint.peer != *local_peer
                    && !taken.contains(&hint.peer)
                    && self
                        .failures
                        .get(&hint.peer)
                        .is_none_or(|failure| failure.retry_at <= now)
            })
            .collect::<Vec<_>>();
        free.iter()
            .copied()
            .find(|hint| network(&hint.address).is_none_or(|net| !networks.contains(&net)))
            .or_else(|| free.first().copied())
    }

    pub(super) fn listening(&mut self, listener: ListenerId, address: &Multiaddr) -> bool {
        let Some(reservation) = self.reservations.get_mut(&listener) else {
            return false;
        };
        let circuit = without_local_peer(address);
        if !reservation.circuits.contains(&circuit) {
            if reservation.circuits.is_empty() {
                info!(relay = %reservation.relay, "validator overlay can be reached through a relay");
            }
            reservation.circuits.push(circuit);
        }
        self.failures.remove(&reservation.relay);
        true
    }

    pub(super) fn expired(&mut self, listener: ListenerId, address: &Multiaddr) -> bool {
        let Some(reservation) = self.reservations.get_mut(&listener) else {
            return false;
        };
        let circuit = without_local_peer(address);
        reservation.circuits.retain(|known| *known != circuit);
        true
    }

    pub(super) fn closed(&mut self, listener: ListenerId, now: Instant) -> bool {
        let Some(reservation) = self.reservations.remove(&listener) else {
            return false;
        };
        if reservation.circuits.is_empty() {
            debug!(relay = %reservation.relay, "a relay gave this validator no slot");
        } else {
            info!(relay = %reservation.relay, "validator overlay lost its slot at a relay");
        }
        self.failed(reservation.relay, now);
        true
    }

    pub(super) fn circuits(&self) -> impl Iterator<Item = &Multiaddr> {
        self.reservations
            .values()
            .flat_map(|reservation| &reservation.circuits)
    }

    pub(super) fn set_named(&mut self, named: HashSet<PeerId>) {
        self.named = named;
    }

    pub(super) fn know_hints(&mut self, hints: &[RelayHint]) {
        self.hinted = hints
            .iter()
            .map(|hint| (hint.peer, hint.identity))
            .collect();
    }

    pub(super) fn is_relay(&self, peer: &PeerId) -> bool {
        self.named.contains(peer)
            || self.hinted.contains_key(peer)
            || self
                .reservations
                .values()
                .any(|reservation| reservation.relay == *peer)
    }

    pub(super) fn gate_entries(&self) -> HashMap<PeerId, Option<NodeIdentityId>> {
        let mut entries = self
            .named
            .iter()
            .map(|peer| (*peer, None))
            .collect::<HashMap<_, _>>();
        for (peer, identity) in &self.hinted {
            entries.insert(*peer, Some(*identity));
        }
        for reservation in self.reservations.values() {
            entries.insert(reservation.relay, Some(reservation.identity));
        }
        entries
    }

    pub(super) fn connected(&mut self, connection: ConnectionId, relay: PeerId) {
        self.links.insert(connection, relay);
    }

    pub(super) fn disconnected(&mut self, connection: ConnectionId) -> bool {
        self.links.remove(&connection).is_some()
    }

    fn failed(&mut self, relay: PeerId, now: Instant) {
        let failure = self.failures.entry(relay).or_insert(Failure {
            count: 0,
            retry_at: now,
        });
        failure.count = failure.count.saturating_add(1).min(8);
        let wait = RETRY_BASE.saturating_mul(1 << (failure.count - 1));
        failure.retry_at = now + wait.min(RETRY_MAX);
    }
}

/// IPv4 /16 or IPv6 /32, likely one operator.
fn network(address: &Multiaddr) -> Option<Vec<u8>> {
    address.iter().find_map(|protocol| match protocol {
        Protocol::Ip4(ip) => Some(ip.octets()[..2].to_vec()),
        Protocol::Ip6(ip) => match ip.to_ipv4_mapped() {
            Some(mapped) => Some(mapped.octets()[..2].to_vec()),
            None => Some(ip.octets()[..4].to_vec()),
        },
        _ => None,
    })
}

fn without_local_peer(address: &Multiaddr) -> Multiaddr {
    let mut address = address.clone();
    if matches!(address.iter().last(), Some(Protocol::P2p(_))) {
        address.pop();
    }
    address
}

pub(super) fn ip_of(address: &Multiaddr) -> Option<IpAddr> {
    address.iter().find_map(|protocol| match protocol {
        Protocol::Ip4(ip) => Some(IpAddr::V4(ip)),
        Protocol::Ip6(ip) => Some(IpAddr::V6(ip)),
        _ => None,
    })
}

#[cfg(test)]
#[path = "tests/relays.rs"]
mod tests;
