use super::network_group_from_multiaddr;
use crate::p2p::swarm::subnet::NetworkGroup;
use libp2p::{
    Multiaddr, PeerId,
    core::{Endpoint, transport::PortUse},
    swarm::{ConnectionDenied, ConnectionId, FromSwarm, NetworkBehaviour, ToSwarm, dummy},
};
use std::{
    collections::HashMap,
    convert::Infallible,
    io,
    task::{Context, Poll},
    time::{Duration, Instant},
};

const WINDOW: Duration = Duration::from_secs(1);
const ATTEMPTS_PER_WINDOW: usize = 32;
const ATTEMPTS_PER_NETWORK: usize = 4;
const CONNECTIONS_PER_NETWORK: usize = 2;

#[derive(Default)]
pub(super) struct Admission {
    started: Option<Instant>,
    attempts: usize,
    networks: HashMap<NetworkGroup, usize>,
    connections: HashMap<ConnectionId, NetworkGroup>,
    active: HashMap<NetworkGroup, usize>,
}

impl Admission {
    fn admit(&mut self, network: NetworkGroup, now: Instant) -> bool {
        if self
            .started
            .is_none_or(|started| now.duration_since(started) >= WINDOW)
        {
            self.started = Some(now);
            self.attempts = 0;
            self.networks.clear();
        }
        if self.attempts >= ATTEMPTS_PER_WINDOW {
            return false;
        }
        let attempts = self.networks.entry(network).or_default();
        if *attempts >= ATTEMPTS_PER_NETWORK {
            return false;
        }
        *attempts += 1;
        self.attempts += 1;
        true
    }

    fn reserve(&mut self, connection: ConnectionId, network: NetworkGroup, now: Instant) -> bool {
        if self.active.get(&network).copied().unwrap_or_default() >= CONNECTIONS_PER_NETWORK
            || !self.admit(network, now)
        {
            return false;
        }
        self.connections.insert(connection, network);
        *self.active.entry(network).or_default() += 1;
        true
    }

    fn release(&mut self, connection: ConnectionId) {
        let Some(network) = self.connections.remove(&connection) else {
            return;
        };
        if let std::collections::hash_map::Entry::Occupied(mut active) = self.active.entry(network)
        {
            if *active.get() == 1 {
                active.remove();
            } else {
                *active.get_mut() -= 1;
            }
        }
    }
}

impl NetworkBehaviour for Admission {
    type ConnectionHandler = dummy::ConnectionHandler;
    type ToSwarm = Infallible;

    fn handle_pending_inbound_connection(
        &mut self,
        connection: ConnectionId,
        _: &Multiaddr,
        remote_addr: &Multiaddr,
    ) -> Result<(), ConnectionDenied> {
        if network_group_from_multiaddr(remote_addr)
            .is_some_and(|network| self.reserve(connection, network, Instant::now()))
        {
            Ok(())
        } else {
            Err(ConnectionDenied::new(io::Error::other(
                "peer directory admission limit",
            )))
        }
    }

    fn handle_established_inbound_connection(
        &mut self,
        _: ConnectionId,
        _: PeerId,
        _: &Multiaddr,
        _: &Multiaddr,
    ) -> Result<Self::ConnectionHandler, ConnectionDenied> {
        Ok(dummy::ConnectionHandler)
    }

    fn handle_established_outbound_connection(
        &mut self,
        _: ConnectionId,
        _: PeerId,
        _: &Multiaddr,
        _: Endpoint,
        _: PortUse,
    ) -> Result<Self::ConnectionHandler, ConnectionDenied> {
        Ok(dummy::ConnectionHandler)
    }

    fn on_swarm_event(&mut self, event: FromSwarm) {
        match event {
            FromSwarm::ListenFailure(failure) => self.release(failure.connection_id),
            FromSwarm::ConnectionClosed(closed) => self.release(closed.connection_id),
            _ => {}
        }
    }

    fn on_connection_handler_event(&mut self, _: PeerId, _: ConnectionId, event: Infallible) {
        match event {}
    }

    fn poll(&mut self, _: &mut Context<'_>) -> Poll<ToSwarm<Infallible, Infallible>> {
        Poll::Pending
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_network_cannot_take_the_global_quota() {
        let now = Instant::now();
        let mut admission = Admission::default();
        let network = NetworkGroup::Ipv4([192, 0, 1]);
        for _ in 0..ATTEMPTS_PER_NETWORK {
            assert!(admission.admit(network, now));
        }
        assert!(!admission.admit(network, now));
        assert!(admission.admit(NetworkGroup::Ipv4([192, 0, 2]), now));
        assert!(admission.admit(network, now + WINDOW));
        assert_eq!(admission.networks.len(), 1);
    }

    #[test]
    fn the_global_quota_bounds_network_entries() {
        let now = Instant::now();
        let mut admission = Admission::default();
        for subnet in 0..ATTEMPTS_PER_WINDOW {
            assert!(admission.admit(NetworkGroup::Ipv4([192, 0, subnet as u8]), now));
        }
        assert!(!admission.admit(NetworkGroup::Ipv4([192, 0, 250]), now));
        assert_eq!(admission.networks.len(), ATTEMPTS_PER_WINDOW);
    }

    #[test]
    fn a_network_reservation_lasts_until_the_connection_closes() {
        let now = Instant::now();
        let mut admission = Admission::default();
        let network = NetworkGroup::Ipv4([192, 0, 1]);
        let first = ConnectionId::new_unchecked(1);
        let second = ConnectionId::new_unchecked(2);
        let third = ConnectionId::new_unchecked(3);
        assert!(admission.reserve(first, network, now));
        assert!(admission.reserve(second, network, now));
        assert!(!admission.reserve(third, network, now + WINDOW));
        admission.release(first);
        assert!(admission.reserve(third, network, now + WINDOW));
        admission.release(second);
        admission.release(third);
        assert!(admission.active.is_empty());
        assert!(admission.connections.is_empty());
    }
}
