use libp2p::{
    Multiaddr, PeerId,
    core::{Endpoint, multiaddr::Protocol, transport::PortUse},
    swarm::{
        ConnectionDenied, ConnectionId, FromSwarm, NetworkBehaviour, THandler, THandlerInEvent,
        THandlerOutEvent, ToSwarm, behaviour::ListenFailure, dummy,
    },
};
use std::{
    collections::HashMap,
    convert::Infallible,
    task::{Context, Poll},
};

/// An IPv4 address, or the /64 an IPv6 host can pick its addresses from.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Source {
    V4([u8; 4]),
    V6([u8; 8]),
}

#[derive(Debug, thiserror::Error)]
#[error("too many connections from this address are still being set up")]
struct Crowded;

/// Caps the inbound connections one address may have in setup at once. Setup includes the
/// handshake, so without this a single host could hold every handshake slot by stalling.
pub(crate) struct PendingPerSource {
    limit: usize,
    pending: HashMap<ConnectionId, Source>,
    per_source: HashMap<Source, usize>,
}

impl PendingPerSource {
    pub(crate) fn new(limit: usize) -> Self {
        Self {
            limit: limit.max(1),
            pending: HashMap::new(),
            per_source: HashMap::new(),
        }
    }

    fn release(&mut self, connection_id: ConnectionId) {
        let Some(source) = self.pending.remove(&connection_id) else {
            return;
        };
        if let Some(count) = self.per_source.get_mut(&source) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.per_source.remove(&source);
            }
        }
    }
}

fn source(address: &Multiaddr) -> Option<Source> {
    if address
        .iter()
        .any(|protocol| matches!(protocol, Protocol::P2pCircuit))
    {
        return None;
    }
    address.iter().find_map(|protocol| match protocol {
        Protocol::Ip4(address) => Some(Source::V4(address.octets())),
        Protocol::Ip6(address) => Some(match address.to_ipv4_mapped() {
            Some(mapped) => Source::V4(mapped.octets()),
            None => {
                let octets = address.octets();
                let mut prefix = [0; 8];
                prefix.copy_from_slice(&octets[..8]);
                Source::V6(prefix)
            }
        }),
        _ => None,
    })
}

impl NetworkBehaviour for PendingPerSource {
    type ConnectionHandler = dummy::ConnectionHandler;
    type ToSwarm = Infallible;

    fn handle_pending_inbound_connection(
        &mut self,
        connection_id: ConnectionId,
        _: &Multiaddr,
        remote_addr: &Multiaddr,
    ) -> Result<(), ConnectionDenied> {
        let Some(source) = source(remote_addr) else {
            return Ok(());
        };
        let count = self.per_source.entry(source).or_default();
        if *count >= self.limit {
            return Err(ConnectionDenied::new(Crowded));
        }
        *count += 1;
        self.pending.insert(connection_id, source);
        Ok(())
    }

    fn handle_established_inbound_connection(
        &mut self,
        connection_id: ConnectionId,
        _: PeerId,
        _: &Multiaddr,
        _: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        self.release(connection_id);
        Ok(dummy::ConnectionHandler)
    }

    fn handle_established_outbound_connection(
        &mut self,
        _: ConnectionId,
        _: PeerId,
        _: &Multiaddr,
        _: Endpoint,
        _: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        Ok(dummy::ConnectionHandler)
    }

    fn on_swarm_event(&mut self, event: FromSwarm) {
        match event {
            FromSwarm::ListenFailure(ListenFailure { connection_id, .. }) => {
                self.release(connection_id)
            }
            FromSwarm::ConnectionEstablished(established) => {
                self.release(established.connection_id)
            }
            _ => {}
        }
    }

    fn on_connection_handler_event(
        &mut self,
        _: PeerId,
        _: ConnectionId,
        event: THandlerOutEvent<Self>,
    ) {
        match event {}
    }

    fn poll(&mut self, _: &mut Context<'_>) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        Poll::Pending
    }
}

#[cfg(test)]
#[path = "tests/relay/pending_sources.rs"]
mod tests;
