use libp2p::{
    Multiaddr, PeerId, autonat,
    core::{ConnectedPoint, Endpoint, transport::PortUse},
    swarm::{
        ConnectionDenied, ConnectionId, FromSwarm, NetworkBehaviour, THandler, THandlerInEvent,
        THandlerOutEvent, ToSwarm,
        behaviour::{ConnectionClosed, ConnectionEstablished, ListenFailure},
    },
};
use std::{
    collections::HashMap,
    task::{Context, Poll},
};

/// Tracks authenticated dial-backs and clears AutoNAT state for refused connections.
pub(crate) struct Reachability {
    autonat: autonat::Behaviour,
    handshakes: HashMap<ConnectionId, (PeerId, ConnectedPoint)>,
    inbound: HashMap<ConnectionId, (PeerId, ConnectedPoint)>,
    established: HashMap<PeerId, usize>,
}

impl Reachability {
    pub(crate) fn new(autonat: autonat::Behaviour) -> Self {
        Self {
            autonat,
            handshakes: HashMap::new(),
            inbound: HashMap::new(),
            established: HashMap::new(),
        }
    }

    fn established_with(&self, peer: &PeerId) -> usize {
        self.established.get(peer).copied().unwrap_or(0)
    }

    pub(crate) fn add_server(&mut self, peer: PeerId, address: Option<Multiaddr>) {
        self.autonat.add_server(peer, address);
    }

    fn reached(&mut self, connection_id: ConnectionId) {
        let Some((peer_id, endpoint)) = self.handshakes.remove(&connection_id) else {
            return;
        };
        let others = self.established_with(&peer_id);
        self.autonat
            .on_swarm_event(FromSwarm::ConnectionEstablished(ConnectionEstablished {
                peer_id,
                connection_id,
                endpoint: &endpoint,
                failed_addresses: &[],
                other_established: others,
            }));
        self.closed_unopened(peer_id, connection_id, &endpoint);
    }

    /// AutoNAT took the connection into its books, but it never opened.
    fn closed_unopened(
        &mut self,
        peer_id: PeerId,
        connection_id: ConnectionId,
        endpoint: &ConnectedPoint,
    ) {
        let remaining_established = self.established_with(&peer_id);
        self.autonat
            .on_swarm_event(FromSwarm::ConnectionClosed(ConnectionClosed {
                peer_id,
                connection_id,
                endpoint,
                cause: None,
                remaining_established,
            }));
    }
}

impl NetworkBehaviour for Reachability {
    type ConnectionHandler = THandler<autonat::Behaviour>;
    type ToSwarm = autonat::Event;

    fn handle_pending_inbound_connection(
        &mut self,
        connection_id: ConnectionId,
        local_addr: &Multiaddr,
        remote_addr: &Multiaddr,
    ) -> Result<(), ConnectionDenied> {
        self.autonat
            .handle_pending_inbound_connection(connection_id, local_addr, remote_addr)
    }

    fn handle_established_inbound_connection(
        &mut self,
        connection_id: ConnectionId,
        peer: PeerId,
        local_addr: &Multiaddr,
        remote_addr: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        let handler = self.autonat.handle_established_inbound_connection(
            connection_id,
            peer,
            local_addr,
            remote_addr,
        )?;
        self.inbound.insert(
            connection_id,
            (
                peer,
                ConnectedPoint::Listener {
                    local_addr: local_addr.clone(),
                    send_back_addr: remote_addr.clone(),
                },
            ),
        );
        Ok(handler)
    }

    fn handle_pending_outbound_connection(
        &mut self,
        connection_id: ConnectionId,
        maybe_peer: Option<PeerId>,
        addresses: &[Multiaddr],
        effective_role: Endpoint,
    ) -> Result<Vec<Multiaddr>, ConnectionDenied> {
        self.autonat.handle_pending_outbound_connection(
            connection_id,
            maybe_peer,
            addresses,
            effective_role,
        )
    }

    fn handle_established_outbound_connection(
        &mut self,
        connection_id: ConnectionId,
        peer: PeerId,
        addr: &Multiaddr,
        role_override: Endpoint,
        port_use: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        let handler = self.autonat.handle_established_outbound_connection(
            connection_id,
            peer,
            addr,
            role_override,
            port_use,
        )?;
        self.handshakes.insert(
            connection_id,
            (
                peer,
                ConnectedPoint::Dialer {
                    address: addr.clone(),
                    role_override,
                    port_use,
                },
            ),
        );
        Ok(handler)
    }

    fn on_swarm_event(&mut self, event: FromSwarm) {
        match event {
            FromSwarm::ConnectionEstablished(established) => {
                self.handshakes.remove(&established.connection_id);
                self.inbound.remove(&established.connection_id);
                self.established
                    .insert(established.peer_id, established.other_established + 1);
                self.autonat.on_swarm_event(event);
            }
            FromSwarm::ConnectionClosed(closed) => {
                if closed.remaining_established == 0 {
                    self.established.remove(&closed.peer_id);
                } else {
                    self.established
                        .insert(closed.peer_id, closed.remaining_established);
                }
                self.autonat.on_swarm_event(event);
            }
            FromSwarm::DialFailure(failure)
                if self.handshakes.contains_key(&failure.connection_id) =>
            {
                self.reached(failure.connection_id);
            }
            FromSwarm::ListenFailure(ListenFailure { connection_id, .. }) => {
                self.autonat.on_swarm_event(event);
                if let Some((peer_id, endpoint)) = self.inbound.remove(&connection_id) {
                    self.closed_unopened(peer_id, connection_id, &endpoint);
                }
            }
            event => self.autonat.on_swarm_event(event),
        }
    }

    fn on_connection_handler_event(
        &mut self,
        peer_id: PeerId,
        connection_id: ConnectionId,
        event: THandlerOutEvent<Self>,
    ) {
        self.autonat
            .on_connection_handler_event(peer_id, connection_id, event);
    }

    fn poll(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        self.autonat.poll(cx)
    }
}

#[cfg(test)]
#[path = "tests/discovery/reachability.rs"]
mod tests;
