use crate::p2p::validator_address::AddressBook;
use libp2p::{
    Multiaddr, PeerId,
    connection_limits::{self, ConnectionLimits},
    core::{Endpoint, transport::PortUse},
    swarm::{
        ConnectionDenied, ConnectionId, FromSwarm, NetworkBehaviour, THandler, THandlerInEvent,
        THandlerOutEvent, ToSwarm,
        behaviour::{ConnectionClosed, ConnectionEstablished, ListenFailure},
        dummy,
    },
};
use std::{
    collections::HashMap,
    convert::Infallible,
    io,
    sync::Arc,
    task::{Context, Poll},
};

const CONNECTIONS_PER_MEMBER: usize = 2;

/// Committee members using this node as relay get their own allowance.
pub(crate) struct MemberLimits {
    public: connection_limits::Behaviour,
    book: Arc<AddressBook>,
    allowance: usize,
    admitted: HashMap<ConnectionId, PeerId>,
    members: HashMap<ConnectionId, PeerId>,
}

impl MemberLimits {
    pub(crate) fn new(limits: ConnectionLimits, book: Arc<AddressBook>, allowance: usize) -> Self {
        Self {
            public: connection_limits::Behaviour::new(limits),
            book,
            allowance,
            admitted: HashMap::new(),
            members: HashMap::new(),
        }
    }

    fn member_connections(&self, peer: &PeerId) -> usize {
        self.members
            .values()
            .chain(self.admitted.values())
            .filter(|member| *member == peer)
            .count()
    }
}

impl NetworkBehaviour for MemberLimits {
    type ConnectionHandler = dummy::ConnectionHandler;
    type ToSwarm = Infallible;

    fn handle_pending_inbound_connection(
        &mut self,
        connection_id: ConnectionId,
        local_addr: &Multiaddr,
        remote_addr: &Multiaddr,
    ) -> Result<(), ConnectionDenied> {
        self.public
            .handle_pending_inbound_connection(connection_id, local_addr, remote_addr)
    }

    fn handle_established_inbound_connection(
        &mut self,
        connection_id: ConnectionId,
        peer: PeerId,
        local_addr: &Multiaddr,
        remote_addr: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        // Always called: this also frees the pending slot.
        let public = self.public.handle_established_inbound_connection(
            connection_id,
            peer,
            local_addr,
            remote_addr,
        );
        if self.book.member_identity(&peer).is_none() {
            return public;
        }
        if self.members.len() + self.admitted.len() >= self.allowance
            || self.member_connections(&peer) >= CONNECTIONS_PER_MEMBER
        {
            return Err(ConnectionDenied::new(io::Error::other(
                "the relay allowance for validators is full",
            )));
        }
        self.admitted.insert(connection_id, peer);
        Ok(dummy::ConnectionHandler)
    }

    fn handle_pending_outbound_connection(
        &mut self,
        connection_id: ConnectionId,
        maybe_peer: Option<PeerId>,
        addresses: &[Multiaddr],
        effective_role: Endpoint,
    ) -> Result<Vec<Multiaddr>, ConnectionDenied> {
        self.public.handle_pending_outbound_connection(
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
        self.public.handle_established_outbound_connection(
            connection_id,
            peer,
            addr,
            role_override,
            port_use,
        )
    }

    fn on_swarm_event(&mut self, event: FromSwarm) {
        match event {
            FromSwarm::ConnectionEstablished(ConnectionEstablished {
                connection_id,
                peer_id,
                ..
            }) if self.admitted.remove(&connection_id).is_some() => {
                self.members.insert(connection_id, peer_id);
            }
            FromSwarm::ConnectionClosed(ConnectionClosed { connection_id, .. })
                if self.members.remove(&connection_id).is_some() => {}
            FromSwarm::ListenFailure(ListenFailure { connection_id, .. }) => {
                self.admitted.remove(&connection_id);
                self.public.on_swarm_event(event);
            }
            event => self.public.on_swarm_event(event),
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
#[path = "tests/discovery/member_limits.rs"]
mod tests;
