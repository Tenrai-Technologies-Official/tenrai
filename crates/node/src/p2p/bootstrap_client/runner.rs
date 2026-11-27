use super::super::{
    bootstrap_sync::BootstrapTransportError,
    bootstrap_wire::{BootstrapReject, BootstrapRequest, BootstrapResponse},
    codec::BootstrapCodecResponse,
    handshake::NodeHandshake,
    links,
    node_auth::NodeIdentityId,
    swarm::SwarmPeer,
    transport,
};
use super::{
    BootstrapPeer, Command, PendingRequest, behaviour::Behaviour, configured_peers, pinned,
};
use futures_util::StreamExt;
use libp2p::{
    PeerId, Swarm, SwarmBuilder, request_response,
    swarm::{ConnectionId, SwarmEvent},
};
use std::{
    collections::HashMap,
    io,
    sync::Arc,
    time::{Duration, Instant},
};
use tenrai_auth::MlDsa65KeygenSeed;
use tenrai_primitives::Hash384;
use tokio::{
    sync::mpsc,
    time::{self, MissedTickBehavior},
};
use tracing::debug;

const BOOTSTRAP_SESSION_TIMEOUT: Duration = Duration::from_secs(45);
const BOOTSTRAP_TICK_INTERVAL: Duration = Duration::from_millis(250);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LinkState {
    Dialing(ConnectionId),
    Authenticated(ConnectionId),
    Retiring(ConnectionId),
}

pub(super) struct Runner {
    swarm: Swarm<Behaviour>,
    peers: HashMap<PeerId, BootstrapPeer>,
    links: HashMap<PeerId, LinkState>,
    pending: HashMap<PeerId, PendingRequest>,
}

impl Runner {
    pub(super) fn new(
        chain_id: Hash384,
        host_key: libp2p::identity::Keypair,
        node_identity: MlDsa65KeygenSeed,
        peers: Vec<SwarmPeer>,
        memory: Option<Arc<tenrai_traidag_storage::BootstrapMetadataReservation>>,
    ) -> io::Result<Self> {
        let local_peer = PeerId::from(host_key.public());
        let local_identity = NodeIdentityId::for_public_key(node_identity.public_key().as_bytes());
        let peers = configured_peers(local_peer, local_identity, peers)?;
        let handshake = NodeHandshake::new(chain_id, node_identity, Arc::new(pinned(&peers)));
        let quic_config =
            transport::bounded_quic_config(transport::quic_config(&host_key).map_err(io_other)?);
        let tcp_handshake = handshake.clone();
        let swarm = SwarmBuilder::with_existing_identity(host_key)
            .with_tokio()
            .with_other_transport(move |keypair| {
                transport::tcp_transport(keypair, tcp_handshake, transport::bounded_yamux_config())
            })
            .map_err(io_other)?
            .with_other_transport(move |_| {
                transport::quic_transport(quic_config, handshake, local_peer)
            })
            .map_err(io_other)?
            .with_dns()
            .map_err(io_other)?
            .with_behaviour(
                move |_| -> Result<Behaviour, Box<dyn std::error::Error + Send + Sync>> {
                    Ok(Behaviour::new(chain_id, memory))
                },
            )
            .map_err(io_other)?
            .with_swarm_config(|config| {
                config
                    .with_idle_connection_timeout(transport::DIRECT_IDLE_CONNECTION_TIMEOUT)
                    .with_max_negotiating_inbound_streams(
                        transport::DIRECT_MAX_NEGOTIATING_INBOUND_STREAMS,
                    )
            })
            .with_connection_timeout(transport::DIRECT_CONNECTION_TIMEOUT)
            .build();
        Ok(Self {
            swarm,
            peers,
            links: HashMap::new(),
            pending: HashMap::new(),
        })
    }

    pub(super) async fn run(mut self, mut commands: mpsc::Receiver<Command>) -> io::Result<()> {
        let mut tick = time::interval(BOOTSTRAP_TICK_INTERVAL);
        tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                event = self.swarm.select_next_some() => self.handle_swarm_event(event),
                command = commands.recv() => match command {
                    Some(command) => self.handle_command(command),
                    None => return Ok(()),
                },
                _ = tick.tick() => self.expire(),
            }
        }
    }

    fn handle_command(&mut self, command: Command) {
        if command.reply.is_closed() {
            return;
        }
        self.release_abandoned(command.peer);
        if !self.peers.contains_key(&command.peer) || self.pending.contains_key(&command.peer) {
            let error = if self.peers.contains_key(&command.peer) {
                BootstrapTransportError::Busy
            } else {
                BootstrapTransportError::Rejected
            };
            let _ = command.reply.send(Err(error));
            return;
        }
        self.pending.insert(
            command.peer,
            PendingRequest {
                request: command.request,
                reply: command.reply,
                request_id: None,
                deadline: Instant::now() + BOOTSTRAP_SESSION_TIMEOUT,
            },
        );
        self.advance_request(command.peer);
    }

    /// A live successor may reuse an in-flight dial, but never an old retiring stream.
    fn advance_request(&mut self, peer: PeerId) {
        self.release_abandoned(peer);
        if !self.pending.contains_key(&peer) {
            return;
        }
        match self.links.get(&peer) {
            Some(LinkState::Authenticated(_)) => self.dispatch_bootstrap_request(peer),
            Some(LinkState::Dialing(_) | LinkState::Retiring(_)) => {}
            None => self.dial(peer),
        }
    }

    fn dial(&mut self, peer: PeerId) {
        let Some(configured) = self.peers.get(&peer) else {
            self.finish_peer_request(peer, Err(BootstrapTransportError::Rejected));
            return;
        };
        let options = links::dial(peer, configured.addresses.clone());
        let connection = options.connection_id();
        self.links.insert(peer, LinkState::Dialing(connection));
        if self.swarm.dial(options).is_err() {
            self.links.remove(&peer);
            self.finish_peer_request(peer, Err(BootstrapTransportError::Unavailable));
        }
    }

    fn handle_swarm_event(&mut self, event: SwarmEvent<super::behaviour::BehaviourEvent>) {
        match event {
            SwarmEvent::ConnectionEstablished {
                peer_id,
                connection_id,
                endpoint,
                ..
            } => {
                if !endpoint.is_dialer()
                    || !self.peers.contains_key(&peer_id)
                    || self.links.get(&peer_id) != Some(&LinkState::Dialing(connection_id))
                {
                    self.swarm.close_connection(connection_id);
                    return;
                }
                self.links
                    .insert(peer_id, LinkState::Authenticated(connection_id));
                self.advance_request(peer_id);
            }
            SwarmEvent::ConnectionClosed {
                peer_id,
                connection_id,
                ..
            } => {
                self.connection_closed(peer_id, connection_id);
            }
            SwarmEvent::Behaviour(super::behaviour::BehaviourEvent::Bootstrap(event)) => {
                self.handle_bootstrap_event(event)
            }
            SwarmEvent::Behaviour(super::behaviour::BehaviourEvent::Limits(event)) => {
                match event {}
            }
            SwarmEvent::OutgoingConnectionError {
                peer_id,
                connection_id,
                error,
            } => {
                let owner = self.links.iter().find_map(|(peer, state)| {
                    (*state == LinkState::Dialing(connection_id)).then_some(*peer)
                });
                if let Some(peer) = owner {
                    self.links.remove(&peer);
                    self.finish_peer_request(peer, Err(BootstrapTransportError::Unavailable));
                }
                debug!(?peer_id, %error, "bootstrap client dial failed");
            }
            _ => {}
        }
    }

    fn connection_closed(&mut self, peer: PeerId, connection: ConnectionId) {
        match self.links.get(&peer).copied() {
            Some(LinkState::Retiring(owned)) if owned == connection => {
                self.links.remove(&peer);
                self.advance_request(peer);
            }
            Some(LinkState::Authenticated(owned)) if owned == connection => {
                self.links.remove(&peer);
                self.finish_peer_request(peer, Err(BootstrapTransportError::Unavailable));
            }
            _ => {}
        }
    }

    fn handle_bootstrap_event(
        &mut self,
        event: request_response::Event<BootstrapRequest, BootstrapCodecResponse>,
    ) {
        match event {
            request_response::Event::Message {
                peer,
                connection_id,
                message,
            } => match message {
                request_response::Message::Response {
                    request_id,
                    response,
                } => {
                    let matches_request = self
                        .pending
                        .get(&peer)
                        .is_some_and(|pending| pending.request_id == Some(request_id));
                    // The local behaviour assigns request IDs.
                    // A reply to an expired request can arrive after its retry.
                    // Leave the newer request and its session active.
                    if !matches_request {
                        debug!(peer = %peer, "ignored a retired bootstrap response");
                        return;
                    }
                    if let Some(LinkState::Authenticated(owned)) = self.links.get(&peer)
                        && *owned != connection_id
                    {
                        return;
                    }
                    if self.links.get(&peer) != Some(&LinkState::Authenticated(connection_id)) {
                        self.reject_peer(peer);
                        return;
                    }
                    let outcome = match response.into_received() {
                        BootstrapResponse::Reject(BootstrapReject::Busy) => {
                            Err(BootstrapTransportError::Busy)
                        }
                        BootstrapResponse::Reject(BootstrapReject::Unavailable) => {
                            Err(BootstrapTransportError::NotHeld)
                        }
                        BootstrapResponse::Reject(BootstrapReject::InvalidRequest) => {
                            Err(BootstrapTransportError::Rejected)
                        }
                        response => Ok(response),
                    };
                    // Reuse the connection for successive bootstrap requests.
                    // Each epoch end and chunk needs its own request.
                    self.finish_peer_request(peer, outcome);
                }
                request_response::Message::Request { .. } => {
                    if self.links.get(&peer) == Some(&LinkState::Authenticated(connection_id)) {
                        self.reject_peer(peer);
                    }
                }
            },
            request_response::Event::OutboundFailure {
                peer,
                request_id,
                connection_id,
                error,
                ..
            } => {
                let matches_request = self
                    .pending
                    .get(&peer)
                    .is_some_and(|pending| pending.request_id == Some(request_id));
                if matches_request
                    && self.links.get(&peer) == Some(&LinkState::Authenticated(connection_id))
                {
                    debug!(peer = %peer, %error, "bootstrap request failed");
                    self.fail_peer(peer, BootstrapTransportError::Unavailable);
                }
            }
            request_response::Event::InboundFailure {
                peer,
                connection_id,
                ..
            }
            | request_response::Event::ResponseSent {
                peer,
                connection_id,
                ..
            } => {
                if self.links.get(&peer) == Some(&LinkState::Authenticated(connection_id)) {
                    self.reject_peer(peer);
                }
            }
        }
    }

    fn dispatch_bootstrap_request(&mut self, peer: PeerId) {
        if !matches!(self.links.get(&peer), Some(LinkState::Authenticated(_))) {
            return;
        }
        let Some(request) = self.pending.get(&peer).and_then(|pending| {
            pending
                .request_id
                .is_none()
                .then(|| pending.request.clone())
        }) else {
            return;
        };
        let request_id = self
            .swarm
            .behaviour_mut()
            .bootstrap
            .send_request(&peer, request);
        if let Some(pending) = self.pending.get_mut(&peer) {
            pending.request_id = Some(request_id);
        }
    }

    fn expire(&mut self) {
        let now = Instant::now();
        let peers = self.pending.keys().copied().collect::<Vec<_>>();
        for peer in peers {
            self.release_abandoned(peer);
            if self
                .pending
                .get(&peer)
                .is_some_and(|request| request.deadline <= now)
            {
                self.fail_peer(peer, BootstrapTransportError::Unavailable);
            }
        }
    }

    fn release_abandoned(&mut self, peer: PeerId) {
        if !self
            .pending
            .get(&peer)
            .is_some_and(|request| request.reply.is_closed())
        {
            return;
        }
        if self
            .pending
            .remove(&peer)
            .is_some_and(|request| request.request_id.is_some())
        {
            self.retire_link(peer);
        }
    }

    fn reject_peer(&mut self, peer: PeerId) {
        self.fail_peer(peer, BootstrapTransportError::Rejected);
    }

    fn fail_peer(&mut self, peer: PeerId, error: BootstrapTransportError) {
        self.finish_peer_request(peer, Err(error));
        self.retire_link(peer);
    }

    fn finish_peer_request(
        &mut self,
        peer: PeerId,
        outcome: Result<BootstrapResponse, BootstrapTransportError>,
    ) {
        if let Some(pending) = self.pending.remove(&peer) {
            let _ = pending.reply.send(outcome);
        }
    }

    fn retire_link(&mut self, peer: PeerId) {
        if let Some(LinkState::Authenticated(connection)) = self.links.get(&peer).copied() {
            self.links.insert(peer, LinkState::Retiring(connection));
            // If the pool already removed this established connection, its exact
            // ConnectionClosed event still owns the waiting successor's restart.
            self.swarm.close_connection(connection);
        }
    }
}

fn io_other(error: impl std::error::Error + Send + Sync + 'static) -> io::Error {
    io::Error::other(error)
}

#[cfg(test)]
mod tests;
