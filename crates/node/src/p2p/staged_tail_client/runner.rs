use super::super::{
    codec::{WireRequest, WireResponse},
    handshake::NodeHandshake,
    links,
    node_auth::NodeIdentityId,
    transport,
    wire::PeerMessage,
};
use super::{
    Command, PendingRequest, REJECT_UNAVAILABLE, Session, StagedTailError, TailHello, TailPeer,
    TailResponse, behaviour::Behaviour, configured_peers, pinned,
};
use futures_util::StreamExt;
use libp2p::{PeerId, Swarm, SwarmBuilder, request_response, swarm::SwarmEvent};
use std::{
    collections::HashMap,
    io,
    sync::Arc,
    time::{Duration, Instant},
};
use tenrai_auth::MlDsa65KeygenSeed;
use tenrai_primitives::Hash384;
use tenrai_traidag::RuleSchedule;
use tokio::{
    sync::mpsc,
    time::{self, MissedTickBehavior},
};
use tracing::debug;

const STAGED_TAIL_SESSION_TIMEOUT: Duration = Duration::from_secs(45);
const STAGED_TAIL_TICK_INTERVAL: Duration = Duration::from_millis(250);
const REJECT_PROTOCOL: u8 = 2;

pub(super) struct Runner {
    chain_id: Hash384,
    genesis_id: Hash384,
    rules: RuleSchedule,
    local_hello: TailHello,
    swarm: Swarm<Behaviour>,
    peers: HashMap<PeerId, TailPeer>,
    session: Option<Session>,
    pending: Option<PendingRequest>,
}

impl Runner {
    pub(super) fn new(
        chain_id: Hash384,
        genesis_id: Hash384,
        rules: RuleSchedule,
        local_hello: TailHello,
        host_key: libp2p::identity::Keypair,
        node_identity: MlDsa65KeygenSeed,
        peers: Vec<super::super::swarm::SwarmPeer>,
    ) -> io::Result<Self> {
        let local_peer = PeerId::from(host_key.public());
        let local_identity = NodeIdentityId::for_public_key(node_identity.public_key().as_bytes());
        let peers = configured_peers(local_peer, local_identity, peers)?;
        let handshake = NodeHandshake::new(chain_id, node_identity, Arc::new(pinned(&peers)));
        let quic_config =
            transport::bounded_quic_config(transport::quic_config(&host_key).map_err(io_other)?);
        let tcp_handshake = handshake.clone();
        let wire = super::super::wire::WireLimits::for_rules(rules);
        let metrics = super::super::metrics::SwarmMetrics::new();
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
                    Ok(Behaviour::new(chain_id, wire, metrics))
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
            chain_id,
            genesis_id,
            rules,
            local_hello,
            swarm,
            peers,
            session: None,
            pending: None,
        })
    }

    pub(super) async fn run(mut self, mut commands: mpsc::Receiver<Command>) -> io::Result<()> {
        let mut tick = time::interval(STAGED_TAIL_TICK_INTERVAL);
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
        if !self.peers.contains_key(&command.peer) {
            let _ = command.reply.send(Err(StagedTailError::Rejected));
            return;
        }
        if self.pending.is_some() {
            let _ = command.reply.send(Err(StagedTailError::Busy));
            return;
        }
        if let Some(active) = self
            .session
            .as_ref()
            .filter(|session| session.peer != command.peer)
            .map(|session| session.peer)
        {
            self.disconnect(active);
        }
        if command.request.requires_status() && !self.session.as_ref().is_some_and(Session::ready) {
            let _ = command.reply.send(Err(StagedTailError::Rejected));
            return;
        }
        self.pending = Some(PendingRequest {
            peer: command.peer,
            request: command.request,
            reply: command.reply,
            request_id: None,
            deadline: Instant::now() + STAGED_TAIL_SESSION_TIMEOUT,
        });
        if self
            .session
            .as_ref()
            .is_some_and(|session| session.peer == command.peer)
        {
            self.dispatch_tail_request(command.peer);
        } else if self.session.is_none() {
            self.dial(command.peer);
        }
    }

    fn dial(&mut self, peer: PeerId) {
        let Some(configured) = self.peers.get(&peer) else {
            self.finish_peer_request(peer, Err(StagedTailError::Rejected));
            return;
        };
        if self
            .swarm
            .dial(links::dial(peer, configured.addresses.clone()))
            .is_err()
        {
            self.fail_peer(peer, StagedTailError::Unavailable);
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
                    || self.session.is_some()
                    || !self
                        .pending
                        .as_ref()
                        .is_some_and(|pending| pending.peer == peer_id)
                {
                    self.swarm.close_connection(connection_id);
                    return;
                }
                self.session = Some(Session::new(peer_id));
                self.dispatch_tail_request(peer_id);
            }
            SwarmEvent::ConnectionClosed {
                peer_id,
                num_established,
                cause,
                ..
            } => {
                debug!(peer = %peer_id, ?cause, "staged tail connection closed");
                if num_established == 0 {
                    self.remove_peer(peer_id);
                    self.finish_peer_request(peer_id, Err(StagedTailError::Unavailable));
                }
            }
            SwarmEvent::Behaviour(super::behaviour::BehaviourEvent::Sync(event)) => {
                self.handle_sync_event(event)
            }
            SwarmEvent::Behaviour(super::behaviour::BehaviourEvent::Limits(event)) => {
                match event {}
            }
            SwarmEvent::OutgoingConnectionError { peer_id, error, .. } => {
                if let Some(peer) = peer_id {
                    self.remove_peer(peer);
                    self.finish_peer_request(peer, Err(StagedTailError::Unavailable));
                }
                debug!(%error, "staged tail client dial failed");
            }
            _ => {}
        }
    }

    fn handle_sync_event(&mut self, event: request_response::Event<WireRequest, WireResponse>) {
        match event {
            request_response::Event::Message { peer, message, .. } => match message {
                request_response::Message::Response {
                    request_id,
                    response,
                } => self.handle_sync_response(peer, request_id, response.0),
                request_response::Message::Request {
                    request, channel, ..
                } => self.answer(peer, request.0, channel),
            },
            request_response::Event::OutboundFailure {
                peer,
                request_id,
                error,
                ..
            } => {
                let matches_request = self.pending.as_ref().is_some_and(|pending| {
                    pending.peer == peer && pending.request_id == Some(request_id)
                });
                if matches_request {
                    debug!(peer = %peer, %error, "staged tail request failed");
                    self.fail_peer(peer, StagedTailError::Unavailable);
                }
            }
            request_response::Event::InboundFailure { peer, .. } => self.reject_peer(peer),
            request_response::Event::ResponseSent { .. } => {}
        }
    }

    /// The pinned peer refreshes this node's status as it does for every session, and drops the
    /// session when it gets no status back; it also asks for peers once. The node answers both and
    /// serves nothing else while it recovers.
    fn answer(
        &mut self,
        peer: PeerId,
        request: PeerMessage,
        channel: request_response::ResponseChannel<WireResponse>,
    ) {
        let connected = self
            .session
            .as_ref()
            .is_some_and(|session| session.peer == peer);
        let response = match request {
            _ if !connected => PeerMessage::Reject(REJECT_PROTOCOL),
            PeerMessage::Hello(_) => PeerMessage::Hello(self.local_hello.into_wire()),
            PeerMessage::GetPeers => PeerMessage::Peers(Vec::new()),
            _ => PeerMessage::Reject(REJECT_UNAVAILABLE),
        };
        let _ = self
            .swarm
            .behaviour_mut()
            .sync
            .send_response(channel, WireResponse(response));
        if !connected {
            self.reject_peer(peer);
        }
    }

    fn handle_sync_response(
        &mut self,
        peer: PeerId,
        request_id: request_response::OutboundRequestId,
        response: PeerMessage,
    ) {
        let connected = self
            .session
            .as_ref()
            .is_some_and(|session| session.peer == peer);
        let matches_request = self
            .pending
            .as_ref()
            .is_some_and(|pending| pending.peer == peer && pending.request_id == Some(request_id));
        if !connected || !matches_request {
            self.reject_peer(peer);
            return;
        }
        let pending = self
            .pending
            .take()
            .expect("matched staged tail request is present");
        let outcome = match pending.request.accept_response(response) {
            Ok(TailResponse::Hello(hello)) => match self
                .session
                .as_mut()
                .filter(|session| session.peer == peer)
                .ok_or(StagedTailError::Protocol)
                .and_then(|session| {
                    session.accept_hello(self.chain_id, self.genesis_id, self.rules, hello)?;
                    Ok(TailResponse::Hello(hello))
                }) {
                Ok(response) => Ok(response),
                Err(error) => Err(error),
            },
            outcome => outcome,
        };
        let protocol_violation = matches!(&outcome, Err(StagedTailError::Protocol));
        let _ = pending.reply.send(outcome);
        if protocol_violation {
            self.disconnect(peer);
        }
    }

    fn dispatch_tail_request(&mut self, peer: PeerId) {
        let Some(request) = self.pending.as_ref().and_then(|pending| {
            (pending.peer == peer && pending.request_id.is_none()).then(|| pending.request.clone())
        }) else {
            return;
        };
        if request.requires_status() && !self.session.as_ref().is_some_and(Session::ready) {
            self.fail_peer(peer, StagedTailError::Protocol);
            return;
        }
        let request_id = self
            .swarm
            .behaviour_mut()
            .sync
            .send_request(&peer, WireRequest(request.into_wire(self.local_hello)));
        if let Some(pending) = self.pending.as_mut().filter(|pending| pending.peer == peer) {
            pending.request_id = Some(request_id);
        }
    }

    fn expire(&mut self) {
        let expired = self
            .pending
            .as_ref()
            .and_then(|pending| (pending.deadline <= Instant::now()).then_some(pending.peer));
        if let Some(peer) = expired {
            self.fail_peer(peer, StagedTailError::Unavailable);
        }
    }

    fn reject_peer(&mut self, peer: PeerId) {
        self.fail_peer(peer, StagedTailError::Protocol);
    }

    fn fail_peer(&mut self, peer: PeerId, error: StagedTailError) {
        self.finish_peer_request(peer, Err(error));
        self.disconnect(peer);
    }

    fn finish_peer_request(
        &mut self,
        peer: PeerId,
        outcome: Result<super::TailResponse, StagedTailError>,
    ) {
        let matches_peer = self
            .pending
            .as_ref()
            .is_some_and(|pending| pending.peer == peer);
        if matches_peer && let Some(pending) = self.pending.take() {
            let _ = pending.reply.send(outcome);
        }
    }

    fn disconnect(&mut self, peer: PeerId) {
        self.remove_peer(peer);
        let _ = self.swarm.disconnect_peer_id(peer);
    }

    fn remove_peer(&mut self, peer: PeerId) {
        if self
            .session
            .as_ref()
            .is_some_and(|session| session.peer == peer)
        {
            self.session = None;
        }
    }
}

fn io_other(error: impl std::error::Error + Send + Sync + 'static) -> io::Error {
    io::Error::other(error)
}
