use super::{PeerDiscovery, PublicGate, subnet::network_group_from_multiaddr};
use crate::p2p::{
    codec::{read_frame, write_frame},
    handshake::NodeHandshake,
    node_auth::NodeIdentityId,
    transport,
    wire::{PeerAdvertisement, PeerLane, PeerMessage, WireLimits},
};
use futures_util::StreamExt;
use libp2p::{
    Multiaddr, PeerId, StreamProtocol, Swarm, SwarmBuilder, connection_limits,
    futures::{AsyncRead, AsyncWrite},
    identity::Keypair,
    multiaddr::Protocol,
    request_response::{self, Message, ProtocolSupport},
    swarm::{ConnectionId, NetworkBehaviour, SwarmEvent, dial_opts::DialOpts},
};
use std::{
    collections::{HashMap, HashSet},
    future::pending,
    io,
    sync::Arc,
    time::Duration,
};
use tenrai_primitives::Hash384;
use tokio::time::{Instant, sleep_until, timeout_at};

mod admission;
use admission::Admission;

const MAX_INBOUND: u32 = 16;
const MAX_TARGETS: u32 = 8;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(4);
const SESSION_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(3);
const QUERY_TIMEOUT: Duration = Duration::from_secs(8);
const GET_PEERS_TAG: u8 = 11;
const PEERS_TAG: u8 = 12;

pub(super) fn directory_address(address: &Multiaddr, port: u16) -> Option<Multiaddr> {
    let mut parts = address.iter();
    let host = parts.next()?;
    if !matches!(
        host,
        Protocol::Ip4(_)
            | Protocol::Ip6(_)
            | Protocol::Dns(_)
            | Protocol::Dns4(_)
            | Protocol::Dns6(_)
    ) {
        return None;
    }
    match parts.next()? {
        Protocol::Tcp(_) => {}
        Protocol::Udp(_) if matches!(parts.next(), Some(Protocol::QuicV1)) => {}
        _ => return None,
    }
    let mut directory = Multiaddr::empty()
        .with(host.acquire())
        .with(Protocol::Udp(port))
        .with(Protocol::QuicV1);
    match parts.next() {
        Some(Protocol::P2p(peer)) => directory.push(Protocol::P2p(peer)),
        None => {}
        Some(_) => return None,
    }
    parts.next().is_none().then_some(directory)
}

#[derive(Clone)]
struct DirectoryCodec(WireLimits);

impl DirectoryCodec {
    fn response_limit(&self) -> usize {
        PeerMessage::frame_limit(PEERS_TAG, PeerLane::Sync, false, self.0)
            .expect("the peer list has a frame limit")
    }
}

impl request_response::Codec for DirectoryCodec {
    type Protocol = StreamProtocol;
    type Request = ();
    type Response = Vec<PeerAdvertisement>;

    async fn read_request<T>(&mut self, _: &Self::Protocol, io: &mut T) -> io::Result<()>
    where
        T: AsyncRead + Unpin + Send,
    {
        if read_frame(io, 1).await? != [GET_PEERS_TAG] {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid peer directory request",
            ));
        }
        Ok(())
    }

    async fn read_response<T>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Response>
    where
        T: AsyncRead + Unpin + Send,
    {
        let frame = read_frame(io, self.response_limit()).await?;
        if frame.first() == Some(&PEERS_TAG)
            && let Ok(PeerMessage::Peers(peers)) = PeerMessage::decode(&frame, self.0)
        {
            return Ok(peers);
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid peer directory response",
        ))
    }

    async fn write_request<T>(&mut self, _: &Self::Protocol, io: &mut T, _: ()) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        write_frame(io, PeerMessage::GetPeers.encode(), 1).await
    }

    async fn write_response<T>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
        peers: Self::Response,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        write_frame(
            io,
            PeerMessage::Peers(peers).encode(),
            self.response_limit(),
        )
        .await
    }
}

#[derive(NetworkBehaviour)]
#[behaviour(prelude = "libp2p::swarm::derive_prelude")]
struct DirectoryBehaviour {
    limits: connection_limits::Behaviour,
    admission: Admission,
    directory: request_response::Behaviour<DirectoryCodec>,
}

fn swarm(
    host_key: Keypair,
    handshake: NodeHandshake,
    chain_id: Hash384,
    wire: WireLimits,
    serve: bool,
) -> io::Result<Swarm<DirectoryBehaviour>> {
    let local = PeerId::from(host_key.public());
    let mut quic = transport::bounded_quic_config(
        transport::quic_config(&host_key).map_err(io::Error::other)?,
    );
    quic.handshake_timeout = HANDSHAKE_TIMEOUT;
    quic.max_concurrent_stream_limit = 2;
    let inbound = if serve { MAX_INBOUND } else { 0 };
    let outbound = if serve { 0 } else { MAX_TARGETS };
    let limits = connection_limits::ConnectionLimits::default()
        .with_max_pending_incoming(Some(inbound))
        .with_max_pending_outgoing(Some(outbound))
        .with_max_established_incoming(Some(inbound))
        .with_max_established_outgoing(Some(outbound))
        .with_max_established_per_peer(Some(1))
        .with_max_established(Some(inbound + outbound));
    let protocol =
        StreamProtocol::try_from_owned(format!("/tenrai/{}/peer-directory/1", chain_id.to_hex()))
            .expect("directory protocol begins with a slash");
    let support = if serve {
        ProtocolSupport::Inbound
    } else {
        ProtocolSupport::Outbound
    };
    SwarmBuilder::with_existing_identity(host_key)
        .with_tokio()
        .with_other_transport(move |_| transport::quic_transport(quic, handshake, local))
        .map_err(io::Error::other)?
        .with_dns()
        .map_err(io::Error::other)?
        .with_behaviour(move |_| DirectoryBehaviour {
            limits: connection_limits::Behaviour::new(limits),
            admission: Admission::default(),
            directory: request_response::Behaviour::with_codec(
                DirectoryCodec(wire),
                [(protocol, support)],
                request_response::Config::default()
                    .with_request_timeout(REQUEST_TIMEOUT)
                    .with_max_concurrent_streams(1),
            ),
        })
        .map_err(io::Error::other)
        .map(|builder| {
            builder
                .with_swarm_config(|config| {
                    config
                        .with_idle_connection_timeout(SESSION_TIMEOUT)
                        .with_max_negotiating_inbound_streams(1)
                        .with_substream_upgrade_protocol_override(transport::STREAM_NEGOTIATION)
                })
                .with_connection_timeout(HANDSHAKE_TIMEOUT)
                .build()
        })
}

struct DirectorySession {
    expires: Instant,
    requested: bool,
}

pub(super) struct DirectoryEvent(Option<SwarmEvent<DirectoryBehaviourEvent>>);

pub(super) struct DirectoryServer {
    swarm: Swarm<DirectoryBehaviour>,
    gate: Arc<PublicGate>,
    sessions: HashMap<ConnectionId, DirectorySession>,
}

impl DirectoryServer {
    pub(super) fn new(
        host_key: Keypair,
        handshake: NodeHandshake,
        gate: Arc<PublicGate>,
        chain_id: Hash384,
        wire: WireLimits,
        listen_addrs: &[Multiaddr],
    ) -> io::Result<Self> {
        let mut swarm = swarm(host_key, handshake, chain_id, wire, true)?;
        for address in listen_addrs {
            swarm.listen_on(address.clone()).map_err(io::Error::other)?;
        }
        Ok(Self {
            swarm,
            gate,
            sessions: HashMap::new(),
        })
    }

    pub(super) async fn event(&mut self) -> DirectoryEvent {
        let deadline = self.sessions.values().map(|session| session.expires).min();
        tokio::select! {
            event = self.swarm.select_next_some() => DirectoryEvent(Some(event)),
            () = async {
                match deadline {
                    Some(deadline) => sleep_until(deadline).await,
                    None => pending::<()>().await,
                }
            } => DirectoryEvent(None),
        }
    }

    pub(super) fn handle(
        &mut self,
        DirectoryEvent(event): DirectoryEvent,
        discovery: &mut PeerDiscovery,
    ) {
        let now = Instant::now();
        self.sessions.retain(|connection, session| {
            if session.expires <= now {
                self.swarm.close_connection(*connection);
                return false;
            }
            true
        });
        match event {
            Some(SwarmEvent::ConnectionEstablished {
                peer_id,
                connection_id,
                ..
            }) => {
                if self.gate.identity(&peer_id).is_some() {
                    self.sessions.insert(
                        connection_id,
                        DirectorySession {
                            expires: now + SESSION_TIMEOUT,
                            requested: false,
                        },
                    );
                } else {
                    self.swarm.close_connection(connection_id);
                }
            }
            Some(SwarmEvent::ConnectionClosed { connection_id, .. }) => {
                self.sessions.remove(&connection_id);
            }
            Some(SwarmEvent::Behaviour(DirectoryBehaviourEvent::Directory(
                request_response::Event::Message {
                    peer,
                    connection_id,
                    message: Message::Request { channel, .. },
                },
            ))) => {
                if let Some(session) = self.sessions.get_mut(&connection_id)
                    && !session.requested
                {
                    session.requested = true;
                    let peers = discovery.advertisements(peer);
                    if self
                        .swarm
                        .behaviour_mut()
                        .directory
                        .send_response(channel, peers)
                        .is_ok()
                    {
                        return;
                    }
                }
                self.swarm.close_connection(connection_id);
            }
            Some(SwarmEvent::Behaviour(DirectoryBehaviourEvent::Directory(
                request_response::Event::InboundFailure { connection_id, .. },
            ))) => {
                self.swarm.close_connection(connection_id);
            }
            Some(SwarmEvent::ListenerError { error, .. }) => {
                tracing::warn!(%error, "peer directory listener error");
            }
            _ => {}
        }
    }
}

pub(super) async fn query(
    host_key: Keypair,
    handshake: NodeHandshake,
    gate: Arc<PublicGate>,
    chain_id: Hash384,
    wire: WireLimits,
    addresses: &[Multiaddr],
) -> Vec<(PeerId, NodeIdentityId, Vec<PeerAdvertisement>)> {
    let local_identity = handshake.local_identity();
    let Ok(mut swarm) = swarm(host_key, handshake, chain_id, wire, false) else {
        return Vec::new();
    };
    let mut seen = HashSet::new();
    let mut dialing = HashMap::new();
    for address in addresses
        .iter()
        .filter(|address| seen.insert(*address))
        .take(MAX_TARGETS as usize)
    {
        let expected = match address.iter().last() {
            Some(Protocol::P2p(peer)) => Some(peer),
            _ => None,
        };
        let dial = match expected {
            Some(peer) => DialOpts::peer_id(peer)
                .addresses(vec![address.clone()])
                .build(),
            None => DialOpts::unknown_peer_id().address(address.clone()).build(),
        };
        let connection = dial.connection_id();
        if swarm.dial(dial).is_ok() {
            dialing.insert(connection, expected);
        }
    }
    let deadline = Instant::now() + QUERY_TIMEOUT;
    let mut requests = HashMap::new();
    let mut results = Vec::new();
    while !dialing.is_empty() || !requests.is_empty() {
        let Ok(event) = timeout_at(deadline, swarm.select_next_some()).await else {
            break;
        };
        match event {
            SwarmEvent::ConnectionEstablished {
                peer_id,
                connection_id,
                ..
            } => {
                if let Some(expected) = dialing.remove(&connection_id)
                    && expected.is_none_or(|expected| expected == peer_id)
                    && let Some(identity) = gate.identity(&peer_id)
                    && identity != local_identity
                {
                    let request = swarm.behaviour_mut().directory.send_request(&peer_id, ());
                    requests.insert(request, (peer_id, identity));
                } else {
                    swarm.close_connection(connection_id);
                }
            }
            SwarmEvent::OutgoingConnectionError { connection_id, .. } => {
                dialing.remove(&connection_id);
            }
            SwarmEvent::Behaviour(DirectoryBehaviourEvent::Directory(
                request_response::Event::Message {
                    peer,
                    connection_id,
                    message:
                        Message::Response {
                            request_id,
                            response,
                        },
                },
            )) => {
                if let Some((source, identity)) = requests.remove(&request_id)
                    && source == peer
                {
                    results.push((source, identity, response));
                }
                swarm.close_connection(connection_id);
            }
            SwarmEvent::Behaviour(DirectoryBehaviourEvent::Directory(
                request_response::Event::OutboundFailure {
                    request_id,
                    connection_id,
                    ..
                },
            )) => {
                requests.remove(&request_id);
                swarm.close_connection(connection_id);
            }
            _ => {}
        }
    }
    results
}
