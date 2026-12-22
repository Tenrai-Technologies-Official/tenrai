use super::handshake::NodeHandshake;
use super::path_rate::PathRateFactory;
use futures_util::{
    AsyncWriteExt,
    future::{BoxFuture, poll_fn},
};
use libp2p::{
    Multiaddr, PeerId, Transport,
    core::{
        ConnectedPoint, Endpoint, StreamMuxer, UpgradeInfo,
        muxing::StreamMuxerBox,
        transport::{
            DialOpts as TransportDialOpts, ListenerId, PortUse, TransportError, TransportEvent,
        },
        upgrade::{self, InboundConnectionUpgrade, OutboundConnectionUpgrade},
    },
    identity::Keypair,
    tls::TlsStream,
};
use quinn::congestion::ControllerFactory;
use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

#[cfg(test)]
#[path = "tests/transport/wan_transport.rs"]
pub(crate) mod wan_tests;

pub(super) const CHANNEL_BINDING_BYTES: usize = 48;

const EXPORTER_LABEL: &[u8] = b"EXPORTER-TRAI-P2P-NODE-AUTH-V1";
const EXPORTER_CONTEXT: &[u8] = b"TRAI/P2P/CHANNEL-BINDING/1";

pub(super) const DIRECT_CONNECTION_TIMEOUT: Duration = Duration::from_secs(10);
pub(super) const DIRECT_IDLE_CONNECTION_TIMEOUT: Duration = Duration::from_secs(90);
pub(super) const DIRECT_MAX_NEGOTIATING_INBOUND_STREAMS: usize = 32;
// Every relay and sync request both peers may have open, see the behaviour's limits.
pub(super) const DIRECT_MAX_MULTIPLEXED_STREAMS: usize = 64;
pub(super) const DIRECT_QUIC_MAX_CONCURRENT_STREAMS: u32 = DIRECT_MAX_MULTIPLEXED_STREAMS as u32;
pub(super) const DIRECT_QUIC_MAX_STREAM_DATA: u32 = super::wire::MAX_FRAME_BYTES as u32;
pub(super) const DIRECT_QUIC_MAX_CONNECTION_DATA: u32 = 8 * 1024 * 1024;
pub(super) const DIRECT_QUIC_IDLE_TIMEOUT_MILLIS: u32 = 30_000;
const QUIC_RECEIVE_BUFFER_BYTES: usize = 512 * 1024;
pub(super) const DIRECT_QUIC_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(10);
pub(super) const OVERLAY_MAX_MULTIPLEXED_STREAMS: usize = 128;
/// A relay or member that died without a goodbye is noticed within this.
pub(super) const OVERLAY_QUIC_IDLE_TIMEOUT_MILLIS: u32 = 5_000;
pub(super) const OVERLAY_QUIC_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(1);
pub(super) const OVERLAY_MAX_NEGOTIATING_INBOUND_STREAMS: usize = 32;
/// A request leaves together with the protocol name of its stream. Every request opens a
/// stream, and confirming the name first would cost each one a round trip.
pub(super) const STREAM_NEGOTIATION: upgrade::Version = upgrade::Version::V1Lazy;

pub(super) type ChannelBinding = [u8; CHANNEL_BINDING_BYTES];

pub(super) fn quic_config(keypair: &Keypair) -> Result<libp2p::quic::Config, BoundTlsError> {
    let client = libp2p::tls::make_client_config_with_provider(
        keypair,
        None,
        tenrai_transport::pinned_provider(),
    )
    .map_err(|_| BoundTlsError::QuicConfig)?;
    let server =
        libp2p::tls::make_server_config_with_provider(keypair, tenrai_transport::pinned_provider())
            .map_err(|_| BoundTlsError::QuicConfig)?;
    let client = quinn::crypto::rustls::QuicClientConfig::try_from(client)
        .map_err(|_| BoundTlsError::QuicConfig)?;
    let server = quinn::crypto::rustls::QuicServerConfig::try_from(server)
        .map_err(|_| BoundTlsError::QuicConfig)?;
    Ok(libp2p::quic::Config::new_with_tls_configs(
        keypair,
        Arc::new(client),
        Arc::new(server),
    ))
}

/// Congestion control on QUIC connections.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum QuicCongestionControl {
    /// What quinn uses on its own; it takes every lost packet as congestion.
    Cubic,
    /// Keeps its sending rate on long links that lose a packet now and then: [`PathRate`], which
    /// works after BBR.
    ///
    /// [`PathRate`]: super::path_rate::PathRate
    #[default]
    Bbr,
}

impl QuicCongestionControl {
    pub fn parse(value: &str) -> io::Result<Self> {
        match value {
            "cubic" => Ok(Self::Cubic),
            "bbr" => Ok(Self::Bbr),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "quic_congestion_control must be `cubic` or `bbr`",
            )),
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Cubic => "cubic",
            Self::Bbr => "bbr",
        }
    }

    pub(super) fn factory(self) -> Option<Arc<dyn ControllerFactory + Send + Sync>> {
        match self {
            Self::Cubic => None,
            Self::Bbr => Some(Arc::new(PathRateFactory)),
        }
    }
}

pub(super) fn with_congestion_control(
    config: libp2p::quic::Config,
    control: QuicCongestionControl,
) -> libp2p::quic::Config {
    match control.factory() {
        Some(factory) => config.with_congestion_controller(factory),
        None => config,
    }
}

pub(super) fn bounded_quic_config(mut config: libp2p::quic::Config) -> libp2p::quic::Config {
    config.handshake_timeout = DIRECT_CONNECTION_TIMEOUT;
    config.max_idle_timeout = DIRECT_QUIC_IDLE_TIMEOUT_MILLIS;
    config.keep_alive_interval = DIRECT_QUIC_KEEP_ALIVE_INTERVAL;
    config.max_concurrent_stream_limit = DIRECT_QUIC_MAX_CONCURRENT_STREAMS;
    config.max_stream_data = DIRECT_QUIC_MAX_STREAM_DATA;
    config.max_connection_data = DIRECT_QUIC_MAX_CONNECTION_DATA;
    config
}

pub(super) fn default_quic_receive_buffer_bytes() -> Option<usize> {
    let read = |name: &str| -> Option<usize> {
        std::fs::read_to_string(format!("/proc/sys/net/core/{name}"))
            .ok()?
            .trim()
            .parse()
            .ok()
    };
    quic_receive_buffer_request(read("rmem_max")?, read("rmem_default")?)
}

fn quic_receive_buffer_request(rmem_max: usize, rmem_default: usize) -> Option<usize> {
    let request = QUIC_RECEIVE_BUFFER_BYTES.min(rmem_max);
    (request.saturating_mul(2) > rmem_default).then_some(request)
}

pub(super) fn bounded_yamux_config() -> libp2p::yamux::Config {
    let mut config = libp2p::yamux::Config::default();
    config.set_max_num_streams(DIRECT_MAX_MULTIPLEXED_STREAMS);
    config
}

/// Validators keep many requests in flight, forwarded ones included.
pub(super) fn overlay_yamux_config() -> libp2p::yamux::Config {
    let mut config = libp2p::yamux::Config::default();
    config.set_max_num_streams(OVERLAY_MAX_MULTIPLEXED_STREAMS);
    config
}

pub(super) fn overlay_quic_config(config: libp2p::quic::Config) -> libp2p::quic::Config {
    let mut config = bounded_quic_config(config);
    config.max_concurrent_stream_limit = OVERLAY_MAX_MULTIPLEXED_STREAMS as u32;
    config.max_idle_timeout = OVERLAY_QUIC_IDLE_TIMEOUT_MILLIS;
    config.keep_alive_interval = OVERLAY_QUIC_KEEP_ALIVE_INTERVAL;
    config
}

/// TCP that dials from a fresh port: a dial from the listen port fails on Windows and macOS while
/// an earlier connection to the same peer sits in TIME_WAIT. QUIC dials from its listen socket.
pub(super) struct FreshPortTcp(libp2p::tcp::tokio::Transport);

impl Transport for FreshPortTcp {
    type Output = libp2p::tcp::tokio::TcpStream;
    type Error = io::Error;
    type ListenerUpgrade = <libp2p::tcp::tokio::Transport as Transport>::ListenerUpgrade;
    type Dial = <libp2p::tcp::tokio::Transport as Transport>::Dial;

    fn listen_on(
        &mut self,
        id: ListenerId,
        addr: Multiaddr,
    ) -> Result<(), TransportError<Self::Error>> {
        self.0.listen_on(id, addr)
    }

    fn remove_listener(&mut self, id: ListenerId) -> bool {
        self.0.remove_listener(id)
    }

    fn dial(
        &mut self,
        addr: Multiaddr,
        opts: TransportDialOpts,
    ) -> Result<Self::Dial, TransportError<Self::Error>> {
        self.0.dial(
            addr,
            TransportDialOpts {
                port_use: PortUse::New,
                ..opts
            },
        )
    }

    fn poll(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<TransportEvent<Self::ListenerUpgrade, Self::Error>> {
        Pin::new(&mut self.0).poll(cx)
    }
}

/// TCP with TLS, the ML-DSA handshake and yamux, as the swarm builder would assemble it.
pub(super) fn tcp_transport(
    keypair: &Keypair,
    handshake: NodeHandshake,
    yamux: libp2p::yamux::Config,
) -> Result<
    impl Transport<
        Output = (PeerId, StreamMuxerBox),
        Error: std::error::Error + Send + Sync + 'static,
        Dial: Send,
        ListenerUpgrade: Send,
    > + Send
    + Unpin
    + use<>,
    Box<dyn std::error::Error + Send + Sync>,
> {
    let tcp = libp2p::tcp::tokio::Transport::new(libp2p::tcp::Config::default().nodelay(true));
    let tcp = FreshPortTcp(tcp);
    #[cfg(test)]
    let tcp = wan_tests::ControlledTransport::new(tcp, keypair.public().to_peer_id());
    Ok(tcp
        .upgrade(upgrade::Version::V1Lazy)
        .authenticate(AuthenticatedTls::new(keypair, handshake)?)
        .multiplex(yamux)
        .map(|(peer, muxer), _| (peer, StreamMuxerBox::new(muxer))))
}

/// [`tcp_transport`] for a node that may use TCP; for one that runs QUIC only it takes no address,
/// so the swarm can neither listen nor dial over TCP.
pub(super) fn tcp_transport_unless(
    quic_only: bool,
    keypair: &Keypair,
    handshake: NodeHandshake,
    yamux: libp2p::yamux::Config,
) -> Result<
    libp2p::core::transport::OptionalTransport<
        impl Transport<
            Output = (PeerId, StreamMuxerBox),
            Error: std::error::Error + Send + Sync + 'static,
            Dial: Send,
            ListenerUpgrade: Send,
        > + Send
        + Unpin
        + use<>,
    >,
    Box<dyn std::error::Error + Send + Sync>,
> {
    let tcp = tcp_transport(keypair, handshake, yamux)?;
    Ok(if quic_only {
        libp2p::core::transport::OptionalTransport::none()
    } else {
        libp2p::core::transport::OptionalTransport::some(tcp)
    })
}

/// QUIC whose connections reach the swarm only after the ML-DSA handshake on a first stream.
pub(super) fn quic_transport(
    config: libp2p::quic::Config,
    handshake: NodeHandshake,
    local: PeerId,
) -> impl Transport<
    Output = (PeerId, libp2p::quic::Connection),
    Error: std::error::Error + Send + Sync + 'static,
    Dial: Send,
    ListenerUpgrade: Send,
> + Send
+ Unpin
+ 'static {
    let quic = libp2p::quic::tokio::Transport::new(config);
    #[cfg(test)]
    let quic = wan_tests::ControlledTransport::new(quic, local);
    quic.and_then(move |(peer, mut connection), endpoint| {
        let handshake = handshake.clone();
        async move {
            let binding = quic_binding(&connection)?;
            let dialer = dials(&endpoint);
            let mut stream = if dialer {
                poll_fn(|cx| Pin::new(&mut connection).poll_outbound(cx)).await
            } else {
                poll_fn(|cx| Pin::new(&mut connection).poll_inbound(cx)).await
            }
            .map_err(io::Error::other)?;
            handshake
                .run(&mut stream, dialer, local, peer, &binding)
                .await?;
            stream.close().await?;
            super::quic_path::watch(peer, connection.quinn_connection().clone());
            Ok::<_, io::Error>((peer, connection))
        }
    })
}

fn dials(endpoint: &ConnectedPoint) -> bool {
    matches!(
        endpoint,
        ConnectedPoint::Dialer {
            role_override: Endpoint::Dialer,
            ..
        }
    )
}

fn quic_binding(connection: &libp2p::quic::Connection) -> io::Result<ChannelBinding> {
    let mut binding = [0_u8; CHANNEL_BINDING_BYTES];
    connection
        .quinn_connection()
        .export_keying_material(&mut binding, EXPORTER_LABEL, EXPORTER_CONTEXT)
        .map_err(|_| io::Error::other(BoundTlsError::Exporter))?;
    Ok(binding)
}

#[derive(Debug, thiserror::Error)]
pub(super) enum BoundTlsError {
    #[error("TLS upgrade failed: {0}")]
    Upgrade(#[from] libp2p::tls::UpgradeError),
    #[error("TLS did not negotiate the required X25519MLKEM768 group")]
    KeyExchange,
    #[error("TLS exporter derivation failed")]
    Exporter,
    #[error("QUIC TLS configuration could not be pinned to X25519MLKEM768")]
    QuicConfig,
    #[error("node authentication failed: {0}")]
    Handshake(#[from] io::Error),
}

/// TLS with the X25519MLKEM768 group, followed by the ML-DSA handshake on the same stream.
#[derive(Clone)]
pub(super) struct AuthenticatedTls {
    inner: libp2p::tls::Config,
    handshake: NodeHandshake,
    local: PeerId,
}

impl AuthenticatedTls {
    pub(super) fn new(
        keypair: &Keypair,
        handshake: NodeHandshake,
    ) -> Result<Self, libp2p::tls::certificate::GenError> {
        Ok(Self {
            inner: libp2p::tls::Config::new_with_provider(
                keypair,
                tenrai_transport::pinned_provider(),
            )?,
            handshake,
            local: PeerId::from(keypair.public()),
        })
    }
}

impl UpgradeInfo for AuthenticatedTls {
    type Info = <libp2p::tls::Config as UpgradeInfo>::Info;
    type InfoIter = <libp2p::tls::Config as UpgradeInfo>::InfoIter;

    fn protocol_info(&self) -> Self::InfoIter {
        self.inner.protocol_info()
    }
}

fn channel_binding<C>(stream: &TlsStream<C>) -> Result<ChannelBinding, BoundTlsError> {
    let output = [0_u8; CHANNEL_BINDING_BYTES];
    match stream {
        TlsStream::Client(inner) => {
            let (_, connection) = inner.get_ref();
            require_group(connection.negotiated_key_exchange_group().map(|g| g.name()))?;
            connection
                .export_keying_material(output, EXPORTER_LABEL, Some(EXPORTER_CONTEXT))
                .map_err(|_| BoundTlsError::Exporter)
        }
        TlsStream::Server(inner) => {
            let (_, connection) = inner.get_ref();
            require_group(connection.negotiated_key_exchange_group().map(|g| g.name()))?;
            connection
                .export_keying_material(output, EXPORTER_LABEL, Some(EXPORTER_CONTEXT))
                .map_err(|_| BoundTlsError::Exporter)
        }
    }
}

fn require_group(group: Option<rustls::NamedGroup>) -> Result<(), BoundTlsError> {
    if group == Some(tenrai_transport::REQUIRED_KX_GROUP) {
        Ok(())
    } else {
        Err(BoundTlsError::KeyExchange)
    }
}

impl<C> InboundConnectionUpgrade<C> for AuthenticatedTls
where
    C: futures_util::AsyncRead + futures_util::AsyncWrite + Send + Unpin + 'static,
{
    type Output = (PeerId, TlsStream<C>);
    type Error = BoundTlsError;
    type Future = BoxFuture<'static, Result<Self::Output, Self::Error>>;

    fn upgrade_inbound(self, socket: C, info: Self::Info) -> Self::Future {
        Box::pin(async move {
            let (peer, mut stream) = self.inner.upgrade_inbound(socket, info).await?;
            let binding = channel_binding(&stream)?;
            self.handshake
                .run(&mut stream, false, self.local, peer, &binding)
                .await?;
            Ok((peer, stream))
        })
    }
}

impl<C> OutboundConnectionUpgrade<C> for AuthenticatedTls
where
    C: futures_util::AsyncRead + futures_util::AsyncWrite + Send + Unpin + 'static,
{
    type Output = (PeerId, TlsStream<C>);
    type Error = BoundTlsError;
    type Future = BoxFuture<'static, Result<Self::Output, Self::Error>>;

    fn upgrade_outbound(self, socket: C, info: Self::Info) -> Self::Future {
        Box::pin(async move {
            let (peer, mut stream) = self.inner.upgrade_outbound(socket, info).await?;
            let binding = channel_binding(&stream)?;
            self.handshake
                .run(&mut stream, true, self.local, peer, &binding)
                .await?;
            Ok((peer, stream))
        })
    }
}

#[cfg(test)]
#[path = "tests/transport/transport_setup.rs"]
mod tests;
