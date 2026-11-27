//! Test-only endpoint-scoped dial routing. TLS, ML-DSA node authentication and wire bytes are unchanged.
use libp2p::core::transport::{DialOpts, ListenerId, TransportError, TransportEvent};
use libp2p::{Multiaddr, PeerId, Transport, multiaddr::Protocol};
use std::{
    collections::BTreeMap,
    io,
    pin::Pin,
    sync::{Mutex, OnceLock},
    task::{Context, Poll},
};

#[path = "wan_proxy.rs"]
mod proxy;
pub(crate) use proxy::{NodeEndpoints, WanMesh};

const MAX_IDENTITIES: usize = 12;
const MAX_TARGETS: usize = 2;
type Routes = BTreeMap<Multiaddr, Multiaddr>;
fn registry() -> &'static Mutex<BTreeMap<PeerId, Routes>> {
    static ROUTES: OnceLock<Mutex<BTreeMap<PeerId, Routes>>> = OnceLock::new();
    ROUTES.get_or_init(|| Mutex::new(BTreeMap::new()))
}

struct Registration(Vec<PeerId>);
impl Registration {
    fn install(entries: Vec<(PeerId, Routes)>) -> io::Result<Self> {
        let mut registry = registry().lock().unwrap();
        if entries.is_empty()
            || entries.len() > MAX_IDENTITIES
            || registry
                .len()
                .checked_add(entries.len())
                .is_none_or(|n| n > MAX_IDENTITIES)
            || entries.iter().any(|(peer, routes)| {
                registry.contains_key(peer) || routes.is_empty() || routes.len() > MAX_TARGETS
            })
        {
            return Err(io::Error::other("invalid bounded WAN test route set"));
        }
        let peers = entries.iter().map(|(peer, _)| *peer).collect::<Vec<_>>();
        if peers
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            != peers.len()
        {
            return Err(io::Error::other("duplicate WAN test identity"));
        }
        for (peer, routes) in entries {
            registry.insert(peer, routes);
        }
        Ok(Self(peers))
    }
}
impl Drop for Registration {
    fn drop(&mut self) {
        let mut registry = registry().lock().unwrap();
        for peer in &self.0 {
            registry.remove(peer);
        }
    }
}

fn route(local: PeerId, address: Multiaddr) -> Result<Multiaddr, ()> {
    let held = registry().lock().unwrap();
    let Some(routes) = held.get(&local) else {
        return Ok(address);
    };
    let protocols = address.iter().collect::<Vec<_>>();
    // Registered fixtures have no uncontrolled direct, QUIC, DNS or relay escape hatch.
    if protocols.len() < 2
        || !matches!(protocols[0], Protocol::Ip4(_))
        || !matches!(protocols[1], Protocol::Tcp(_))
        || protocols[2..]
            .iter()
            .any(|p| !matches!(p, Protocol::P2p(_)))
    {
        return Err(());
    }
    let base = protocols[..2].iter().cloned().collect::<Multiaddr>();
    let mut redirected = routes.get(&base).ok_or(())?.clone();
    for protocol in protocols.into_iter().skip(2) {
        redirected.push(protocol);
    }
    Ok(redirected)
}

/// Every unregistered node uses its original transport unchanged. Registered test identities
/// fail closed on any destination not routed through their owned transparent proxy.
pub(crate) struct ControlledTransport<T> {
    inner: T,
    local: PeerId,
}
impl<T> ControlledTransport<T> {
    pub(crate) fn new(inner: T, local: PeerId) -> Self {
        Self { inner, local }
    }
}
impl<T: Transport + Unpin> Transport for ControlledTransport<T> {
    type Output = T::Output;
    type Error = T::Error;
    type ListenerUpgrade = T::ListenerUpgrade;
    type Dial = T::Dial;
    fn listen_on(
        &mut self,
        id: ListenerId,
        address: Multiaddr,
    ) -> Result<(), TransportError<Self::Error>> {
        self.inner.listen_on(id, address)
    }
    fn remove_listener(&mut self, id: ListenerId) -> bool {
        self.inner.remove_listener(id)
    }
    fn dial(
        &mut self,
        address: Multiaddr,
        options: DialOpts,
    ) -> Result<Self::Dial, TransportError<Self::Error>> {
        let redirected = route(self.local, address.clone())
            .map_err(|_| TransportError::MultiaddrNotSupported(address))?;
        self.inner.dial(redirected, options)
    }
    fn poll(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<TransportEvent<Self::ListenerUpgrade, Self::Error>> {
        Pin::new(&mut self.inner).poll(context)
    }
}

#[test]
fn wan_routing_is_identity_and_endpoint_scoped_and_blocks_direct_escape() {
    let controlled = PeerId::random();
    let other = PeerId::random();
    let target: Multiaddr = "/ip4/127.0.0.1/tcp/30101".parse().unwrap();
    let proxy: Multiaddr = "/ip4/127.0.0.1/tcp/30102".parse().unwrap();
    let _registered = Registration::install(vec![(
        controlled,
        BTreeMap::from([(target.clone(), proxy.clone())]),
    )])
    .unwrap();
    assert_eq!(route(controlled, target.clone()), Ok(proxy.clone()));
    assert_eq!(route(other, target.clone()), Ok(target.clone()));
    let mut pinned = target.clone();
    pinned.push(Protocol::P2p(other));
    let mut expected = proxy;
    expected.push(Protocol::P2p(other));
    assert_eq!(route(controlled, pinned), Ok(expected));
    assert!(route(controlled, "/ip4/127.0.0.1/tcp/30103".parse().unwrap()).is_err());
    assert!(
        route(
            controlled,
            "/ip4/127.0.0.1/udp/30101/quic-v1".parse().unwrap()
        )
        .is_err()
    );
    assert!(route(controlled, "/dns4/localhost/tcp/30101".parse().unwrap()).is_err());
    assert!(route(controlled, "/p2p-circuit".parse().unwrap()).is_err());
}

#[test]
fn wan_route_registration_is_bounded_and_releases_only_its_own_identities() {
    let peer = PeerId::random();
    let target = "/ip4/127.0.0.1/tcp/30201".parse::<Multiaddr>().unwrap();
    let routes = BTreeMap::from([(target.clone(), target.clone())]);
    let guard = Registration::install(vec![(peer, routes.clone())]).unwrap();
    assert!(Registration::install(vec![(peer, routes)]).is_err());
    drop(guard);
    assert_eq!(route(peer, target.clone()), Ok(target));
    assert!(Registration::install(Vec::new()).is_err());
}
