use libp2p::{
    Multiaddr, PeerId, Swarm,
    multiaddr::Protocol,
    swarm::{
        ConnectionId, NetworkBehaviour,
        dial_opts::{DialOpts, PeerCondition},
    },
};
use std::{
    collections::VecDeque,
    error::Error,
    fmt::Write,
    num::NonZeroU8,
    time::{Duration, Instant},
};

/// How long a duplicate the peer opened stays open for the peer to close it.
const DUPLICATE_LINGER: Duration = Duration::from_secs(2);
const MAX_HELD_DUPLICATES: usize = 64;

/// QUIC first and one address at a time, so TCP is only tried when QUIC does not answer.
pub(crate) fn dial(peer: PeerId, addresses: Vec<Multiaddr>) -> DialOpts {
    DialOpts::peer_id(peer)
        .condition(PeerCondition::DisconnectedAndNotDialing)
        .addresses(quic_first(addresses))
        .override_dial_concurrency_factor(NonZeroU8::MIN)
        .build()
}

/// May run beside a direct dial; the runner keeps the direct link.
pub(crate) fn dial_relayed(peer: PeerId, addresses: Vec<Multiaddr>) -> DialOpts {
    DialOpts::peer_id(peer)
        .condition(PeerCondition::Disconnected)
        .addresses(addresses)
        .build()
}

pub(crate) fn dial_beside_relay(peer: PeerId, addresses: Vec<Multiaddr>) -> DialOpts {
    DialOpts::peer_id(peer)
        .condition(PeerCondition::NotDialing)
        .addresses(quic_first(addresses))
        .override_dial_concurrency_factor(NonZeroU8::MIN)
        .build()
}

fn quic_first(mut addresses: Vec<Multiaddr>) -> Vec<Multiaddr> {
    addresses.sort_by_key(|address| {
        !address
            .iter()
            .any(|protocol| matches!(protocol, Protocol::QuicV1))
    });
    addresses
}

/// Two dials that cross each other both finish within the connection timeout of 10 s. An older
/// connection is one the peer has lost since, as when its address changed.
const CROSSED_DIALS: Duration = Duration::from_secs(15);

/// Which of two connections between the same peers both sides keep: the newer one when the
/// same side opened both or the older one is past any crossing dial, otherwise the one the
/// smaller peer ID opened.
pub(crate) fn keeps_new(
    local: &PeerId,
    remote: &PeerId,
    old_outbound: bool,
    new_outbound: bool,
    old_age: Duration,
) -> bool {
    if old_outbound == new_outbound || old_age > CROSSED_DIALS {
        return true;
    }
    new_outbound == (local < remote)
}

/// Closes duplicate connections from the side that opened them. When both ends close the
/// same connection at once, one of them writes into a socket the other has torn down.
#[derive(Default)]
pub(crate) struct Duplicates {
    held: VecDeque<(ConnectionId, Instant)>,
}

impl Duplicates {
    pub(crate) fn close<B: NetworkBehaviour>(
        &mut self,
        swarm: &mut Swarm<B>,
        connection: ConnectionId,
        outbound: bool,
    ) {
        if outbound {
            swarm.close_connection(connection);
            return;
        }
        if self.held.len() >= MAX_HELD_DUPLICATES
            && let Some((oldest, _)) = self.held.pop_front()
        {
            swarm.close_connection(oldest);
        }
        self.held
            .push_back((connection, Instant::now() + DUPLICATE_LINGER));
    }

    /// Closes the duplicates the peer left open.
    pub(crate) fn close_overdue<B: NetworkBehaviour>(
        &mut self,
        swarm: &mut Swarm<B>,
        now: Instant,
    ) {
        while let Some(&(connection, due)) = self.held.front() {
            if due > now {
                return;
            }
            self.held.pop_front();
            swarm.close_connection(connection);
        }
    }

    pub(crate) fn closed(&mut self, connection: ConnectionId) {
        self.held.retain(|(held, _)| *held != connection);
    }
}

const MAX_FAILING_PEERS: usize = 1_024;

/// Dials that failed in a row per peer, so only the first failure of an outage is logged.
#[derive(Default)]
pub(crate) struct DialFailures {
    peers: std::collections::HashMap<PeerId, u32>,
}

impl DialFailures {
    /// `true` for the first failure since the peer was last reached.
    pub(crate) fn note(&mut self, peer: PeerId) -> bool {
        if self.peers.len() >= MAX_FAILING_PEERS && !self.peers.contains_key(&peer) {
            self.peers.clear();
        }
        let failures = self.peers.entry(peer).or_insert(0);
        *failures = failures.saturating_add(1);
        *failures == 1
    }

    pub(crate) fn connected(&mut self, peer: &PeerId) {
        self.peers.remove(peer);
    }
}

/// The whole error chain; libp2p puts the actual reason into the sources.
pub(crate) fn reason(error: &dyn Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        let _ = write!(text, ": {cause}");
        source = cause.source();
    }
    text
}

#[cfg(test)]
#[path = "tests/transport/links.rs"]
mod tests;
