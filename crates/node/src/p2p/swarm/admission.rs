use super::subnet::{NetworkGroup, remote_network_group};
use libp2p::{PeerId, core::ConnectedPoint, multiaddr::Protocol, swarm::ConnectionId};
use std::{
    collections::{BTreeSet, HashMap},
    net::IpAddr,
    time::{Duration, Instant},
};

const MAX_QUARANTINED_PEERS: usize = 4_096;
const MAX_QUARANTINED_SOURCES: usize = 4_096;
const QUARANTINE_BASE: Duration = Duration::from_secs(5 * 60);
const QUARANTINE_MAX: Duration = Duration::from_secs(24 * 60 * 60);
const SOURCE_OFFENDERS: usize = 3;
const SOURCE_WINDOW: Duration = Duration::from_secs(10 * 60);

struct ConnectionRecord {
    peer: PeerId,
    network: Option<NetworkGroup>,
    source: Option<IpAddr>,
}

struct Quarantine {
    strikes: u8,
    until: Instant,
}

struct Offenders {
    peers: Vec<PeerId>,
    since: Instant,
}

/// A narrow second line of defence after transport-level admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Refusal {
    PeerQuarantined,
    SourceQuarantined,
    TooManyFromNetwork,
}

pub(super) struct IpAdmission {
    per_network: usize,
    connections: HashMap<ConnectionId, ConnectionRecord>,
    network_counts: HashMap<NetworkGroup, usize>,
    peer_quarantine: HashMap<PeerId, Quarantine>,
    source_offenders: HashMap<IpAddr, Offenders>,
    source_quarantine: HashMap<IpAddr, Instant>,
}

impl IpAdmission {
    pub(super) fn new(per_network: usize) -> Self {
        Self {
            per_network: per_network.max(1),
            connections: HashMap::new(),
            network_counts: HashMap::new(),
            peer_quarantine: HashMap::new(),
            source_offenders: HashMap::new(),
            source_quarantine: HashMap::new(),
        }
    }

    /// Relay circuits have no trustworthy source IP, but their peer IDs remain accountable.
    pub(super) fn admit(
        &mut self,
        peer: PeerId,
        connection_id: ConnectionId,
        endpoint: &ConnectedPoint,
    ) -> Result<(), Refusal> {
        let now = Instant::now();
        self.expire_quarantines(now);
        if self.peer_is_quarantined(peer, now) {
            return Err(Refusal::PeerQuarantined);
        }
        let network = remote_network_group(endpoint);
        let source = remote_source(endpoint);
        if source.is_some_and(|source| self.source_is_quarantined(source, now)) {
            return Err(Refusal::SourceQuarantined);
        }
        if let Some(network) = network {
            let count = self.network_counts.entry(network).or_default();
            if *count >= self.per_network {
                return Err(Refusal::TooManyFromNetwork);
            }
            *count += 1;
        }
        self.connections.insert(
            connection_id,
            ConnectionRecord {
                peer,
                network,
                source,
            },
        );
        Ok(())
    }

    pub(super) fn release(&mut self, connection_id: ConnectionId) {
        let Some(record) = self.connections.remove(&connection_id) else {
            return;
        };
        let Some(network) = record.network else {
            return;
        };
        let Some(count) = self.network_counts.get_mut(&network) else {
            return;
        };
        *count = count.saturating_sub(1);
        if *count == 0 {
            self.network_counts.remove(&network);
        }
    }

    /// Many honest nodes can share one address behind a NAT, so the address itself is only
    /// closed once several identities from it misbehaved within a short window.
    pub(super) fn penalize(&mut self, peer: PeerId) {
        self.penalize_at(peer, Instant::now());
    }

    fn penalize_at(&mut self, peer: PeerId, now: Instant) {
        self.expire_quarantines(now);
        self.record_peer_penalty(peer, now);
        let until = deadline_after(now, QUARANTINE_BASE);
        for source in self.sources_for_peer(peer) {
            if self.record_offender(source, peer, now) {
                self.record_source_penalty(source, until);
            }
        }
    }

    fn record_offender(&mut self, source: IpAddr, peer: PeerId, now: Instant) -> bool {
        if !self.source_offenders.contains_key(&source)
            && self.source_offenders.len() >= MAX_QUARANTINED_SOURCES
        {
            let oldest = self
                .source_offenders
                .iter()
                .min_by_key(|(_, offenders)| offenders.since)
                .map(|(source, _)| *source);
            if let Some(oldest) = oldest {
                self.source_offenders.remove(&oldest);
            }
        }
        let offenders = self.source_offenders.entry(source).or_insert(Offenders {
            peers: Vec::new(),
            since: now,
        });
        if !offenders.peers.contains(&peer) {
            offenders.peers.push(peer);
        }
        offenders.peers.len() >= SOURCE_OFFENDERS
    }

    fn sources_for_peer(&self, peer: PeerId) -> BTreeSet<IpAddr> {
        self.connections
            .values()
            .filter(|record| record.peer == peer)
            .filter_map(|record| record.source)
            .collect()
    }

    fn peer_is_quarantined(&self, peer: PeerId, now: Instant) -> bool {
        self.peer_quarantine
            .get(&peer)
            .is_some_and(|entry| entry.until > now)
    }

    fn source_is_quarantined(&self, source: IpAddr, now: Instant) -> bool {
        self.source_quarantine
            .get(&source)
            .is_some_and(|until| *until > now)
    }

    fn record_peer_penalty(&mut self, peer: PeerId, now: Instant) -> Instant {
        if !self.peer_quarantine.contains_key(&peer)
            && self.peer_quarantine.len() >= MAX_QUARANTINED_PEERS
        {
            self.evict_oldest_peer_penalty();
        }
        let entry = self.peer_quarantine.entry(peer).or_insert(Quarantine {
            strikes: 0,
            until: now,
        });
        entry.strikes = entry.strikes.saturating_add(1);
        entry.until = deadline_after(now, quarantine_delay(entry.strikes));
        entry.until
    }

    fn record_source_penalty(&mut self, source: IpAddr, until: Instant) {
        if !self.source_quarantine.contains_key(&source)
            && self.source_quarantine.len() >= MAX_QUARANTINED_SOURCES
        {
            self.evict_oldest_source_penalty();
        }
        self.source_quarantine
            .entry(source)
            .and_modify(|known| *known = (*known).max(until))
            .or_insert(until);
    }

    fn expire_quarantines(&mut self, now: Instant) {
        self.peer_quarantine.retain(|_, entry| entry.until > now);
        self.source_offenders
            .retain(|_, offenders| now.saturating_duration_since(offenders.since) < SOURCE_WINDOW);
        self.source_quarantine.retain(|_, until| *until > now);
    }

    fn evict_oldest_peer_penalty(&mut self) {
        let candidate = self
            .peer_quarantine
            .iter()
            .min_by_key(|(_, entry)| entry.until)
            .map(|(peer, _)| *peer);
        if let Some(peer) = candidate {
            self.peer_quarantine.remove(&peer);
        }
    }

    fn evict_oldest_source_penalty(&mut self) {
        let candidate = self
            .source_quarantine
            .iter()
            .min_by_key(|(_, until)| *until)
            .map(|(source, _)| *source);
        if let Some(source) = candidate {
            self.source_quarantine.remove(&source);
        }
    }
}

fn remote_source(endpoint: &ConnectedPoint) -> Option<IpAddr> {
    if endpoint.is_relayed() {
        return None;
    }
    endpoint
        .get_remote_address()
        .iter()
        .find_map(|protocol| match protocol {
            Protocol::Ip4(address) => Some(IpAddr::V4(address)),
            Protocol::Ip6(address) => Some(normalize_source(IpAddr::V6(address))),
            _ => None,
        })
}

fn normalize_source(source: IpAddr) -> IpAddr {
    match source {
        IpAddr::V6(address) => address.to_ipv4_mapped().map_or(source, IpAddr::V4),
        IpAddr::V4(_) => source,
    }
}

fn quarantine_delay(strikes: u8) -> Duration {
    let exponent = u32::from(strikes.saturating_sub(1).min(8));
    let seconds = QUARANTINE_BASE
        .as_secs()
        .saturating_mul(1_u64 << exponent)
        .min(QUARANTINE_MAX.as_secs());
    Duration::from_secs(seconds)
}

fn deadline_after(now: Instant, delay: Duration) -> Instant {
    now.checked_add(delay).unwrap_or(now)
}

#[cfg(test)]
#[path = "tests/discovery/admission.rs"]
mod tests;
