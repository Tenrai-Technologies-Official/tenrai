use super::super::{node_auth::NodeIdentityId, wire::MAX_PEER_ADDRESSES};
use super::subnet::{NetworkGroup, network_group_from_multiaddr};
use crate::{StorageCapability, StorageMode};
use libp2p::{Multiaddr, PeerId};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};
use thiserror::Error;

mod capabilities;
pub(in crate::p2p::swarm) use capabilities::*;

const MAX_PINNED_PEERS: usize = 64;
const MAX_LEARNED_PEERS: usize = 4_096;
const MAX_LEARNED_PEERS_PER_NETWORK: usize = 16;
const MAX_ADDRESSES_PER_PEER: usize = 8;
const MAX_UNAUTHENTICATED_REFERRALS_PER_SOURCE: usize = 64;
const MAX_UNAUTHENTICATED_REFERRALS_PER_NETWORK: usize = 128;
const MAX_OBSERVED_ADDRESSES: usize = 64;
const MAX_MULTIADDR_BYTES: usize = 256;
const MAX_DIALS_PER_TICK: usize = 8;
pub(super) const MAX_SNAPSHOT_RECOVERY_SOURCES: usize = 48;
const DIAL_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(30);
const RETRY_BASE: Duration = Duration::from_secs(5);
const RETRY_MAX: Duration = Duration::from_secs(60 * 60);
/// With no connection open the failed dials say more about this node's own network than about
/// the peers, so a peer that answered before is tried again at least this often.
pub(super) const ISOLATED_RETRY: Duration = Duration::from_secs(5);
const RETRY_JITTER_MIN_PERCENT: u64 = 50;
const MISCONDUCT_RETRY_BASE: Duration = Duration::from_secs(5 * 60);
const MISCONDUCT_RETRY_MAX: Duration = Duration::from_secs(24 * 60 * 60);
const UNAUTHENTICATED_REFERRAL_TTL: Duration = Duration::from_secs(60 * 60);
const AUTHENTICATED_DISCONNECTED_TTL: Duration = Duration::from_secs(7 * 24 * 60 * 60);
const HISTORY_CAPABILITY_TTL: Duration = Duration::from_secs(24 * 60 * 60);
/// A peer out of reach for this long is no longer handed to others; it stays a local dial hint.
const ADVERTISED_ABSENCE: Duration = Duration::from_secs(60 * 60);

/// A recent, authenticated statement about the range a peer may be able to serve.
/// It is only a dial and source preference; every range remains independently checked.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct HistoryCapability {
    pub(super) height: u64,
    pub(super) history_floor: u64,
    pub(super) storage: StorageCapability,
    pub(super) observed_at: u64,
}

impl HistoryCapability {
    pub(super) fn new(
        height: u64,
        history_floor: u64,
        storage: StorageCapability,
        observed_at: u64,
    ) -> Option<Self> {
        storage
            .is_consistent_for_history(height, history_floor)
            .then_some(Self {
                height,
                history_floor,
                storage,
                observed_at,
            })
    }

    fn is_fresh_at(self, now: Option<u64>) -> bool {
        now.is_none_or(|now| {
            self.observed_at <= now.saturating_add(persistence::MAX_FUTURE_SKEW.as_secs())
                && now.saturating_sub(self.observed_at) <= HISTORY_CAPABILITY_TTL.as_secs()
        })
    }

    fn dial_preference(self, local: StorageMode) -> (u8, Reverse<u64>) {
        (self.storage.source_rank_for(local), Reverse(self.height))
    }
}

/// A bounded dial candidate. Learned identities require authentication.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct PeerRecord {
    pub(super) peer_id: PeerId,
    pub(super) node_identity: Option<NodeIdentityId>,
    pub(super) addresses: Vec<Multiaddr>,
    pub(super) pinned: bool,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub(super) enum PeerBookError {
    #[error("pinned peer has no usable address")]
    NoUsableAddress,
    #[error("pinned peer capacity has been reached")]
    PinnedPeerCapacity,
    #[error("peer identity is already bound to a different ML-DSA node identity")]
    IdentityConflict,
}

/// Local discovery and reconnect state.
pub(super) struct PeerBook {
    peers: BTreeMap<PeerId, PeerEntry>,
    preferred_sync_peer: Option<PeerId>,
    advertisement_cursor: usize,
    dial_selection_sequence: u64,
    allow_private_discovery: bool,
    retry_jitter: RetryJitter,
    isolated: bool,
    /// The kind of this node, which decides what kinds of peers suit it best.
    local: StorageMode,
}

struct PeerEntry {
    record: PeerRecord,
    authenticated: bool,
    connected: bool,
    dialing: bool,
    failures: u8,
    misconduct: u8,
    retry_sequence: u64,
    referral_source: Option<PeerId>,
    referral_source_network: Option<NetworkGroup>,
    network_group: Option<NetworkGroup>,
    next_dial: Instant,
    last_observed: Instant,
    last_authenticated_at: Option<u64>,
    history: Option<HistoryCapability>,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum EntryClass {
    Authenticated,
    Persisted,
    Referral,
}

impl PeerBook {
    #[cfg(test)]
    pub(super) fn new() -> Self {
        Self::with_private_discovery_and_jitter_seed(false, 0x7a4d_6c31_91ef_208b)
    }

    pub(super) fn set_local_kind(&mut self, local: StorageMode) {
        self.local = local;
    }

    pub(super) fn with_private_discovery(allow_private_discovery: bool) -> Self {
        Self::with_retry_jitter(allow_private_discovery, RetryJitter::local())
    }

    #[cfg(test)]
    fn with_private_discovery_and_jitter_seed(
        allow_private_discovery: bool,
        retry_jitter_seed: u64,
    ) -> Self {
        Self::with_retry_jitter(
            allow_private_discovery,
            RetryJitter::with_seed(retry_jitter_seed),
        )
    }

    fn with_retry_jitter(allow_private_discovery: bool, retry_jitter: RetryJitter) -> Self {
        Self {
            peers: BTreeMap::new(),
            preferred_sync_peer: None,
            advertisement_cursor: 0,
            dial_selection_sequence: 0,
            allow_private_discovery,
            retry_jitter,
            isolated: true,
            local: StorageMode::default(),
        }
    }

    /// Every connection closed, so dials that fail now may be this node's network failing.
    pub(super) fn lost_every_connection(&mut self) {
        self.isolated = true;
    }

    /// A connection opened while none was: the network is back, so the peers that answered
    /// before are dialed again at once instead of after the backoff they gathered meanwhile.
    /// A peer in quarantine stays there.
    pub(super) fn regained_a_connection(&mut self, now: Instant) {
        if !std::mem::replace(&mut self.isolated, false) {
            return;
        }
        for entry in self.peers.values_mut() {
            if !entry.connected
                && !entry.dialing
                && entry.answered_before()
                && !entry.quarantined(now)
            {
                entry.next_dial = now;
            }
        }
    }

    pub(super) const fn is_isolated(&self) -> bool {
        self.isolated
    }

    pub(super) fn insert_pinned<I>(
        &mut self,
        peer_id: PeerId,
        node_identity: NodeIdentityId,
        addresses: I,
    ) -> Result<(), PeerBookError>
    where
        I: IntoIterator<Item = Multiaddr>,
    {
        let addresses = usable_addresses(peer_id, addresses, AddressSource::Pinned, true);
        if addresses.is_empty() {
            return Err(PeerBookError::NoUsableAddress);
        }
        let already_pinned = self
            .peers
            .get(&peer_id)
            .is_some_and(|entry| entry.record.pinned);
        if !already_pinned && self.pinned_count() >= MAX_PINNED_PEERS {
            return Err(PeerBookError::PinnedPeerCapacity);
        }
        if self.identity_conflicts(peer_id, node_identity) {
            return Err(PeerBookError::IdentityConflict);
        }
        let now = Instant::now();
        if let Some(entry) = self.peers.get_mut(&peer_id) {
            if (entry.record.pinned || entry.authenticated)
                && entry.record.node_identity != Some(node_identity)
            {
                return Err(PeerBookError::IdentityConflict);
            }
            entry.record.node_identity = Some(node_identity);
            refresh_addresses(&mut entry.record.addresses, addresses);
            entry.record.pinned = true;
            entry.referral_source = None;
            entry.last_observed = now;
            if !entry.connected && !entry.dialing {
                entry.next_dial = now;
            }
            return Ok(());
        }
        self.peers.insert(
            peer_id,
            PeerEntry::new(
                PeerRecord {
                    peer_id,
                    node_identity: Some(node_identity),
                    addresses,
                    pinned: true,
                },
                now,
            ),
        );
        Ok(())
    }

    /// A local operator preference. It changes only dial order; authentication and
    /// all per-range validation remain identical to every other pinned peer.
    pub(super) fn insert_preferred_pinned<I>(
        &mut self,
        peer_id: PeerId,
        node_identity: NodeIdentityId,
        addresses: I,
    ) -> Result<(), PeerBookError>
    where
        I: IntoIterator<Item = Multiaddr>,
    {
        self.insert_pinned(peer_id, node_identity, addresses)?;
        self.preferred_sync_peer = Some(peer_id);
        Ok(())
    }

    /// Only call this after the peer's Identify and chain status checks succeed.
    pub(super) fn observe_authenticated<I>(
        &mut self,
        peer_id: PeerId,
        node_identity: NodeIdentityId,
        transport_network: Option<NetworkGroup>,
        addresses: I,
    ) -> bool
    where
        I: IntoIterator<Item = Multiaddr>,
    {
        let addresses = usable_addresses(
            peer_id,
            addresses,
            AddressSource::Discovered,
            self.allow_private_discovery,
        );
        if addresses.is_empty() {
            return false;
        }
        if self.identity_conflicts(peer_id, node_identity) {
            return false;
        }
        let now = Instant::now();
        let authenticated_at = persistence::unix_seconds();
        let network_group = transport_network.or_else(|| network_group_for(&addresses));
        let rebind_network = self.peers.get(&peer_id).is_some_and(|entry| {
            !entry.record.pinned
                && !entry.authenticated
                && transport_network.is_some()
                && entry.network_group != transport_network
        });
        if rebind_network {
            self.prune_stale(now);
            if self.learned_network_count(transport_network) >= MAX_LEARNED_PEERS_PER_NETWORK
                && !self.evict_weaker_learned(Some(transport_network), EntryClass::Authenticated)
            {
                self.peers.remove(&peer_id);
                return false;
            }
            if let Some(entry) = self.peers.get_mut(&peer_id) {
                entry.network_group = transport_network;
            }
        }
        if let Some(entry) = self.peers.get_mut(&peer_id) {
            if (entry.record.pinned || entry.authenticated)
                && entry.record.node_identity != Some(node_identity)
            {
                return false;
            }
            entry.record.node_identity = Some(node_identity);
            if entry.record.pinned {
                merge_addresses(&mut entry.record.addresses, addresses);
            } else {
                refresh_addresses(&mut entry.record.addresses, addresses);
            }
            entry.authenticated = true;
            entry.referral_source = None;
            entry.referral_source_network = None;
            entry.last_authenticated_at = authenticated_at;
            entry.mark_authenticated(now);
            return true;
        }
        if !self.reserve_learned_slot(network_group, EntryClass::Authenticated, now) {
            return false;
        }
        self.peers.insert(
            peer_id,
            PeerEntry {
                record: PeerRecord {
                    peer_id,
                    node_identity: Some(node_identity),
                    addresses,
                    pinned: false,
                },
                authenticated: true,
                connected: true,
                dialing: false,
                failures: 0,
                misconduct: 0,
                retry_sequence: 0,
                referral_source: None,
                referral_source_network: None,
                network_group,
                next_dial: now,
                last_observed: now,
                last_authenticated_at: authenticated_at,
                history: None,
            },
        );
        true
    }

    /// Restores a previously authenticated peer as an untrusted dial hint.
    pub(super) fn restore_persisted<I>(
        &mut self,
        peer_id: PeerId,
        node_identity: Option<NodeIdentityId>,
        addresses: I,
        authenticated_at: u64,
        history: Option<HistoryCapability>,
    ) -> bool
    where
        I: IntoIterator<Item = Multiaddr>,
    {
        if self.peers.contains_key(&peer_id) {
            return false;
        }
        let addresses = usable_addresses(
            peer_id,
            addresses,
            AddressSource::Discovered,
            self.allow_private_discovery,
        );
        if addresses.is_empty() {
            return false;
        }
        let network_group = network_group_for(&addresses);
        let now = Instant::now();
        if !self.reserve_learned_slot(network_group, EntryClass::Persisted, now) {
            return false;
        }
        let first_attempt = self.retry_jitter.delay(peer_id, 1, 0);
        self.peers.insert(
            peer_id,
            PeerEntry {
                record: PeerRecord {
                    peer_id,
                    node_identity,
                    addresses,
                    pinned: false,
                },
                authenticated: false,
                connected: false,
                dialing: false,
                failures: 0,
                misconduct: 0,
                retry_sequence: 0,
                referral_source: None,
                referral_source_network: None,
                network_group,
                next_dial: deadline_after(now, first_attempt),
                last_observed: now,
                last_authenticated_at: Some(authenticated_at),
                history: history
                    .filter(|capability| capability.is_fresh_at(persistence::unix_seconds())),
            },
        );
        true
    }

    /// Stores a referral without treating its target as an authenticated peer.
    pub(super) fn observe_referral<I>(
        &mut self,
        source: PeerId,
        peer_id: PeerId,
        _claimed_identity: NodeIdentityId,
        addresses: I,
    ) -> bool
    where
        I: IntoIterator<Item = Multiaddr>,
    {
        if source == peer_id
            || self.unverified_referral_count(source) >= MAX_UNAUTHENTICATED_REFERRALS_PER_SOURCE
        {
            return false;
        }
        let addresses = usable_addresses(
            peer_id,
            addresses,
            AddressSource::Discovered,
            self.allow_private_discovery,
        );
        if addresses.is_empty() {
            return false;
        }
        let source_network = self
            .peers
            .get(&source)
            .and_then(|entry| entry.network_group);
        if source_network.is_some_and(|network| {
            self.unverified_referral_network_count(network)
                >= MAX_UNAUTHENTICATED_REFERRALS_PER_NETWORK
        }) {
            return false;
        }
        let now = Instant::now();
        if self.peers.contains_key(&peer_id) {
            return false;
        }
        let network_group = network_group_for(&addresses);
        if !self.reserve_learned_slot(network_group, EntryClass::Referral, now) {
            return false;
        }
        self.peers.insert(
            peer_id,
            PeerEntry {
                record: PeerRecord {
                    peer_id,
                    node_identity: None,
                    addresses,
                    pinned: false,
                },
                authenticated: false,
                connected: false,
                dialing: false,
                failures: 0,
                misconduct: 0,
                retry_sequence: 0,
                referral_source: Some(source),
                referral_source_network: source_network,
                network_group,
                next_dial: now,
                last_observed: now,
                last_authenticated_at: None,
                history: None,
            },
        );
        true
    }
}

mod address;
pub(super) mod persistence;
mod retry;

pub(crate) use address::is_public_discovery_address;
use address::{AddressSource, merge_addresses, refresh_addresses, usable_addresses};
pub(super) use persistence::{PeerBookSnapshot, load as load_persisted_peers};
use retry::{RetryJitter, deadline_after, misconduct_retry_delay};

#[cfg(test)]
#[path = "tests/peerbook.rs"]
mod tests;
