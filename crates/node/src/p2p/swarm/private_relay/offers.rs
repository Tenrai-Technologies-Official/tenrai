//! Bounded index of peers offering private items.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::{Duration, Instant};

use libp2p::PeerId;
use tenrai_primitives::params::node::PUBLIC_MAX_CONNECTIONS;
use tenrai_traidag::tsp2::cut_items::Tsp2ItemId;

use super::ANNOUNCE_AGAIN_AFTER;

/// Allows space for a peer's full private pool.
pub(super) const MAX_OFFERS_PER_PEER: usize = 512;
pub(super) const MAX_OFFERS: usize = PUBLIC_MAX_CONNECTIONS * MAX_OFFERS_PER_PEER;
/// Active offers are refreshed by repeat announcements.
pub(super) const OFFER_LIFETIME: Duration = Duration::from_secs(2 * ANNOUNCE_AGAIN_AFTER.as_secs());

#[derive(Default)]
pub(super) struct Offers {
    by_peer: HashMap<PeerId, BTreeMap<Tsp2ItemId, Instant>>,
    by_item: BTreeMap<Tsp2ItemId, BTreeSet<PeerId>>,
}

impl Offers {
    pub(super) fn add(&mut self, peer: PeerId, ids: Vec<Tsp2ItemId>, now: Instant) {
        for id in ids {
            let known = self
                .by_peer
                .get_mut(&peer)
                .and_then(|offers| offers.get_mut(&id));
            if let Some(at) = known {
                *at = now;
            } else if self.held_by(peer) < MAX_OFFERS_PER_PEER && self.table_takes(peer) {
                self.by_peer.entry(peer).or_default().insert(id, now);
                self.by_item.entry(id).or_default().insert(peer);
            }
        }
    }

    /// At capacity, give peers with fewer offers room by evicting from the largest set.
    fn table_takes(&mut self, peer: PeerId) -> bool {
        let held: usize = self.by_peer.values().map(BTreeMap::len).sum();
        if held < MAX_OFFERS {
            return true;
        }
        let own = self.held_by(peer);
        let dropped = self
            .by_peer
            .iter()
            .max_by_key(|(_, offers)| offers.len())
            .filter(|(_, offers)| offers.len() > own + 1)
            .and_then(|(heaviest, offers)| offers.last_key_value().map(|(id, _)| (*heaviest, *id)));
        let Some((heaviest, id)) = dropped else {
            return false;
        };
        self.withdraw(heaviest, id);
        true
    }

    /// Returns whether this peer had offered the item.
    pub(super) fn withdraw(&mut self, peer: PeerId, id: Tsp2ItemId) -> bool {
        let offered = self.remove_from_peer(peer, id);
        if offered {
            self.remove_from_item(peer, id);
        }
        offered
    }

    pub(super) fn drop_item(&mut self, id: Tsp2ItemId) {
        for peer in self.by_item.remove(&id).unwrap_or_default() {
            self.remove_from_peer(peer, id);
        }
    }

    pub(super) fn forget_peer(&mut self, peer: PeerId) {
        for id in self.by_peer.remove(&peer).unwrap_or_default().into_keys() {
            self.remove_from_item(peer, id);
        }
    }

    fn remove_from_peer(&mut self, peer: PeerId, id: Tsp2ItemId) -> bool {
        let Some(offers) = self.by_peer.get_mut(&peer) else {
            return false;
        };
        let offered = offers.remove(&id).is_some();
        if offers.is_empty() {
            self.by_peer.remove(&peer);
        }
        offered
    }

    fn remove_from_item(&mut self, peer: PeerId, id: Tsp2ItemId) {
        if let Some(peers) = self.by_item.get_mut(&id) {
            peers.remove(&peer);
            if peers.is_empty() {
                self.by_item.remove(&id);
            }
        }
    }

    pub(super) fn expire(&mut self, now: Instant) {
        let stale: Vec<(PeerId, Tsp2ItemId)> = self
            .by_peer
            .iter()
            .flat_map(|(peer, offers)| offers.iter().map(move |(id, at)| (*peer, *id, *at)))
            .filter(|(_, _, at)| now.saturating_duration_since(*at) >= OFFER_LIFETIME)
            .map(|(peer, id, _)| (peer, id))
            .collect();
        for (peer, id) in stale {
            self.withdraw(peer, id);
        }
    }

    pub(super) fn clear(&mut self) {
        self.by_peer.clear();
        self.by_item.clear();
    }

    pub(super) fn of(&self, peer: PeerId) -> impl Iterator<Item = Tsp2ItemId> {
        self.by_peer
            .get(&peer)
            .into_iter()
            .flat_map(|offers| offers.keys().copied())
    }

    pub(super) fn held_by(&self, peer: PeerId) -> usize {
        self.by_peer.get(&peer).map_or(0, BTreeMap::len)
    }
}

#[cfg(test)]
impl Offers {
    pub(super) fn len(&self) -> usize {
        self.by_peer.values().map(BTreeMap::len).sum()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.by_peer.is_empty() && self.by_item.is_empty()
    }

    pub(super) fn peers_of(&self, id: Tsp2ItemId) -> BTreeSet<PeerId> {
        self.by_item.get(&id).cloned().unwrap_or_default()
    }

    pub(super) fn assert_consistent(&self) {
        let mut offers = 0;
        for (id, peers) in &self.by_item {
            assert!(!peers.is_empty());
            for peer in peers {
                assert!(self.by_peer[peer].contains_key(id));
                offers += 1;
            }
        }
        for by_peer in self.by_peer.values() {
            assert!(!by_peer.is_empty() && by_peer.len() <= MAX_OFFERS_PER_PEER);
        }
        assert_eq!(offers, self.len());
        assert!(offers <= MAX_OFFERS);
    }
}

#[cfg(test)]
#[path = "../tests/relay/private_relay_offers.rs"]
pub(super) mod tests;
