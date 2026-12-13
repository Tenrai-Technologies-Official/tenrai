use super::*;

impl PeerBook {
    /// Records a locally timestamped Hello capability after the peer binding is authenticated.
    pub(in crate::p2p::swarm) fn observe_history_capability(
        &mut self,
        peer_id: PeerId,
        node_identity: NodeIdentityId,
        capability: HistoryCapability,
    ) -> bool {
        if !capability.is_fresh_at(persistence::unix_seconds()) {
            return false;
        }
        let Some(entry) = self.peers.get_mut(&peer_id) else {
            return false;
        };
        if !entry.authenticated || entry.record.node_identity != Some(node_identity) {
            return false;
        }
        entry.history = Some(capability);
        true
    }

    /// Returns a rotating, bounded selection so one source does not always advertise one cluster.
    pub(in crate::p2p::swarm) fn advertisements(
        &mut self,
        recipient: PeerId,
        maximum: usize,
    ) -> Vec<PeerRecord> {
        self.advertisements_at(recipient, maximum, Instant::now())
    }

    pub(super) fn advertisements_at(
        &mut self,
        recipient: PeerId,
        maximum: usize,
        now: Instant,
    ) -> Vec<PeerRecord> {
        if maximum == 0 {
            return Vec::new();
        }
        let sequence = self.advertisement_cursor as u64;
        let jitter = self.retry_jitter;
        let mut candidates = self
            .peers
            .values()
            .filter(|entry| {
                entry.authenticated
                    && entry.record.peer_id != recipient
                    && entry.reachable_lately(now)
            })
            .filter_map(|entry| {
                let node_identity = entry.record.node_identity?;
                let addresses = entry
                    .record
                    .addresses
                    .iter()
                    .filter(|address| {
                        self.allow_private_discovery || is_public_discovery_address(address)
                    })
                    .take(MAX_PEER_ADDRESSES)
                    .cloned()
                    .collect::<Vec<_>>();
                (!addresses.is_empty()).then_some((
                    !entry.record.pinned,
                    jitter.sample(entry.record.peer_id, entry.failures, sequence),
                    entry.record.peer_id,
                    entry.network_group,
                    PeerRecord {
                        peer_id: entry.record.peer_id,
                        node_identity: Some(node_identity),
                        addresses,
                        pinned: entry.record.pinned,
                    },
                ))
            })
            .collect::<Vec<_>>();
        if candidates.is_empty() {
            return Vec::new();
        }
        candidates.sort_unstable_by_key(|(not_pinned, score, peer_id, _, _)| {
            (*not_pinned, *score, *peer_id)
        });
        let selected = select_network_diverse(
            candidates
                .iter()
                .map(|(_, _, peer_id, network, _)| (*peer_id, *network)),
            maximum,
        );
        self.advertisement_cursor = self.advertisement_cursor.wrapping_add(maximum);
        let selected = selected.into_iter().collect::<BTreeSet<_>>();
        candidates
            .into_iter()
            .filter_map(|(_, _, peer_id, _, record)| selected.contains(&peer_id).then_some(record))
            .collect()
    }

    /// Builds pre-start recovery sources from pinned and previously authenticated bindings.
    pub(in crate::p2p::swarm) fn snapshot_recovery_records(&self) -> Vec<PeerRecord> {
        let now = persistence::unix_seconds();
        let mut sources = Vec::with_capacity(MAX_SNAPSHOT_RECOVERY_SOURCES);
        let mut seen_peers = BTreeSet::new();
        let mut seen_identities = BTreeSet::new();
        let mut seen_addresses = Vec::new();

        if let Some(entry) = self
            .preferred_sync_peer
            .and_then(|peer_id| self.peers.get(&peer_id))
        {
            push_snapshot_recovery_source(
                &mut sources,
                &mut seen_peers,
                &mut seen_identities,
                &mut seen_addresses,
                entry,
            );
        }

        for (peer_id, entry) in &self.peers {
            if entry.record.pinned && Some(*peer_id) != self.preferred_sync_peer {
                push_snapshot_recovery_source(
                    &mut sources,
                    &mut seen_peers,
                    &mut seen_identities,
                    &mut seen_addresses,
                    entry,
                );
            }
        }

        let mut persisted = self
            .peers
            .values()
            .filter(|entry| is_authenticated_persisted_entry(entry))
            .collect::<Vec<_>>();
        persisted.sort_unstable_by_key(|entry| snapshot_recovery_rank(entry, now, self.local));
        for entry in persisted {
            push_snapshot_recovery_source(
                &mut sources,
                &mut seen_peers,
                &mut seen_identities,
                &mut seen_addresses,
                entry,
            );
        }

        sources
    }

    pub(in crate::p2p::swarm) fn has_authenticated_persisted_peer(&self) -> bool {
        self.peers.values().any(is_authenticated_persisted_entry)
    }

    /// Configured and authenticated bindings must not change.
    pub(in crate::p2p::swarm) fn accepts_node_identity(
        &self,
        peer_id: PeerId,
        node_identity: NodeIdentityId,
    ) -> bool {
        self.peers.get(&peer_id).is_none_or(|entry| {
            !(entry.record.pinned || entry.authenticated)
                || entry.record.node_identity == Some(node_identity)
        })
    }

    pub(in crate::p2p::swarm) fn is_pinned(&self, peer_id: PeerId) -> bool {
        self.peers
            .get(&peer_id)
            .is_some_and(|entry| entry.record.pinned)
    }

    pub(in crate::p2p::swarm) fn connected(&mut self, peer_id: PeerId) -> bool {
        let Some(entry) = self.peers.get_mut(&peer_id) else {
            return false;
        };
        entry.mark_connected(Instant::now());
        true
    }

    pub(in crate::p2p::swarm) fn disconnected(&mut self, peer_id: PeerId) -> bool {
        self.disconnected_at(peer_id, Instant::now())
    }

    /// Quarantines a known peer after a protocol violation.
    pub(in crate::p2p::swarm) fn penalize(&mut self, peer_id: PeerId) -> bool {
        self.penalize_at(peer_id, Instant::now())
    }

    /// Marks pending dial attempts and returns at most the available outbound budget.
    pub(in crate::p2p::swarm) fn due_dials(
        &mut self,
        now: Instant,
        slots: usize,
    ) -> Vec<PeerRecord> {
        if slots == 0 {
            return Vec::new();
        }
        let limit = slots.min(MAX_DIALS_PER_TICK);
        self.prune_stale(now);
        let retry_jitter = self.retry_jitter;
        let wall_clock = persistence::unix_seconds();
        let isolated = self.isolated;
        for entry in self.peers.values_mut() {
            if entry.dialing && now >= entry.next_dial {
                entry.dialing = false;
                entry.schedule_retry(now, retry_jitter, isolated);
            }
        }

        self.dial_selection_sequence = self.dial_selection_sequence.wrapping_add(1);
        let sequence = self.dial_selection_sequence;
        let preferred_sync_peer = self.preferred_sync_peer;
        let mut pinned = Vec::new();
        let mut learned = Vec::new();
        for (peer_id, entry) in &self.peers {
            if entry.connected || entry.dialing || now < entry.next_dial {
                continue;
            }
            let score = retry_jitter.sample(*peer_id, entry.failures, sequence);
            if entry.record.pinned {
                pinned.push((
                    u8::from(preferred_sync_peer != Some(*peer_id)),
                    entry.next_dial,
                    score,
                    *peer_id,
                ));
            } else {
                learned.push((
                    entry.class(),
                    entry.next_dial,
                    entry
                        .history
                        .filter(|capability| capability.is_fresh_at(wall_clock))
                        .map(|capability| capability.dial_preference(self.local))
                        .unwrap_or((u8::MAX, Reverse(0))),
                    score,
                    *peer_id,
                    entry.network_group,
                ));
            }
        }
        pinned.sort_unstable();
        learned.sort_unstable_by_key(|(class, next_dial, history, score, peer_id, _)| {
            (*class, *next_dial, *history, *score, *peer_id)
        });

        let mut selected = pinned
            .into_iter()
            .take(limit)
            .map(|(_, _, _, peer_id)| peer_id)
            .collect::<Vec<_>>();
        let remaining = limit - selected.len();
        selected.extend(select_network_diverse(
            learned
                .iter()
                .map(|(_, _, _, _, peer_id, network)| (*peer_id, *network)),
            remaining,
        ));

        selected
            .into_iter()
            .filter_map(|peer_id| {
                let entry = self.peers.get_mut(&peer_id)?;
                entry.dialing = true;
                entry.next_dial = deadline_after(now, DIAL_ATTEMPT_TIMEOUT);
                Some(entry.record.clone())
            })
            .collect()
    }

    pub(in crate::p2p::swarm) fn persisted_peers(&self) -> Vec<persistence::PersistedPeer> {
        let jitter = self.retry_jitter;
        let wall_clock = persistence::unix_seconds();
        let mut candidates = self
            .peers
            .values()
            .filter(|entry| !entry.record.pinned)
            .filter_map(|entry| {
                entry.last_authenticated_at.map(|authenticated_at| {
                    (
                        entry.class(),
                        !entry.connected,
                        Reverse(authenticated_at),
                        jitter.sample(entry.record.peer_id, entry.failures, entry.retry_sequence),
                        entry.record.peer_id,
                        entry.network_group,
                    )
                })
            })
            .collect::<Vec<_>>();
        candidates.sort_unstable();
        let selected = select_network_diverse(
            candidates
                .iter()
                .map(|(_, _, _, _, peer_id, network)| (*peer_id, *network)),
            persistence::MAX_PERSISTED_PEERS,
        )
        .into_iter()
        .collect::<BTreeSet<_>>();
        candidates
            .into_iter()
            .filter(|(_, _, _, _, peer_id, _)| selected.contains(peer_id))
            .filter_map(|(_, _, _, _, peer_id, _)| {
                let entry = self.peers.get(&peer_id)?;
                Some(persistence::PersistedPeer {
                    peer_id,
                    node_identity: Some(entry.record.node_identity?),
                    addresses: entry.record.addresses.clone(),
                    authenticated_at: entry.last_authenticated_at?,
                    history: entry
                        .history
                        .filter(|capability| capability.is_fresh_at(wall_clock)),
                })
            })
            .collect()
    }

    pub(in crate::p2p::swarm) fn persistence_snapshot(
        &self,
        path: std::path::PathBuf,
        chain_id: String,
    ) -> persistence::PeerBookSnapshot {
        persistence::PeerBookSnapshot::new(path, chain_id, self.persisted_peers())
    }

    pub(super) fn disconnected_at(&mut self, peer_id: PeerId, now: Instant) -> bool {
        let retry_jitter = self.retry_jitter;
        let isolated = self.isolated;
        let Some(entry) = self.peers.get_mut(&peer_id) else {
            return false;
        };
        if !entry.connected && !entry.dialing {
            return true;
        }
        if entry.connected && entry.authenticated {
            entry.last_observed = now;
        }
        entry.connected = false;
        entry.dialing = false;
        entry.schedule_retry(now, retry_jitter, isolated);
        true
    }

    pub(super) fn penalize_at(&mut self, peer_id: PeerId, now: Instant) -> bool {
        let Some(entry) = self.peers.get_mut(&peer_id) else {
            return false;
        };
        entry.connected = false;
        entry.dialing = false;
        entry.history = None;
        entry.misconduct = entry.misconduct.saturating_add(1);
        entry.next_dial = deadline_after(now, misconduct_retry_delay(entry.misconduct));
        true
    }

    pub(super) fn pinned_count(&self) -> usize {
        self.peers
            .values()
            .filter(|entry| entry.record.pinned)
            .count()
    }

    fn learned_count(&self) -> usize {
        self.peers
            .values()
            .filter(|entry| !entry.record.pinned)
            .count()
    }

    pub(super) fn learned_network_count(&self, network: Option<NetworkGroup>) -> usize {
        self.peers
            .values()
            .filter(|entry| !entry.record.pinned && entry.network_group == network)
            .count()
    }

    pub(super) fn identity_conflicts(
        &self,
        peer_id: PeerId,
        node_identity: NodeIdentityId,
    ) -> bool {
        self.peers.iter().any(|(known_peer, entry)| {
            *known_peer != peer_id
                && entry.record.node_identity == Some(node_identity)
                && (entry.record.pinned || entry.authenticated)
        })
    }

    pub(super) fn unverified_referral_count(&self, source: PeerId) -> usize {
        self.peers
            .values()
            .filter(|entry| !entry.authenticated && entry.referral_source == Some(source))
            .count()
    }

    pub(super) fn unverified_referral_network_count(&self, network: NetworkGroup) -> usize {
        self.peers
            .values()
            .filter(|entry| !entry.authenticated && entry.referral_source_network == Some(network))
            .count()
    }

    pub(super) fn reserve_learned_slot(
        &mut self,
        network: Option<NetworkGroup>,
        incoming: EntryClass,
        now: Instant,
    ) -> bool {
        self.prune_stale(now);
        if self.learned_network_count(network) >= MAX_LEARNED_PEERS_PER_NETWORK
            && !self.evict_weaker_learned(Some(network), incoming)
        {
            return false;
        }
        self.learned_count() < MAX_LEARNED_PEERS || self.evict_weaker_learned(None, incoming)
    }

    pub(super) fn evict_weaker_learned(
        &mut self,
        network: Option<Option<NetworkGroup>>,
        incoming: EntryClass,
    ) -> bool {
        let jitter = self.retry_jitter;
        let candidate = self
            .peers
            .iter()
            .filter(|(_, entry)| {
                !entry.record.pinned
                    && !entry.connected
                    && !entry.dialing
                    && entry.class() > incoming
                    && network.is_none_or(|network| entry.network_group == network)
            })
            .min_by_key(|(peer_id, entry)| {
                (
                    Reverse(entry.class()),
                    entry.last_observed,
                    jitter.sample(**peer_id, entry.failures, entry.retry_sequence),
                )
            })
            .map(|(peer_id, _)| *peer_id);
        let Some(peer_id) = candidate else {
            return false;
        };
        self.peers.remove(&peer_id);
        true
    }

    pub(super) fn prune_stale(&mut self, now: Instant) {
        let wall_clock = persistence::unix_seconds();
        for entry in self.peers.values_mut() {
            if entry
                .history
                .is_some_and(|capability| !capability.is_fresh_at(wall_clock))
            {
                entry.history = None;
            }
        }
        self.peers.retain(|_, entry| {
            if entry.record.pinned || entry.connected || entry.dialing {
                return true;
            }
            let age = now
                .checked_duration_since(entry.last_observed)
                .unwrap_or_default();
            let ttl = if entry.authenticated {
                AUTHENTICATED_DISCONNECTED_TTL
            } else {
                UNAUTHENTICATED_REFERRAL_TTL
            };
            age < ttl
        });
    }
}

impl PeerEntry {
    pub(super) fn new(record: PeerRecord, now: Instant) -> Self {
        let network_group = network_group_for(&record.addresses);
        Self {
            record,
            authenticated: false,
            connected: false,
            dialing: false,
            failures: 0,
            misconduct: 0,
            retry_sequence: 0,
            referral_source: None,
            referral_source_network: None,
            network_group,
            next_dial: now,
            last_observed: now,
            last_authenticated_at: None,
            history: None,
        }
    }

    fn mark_connected(&mut self, now: Instant) {
        self.connected = true;
        self.dialing = false;
        self.next_dial = now;
    }

    pub(super) fn mark_authenticated(&mut self, now: Instant) {
        self.mark_connected(now);
        self.last_observed = now;
        self.failures = 0;
        self.retry_sequence = 0;
    }

    fn reachable_lately(&self, now: Instant) -> bool {
        self.connected
            || now
                .checked_duration_since(self.last_observed)
                .unwrap_or_default()
                < ADVERTISED_ABSENCE
    }

    fn schedule_retry(&mut self, now: Instant, retry_jitter: RetryJitter, isolated: bool) {
        self.failures = self.failures.saturating_add(1);
        self.retry_sequence = self.retry_sequence.saturating_add(1);
        let mut delay = retry_jitter.delay(self.record.peer_id, self.failures, self.retry_sequence);
        if isolated && self.answered_before() {
            delay = delay.min(ISOLATED_RETRY);
        }
        self.next_dial = deadline_after(now, delay);
    }

    pub(super) fn answered_before(&self) -> bool {
        self.record.pinned || self.last_authenticated_at.is_some()
    }

    pub(super) fn quarantined(&self, now: Instant) -> bool {
        self.misconduct > 0 && self.next_dial > now
    }
}

impl PeerEntry {
    pub(super) fn class(&self) -> EntryClass {
        if self.authenticated {
            EntryClass::Authenticated
        } else if self.last_authenticated_at.is_some() {
            EntryClass::Persisted
        } else {
            EntryClass::Referral
        }
    }
}

fn is_authenticated_persisted_entry(entry: &PeerEntry) -> bool {
    !entry.record.pinned
        && entry.record.node_identity.is_some()
        && entry.last_authenticated_at.is_some()
        && !entry.record.addresses.is_empty()
}

/// Who to ask first for a snapshot: a package says nothing of the history of its source, so the
/// kind of peer this node prefers, then the one that was furthest along when last heard of.
fn snapshot_recovery_rank(
    entry: &PeerEntry,
    now: Option<u64>,
    local: StorageMode,
) -> (u8, Reverse<u64>, Reverse<u64>, PeerId) {
    let history = entry
        .history
        .filter(|capability| capability.is_fresh_at(now));
    let (kind, height, freshness) = history.map_or(
        (u8::MAX, 0, entry.last_authenticated_at.unwrap_or_default()),
        |capability| {
            (
                capability.storage.source_rank_for(local),
                capability.height,
                capability.observed_at,
            )
        },
    );
    (
        kind,
        Reverse(height),
        Reverse(freshness),
        entry.record.peer_id,
    )
}

fn push_snapshot_recovery_source(
    sources: &mut Vec<PeerRecord>,
    seen_peers: &mut BTreeSet<PeerId>,
    seen_identities: &mut BTreeSet<NodeIdentityId>,
    seen_addresses: &mut Vec<Multiaddr>,
    entry: &PeerEntry,
) {
    if sources.len() == MAX_SNAPSHOT_RECOVERY_SOURCES {
        return;
    }
    let Some(node_identity) = entry.record.node_identity else {
        return;
    };
    if seen_peers.contains(&entry.record.peer_id) || seen_identities.contains(&node_identity) {
        return;
    }

    let mut addresses = Vec::with_capacity(entry.record.addresses.len());
    for address in &entry.record.addresses {
        if !seen_addresses.contains(address) && !addresses.contains(address) {
            addresses.push(address.clone());
        }
    }
    if addresses.is_empty() {
        return;
    }

    seen_peers.insert(entry.record.peer_id);
    seen_identities.insert(node_identity);
    seen_addresses.extend(addresses.iter().cloned());
    sources.push(PeerRecord {
        peer_id: entry.record.peer_id,
        node_identity: Some(node_identity),
        addresses,
        pinned: entry.record.pinned,
    });
}

pub(super) fn network_group_for(addresses: &[Multiaddr]) -> Option<NetworkGroup> {
    addresses
        .iter()
        .filter_map(network_group_from_multiaddr)
        .min()
}

pub(super) fn select_network_diverse(
    candidates: impl IntoIterator<Item = (PeerId, Option<NetworkGroup>)>,
    maximum: usize,
) -> Vec<PeerId> {
    if maximum == 0 {
        return Vec::new();
    }
    let candidates = candidates.into_iter().collect::<Vec<_>>();
    let mut selected = Vec::with_capacity(maximum.min(candidates.len()));
    let mut selected_peers = BTreeSet::new();
    let mut selected_networks = BTreeSet::new();
    for (peer_id, network) in &candidates {
        if selected.len() == maximum {
            return selected;
        }
        if selected_networks.insert(*network) && selected_peers.insert(*peer_id) {
            selected.push(*peer_id);
        }
    }
    for (peer_id, _) in candidates {
        if selected.len() == maximum {
            break;
        }
        if selected_peers.insert(peer_id) {
            selected.push(peer_id);
        }
    }
    selected
}

pub(in crate::p2p::swarm) fn unix_seconds() -> Option<u64> {
    persistence::unix_seconds()
}
