use super::*;

impl RelayState {
    /// Alternates ready relay classes so neither backlog starves the other.
    pub(in crate::p2p::swarm) fn next_fetch<F>(
        &mut self,
        now: Instant,
        mut readiness: F,
    ) -> Option<RelayFetch>
    where
        F: FnMut(PeerId, RelaySlot) -> FetchReadiness,
    {
        let fetch = match self.next_fetch_class {
            FetchClass::Work => self
                .next_work_fetch(now, &mut readiness)
                .or_else(|| self.next_transaction_fetch(now, &mut readiness)),
            FetchClass::Transactions => self
                .next_transaction_fetch(now, &mut readiness)
                .or_else(|| self.next_work_fetch(now, &mut readiness)),
        };
        if fetch.is_some() {
            self.next_fetch_class = self.next_fetch_class.other();
        }
        fetch
    }

    /// One replacement must cover the whole batch. Never split a stalled request into a fan-out.
    pub(in crate::p2p::swarm) fn alternate_batch(
        &mut self,
        owner: PeerId,
        objects: &[InventoryId],
        sent: Instant,
        now: Instant,
        mut ready: impl FnMut(PeerId, RelaySlot) -> bool,
    ) -> Option<RelayFetch> {
        let slot = match objects.first()? {
            InventoryId::Work(_)
                if self.pool_room && self.work_queue.len() + objects.len() <= MAX_QUEUED_WORK =>
            {
                RelaySlot::Work
            }
            InventoryId::Transaction(_)
                if self.transactions.len() + objects.len() <= MAX_QUEUED_TRANSACTIONS =>
            {
                RelaySlot::Transactions
            }
            _ => return None,
        };
        let mut common = Vec::new();
        for (index, &object) in objects.iter().enumerate() {
            if matches!(object, InventoryId::Work(id) if self.wants(&id)) {
                return None;
            }
            let candidates = self.inventory.alternatives(object, owner, sent, now);
            if index == 0 {
                common = candidates;
            } else {
                common.retain(|p| candidates.contains(p));
            }
            if common.is_empty() {
                return None;
            }
        }
        let peer = common.into_iter().find(|peer| ready(*peer, slot))?;
        let ids = objects.iter().map(|object| object.hash()).collect();
        Some(match slot {
            RelaySlot::Work => RelayFetch::Work { peer, ids },
            _ => RelayFetch::Transactions { peer, ids },
        })
    }

    pub(in crate::p2p::swarm) fn retry_from_another_peer(
        &mut self,
        object: InventoryId,
        peer: PeerId,
        now: Instant,
    ) {
        self.inventory.provider_failed(object, peer, now);
        self.enqueue(object);
    }

    /// Reserves the inventory entry only at the point an outbound request is about to be sent.
    pub(in crate::p2p::swarm) fn reserve_fetch(
        &mut self,
        fetch: &RelayFetch,
        now: Instant,
    ) -> bool {
        match fetch {
            RelayFetch::Work { peer, ids } => {
                let mut reserved = Vec::with_capacity(ids.len());
                for id in ids {
                    let object = InventoryId::Work(*id);
                    if self.inventory.reserve_request_from(object, *peer, now) {
                        reserved.push(object);
                        continue;
                    }
                    for object in reserved {
                        self.inventory.provider_failed(object, *peer, now);
                    }
                    return false;
                }
                for object in reserved {
                    self.remove_queued(object);
                }
                true
            }
            RelayFetch::Transactions { peer, ids } => {
                let mut reserved = Vec::with_capacity(ids.len());
                for id in ids {
                    let object = InventoryId::Transaction(*id);
                    if self.inventory.reserve_request_from(object, *peer, now) {
                        reserved.push(object);
                        continue;
                    }
                    for object in reserved {
                        self.inventory.provider_failed(object, *peer, now);
                    }
                    return false;
                }
                self.drop_queued_transactions(ids);
                true
            }
        }
    }

    /// Blocks a waiting proposal names first, several from one provider at once.
    pub(super) fn next_wanted_fetch<F>(&mut self, now: Instant, ready: &mut F) -> Option<RelayFetch>
    where
        F: FnMut(PeerId, RelaySlot) -> FetchReadiness,
    {
        let wanted_ids = &mut self.wanted_ids;
        self.wanted_work.retain(|(id, at)| {
            let fresh = now.saturating_duration_since(*at) < WANTED_WORK_LIFETIME;
            if !fresh {
                wanted_ids.remove(id);
            }
            fresh
        });
        let wanted = self
            .wanted_work
            .iter()
            .map(|(id, _)| *id)
            .collect::<Vec<_>>();
        let mut fetch: Option<(PeerId, Vec<Hash384>)> = None;
        let mut settled = Vec::new();
        for id in wanted {
            let object = InventoryId::Work(id);
            match self.inventory.state(object, now) {
                InventoryState::Known => {
                    settled.push(id);
                    continue;
                }
                InventoryState::Requested => continue,
                InventoryState::Unknown => {}
            }
            if !self.queued.contains(&object) {
                continue;
            }
            match &mut fetch {
                Some((chosen, ids)) => {
                    if ids.len() < MAX_WORK_FETCH_IDS
                        && self.inventory.providers(object, now).contains(chosen)
                    {
                        ids.push(id);
                    }
                }
                // Use the preferred provider with a free slot.
                // This spreads concurrent fetches across the available links.
                None => {
                    for peer in self.inventory.providers(object, now) {
                        match ready(peer, RelaySlot::WantedWork) {
                            FetchReadiness::Ready => {
                                fetch = Some((peer, vec![id]));
                                break;
                            }
                            FetchReadiness::Deferred => {}
                            FetchReadiness::Unavailable => {
                                self.inventory.provider_failed(object, peer, now);
                            }
                        }
                    }
                }
            }
        }
        for id in &settled {
            self.wanted_ids.remove(id);
        }
        self.wanted_work.retain(|(id, _)| !settled.contains(id));
        fetch.map(|(peer, ids)| RelayFetch::Work { peer, ids })
    }

    fn next_work_fetch<F>(&mut self, now: Instant, ready: &mut F) -> Option<RelayFetch>
    where
        F: FnMut(PeerId, RelaySlot) -> FetchReadiness,
    {
        if let Some(fetch) = self.next_wanted_fetch(now, ready) {
            return Some(fetch);
        }
        if !self.pool_room {
            return None;
        }
        let attempts = self.work_queue.len().min(MAX_WORK_FETCH_SCAN);
        for _ in 0..attempts {
            let id = self.work_queue.pop_front()?;
            self.work_queue.push_back(id);
            let object = InventoryId::Work(id);
            if !self.queued.contains(&object) {
                continue;
            }
            if self.inventory.state(object, now) != InventoryState::Unknown {
                self.remove_queued(object);
                continue;
            }
            let Some(peer) = self.inventory.next_provider(object, now) else {
                continue;
            };
            match ready(peer, RelaySlot::Work) {
                FetchReadiness::Ready => {}
                // A full local request lane is not evidence against this peer.
                FetchReadiness::Deferred => continue,
                FetchReadiness::Unavailable => {
                    self.inventory.provider_failed(object, peer, now);
                    continue;
                }
            }
            let mut ids = vec![id];
            let scan: Vec<Hash384> = self
                .work_queue
                .iter()
                .take(MAX_WORK_BATCH_SCAN)
                .copied()
                .collect();
            for candidate in scan {
                if ids.len() == MAX_WORK_FETCH_IDS {
                    break;
                }
                if candidate == id {
                    continue;
                }
                let candidate_object = InventoryId::Work(candidate);
                if !self.queued.contains(&candidate_object)
                    || self.inventory.state(candidate_object, now) != InventoryState::Unknown
                    || self.inventory.next_provider(candidate_object, now) != Some(peer)
                {
                    continue;
                }
                ids.push(candidate);
            }
            return Some(RelayFetch::Work { peer, ids });
        }
        None
    }

    /// A stretch of settled transactions at the head of the queue is dropped and the scan moves
    /// on, so it never stops the fetches queued behind it. Every round that drops one shortens
    /// the queue, so the loop ends.
    fn next_transaction_fetch<F>(&mut self, now: Instant, ready: &mut F) -> Option<RelayFetch>
    where
        F: FnMut(PeerId, RelaySlot) -> FetchReadiness,
    {
        loop {
            let (fetch, settled) = self.scan_transaction_head(now, ready);
            self.drop_queued_transactions(&settled);
            if fetch.is_some() || settled.is_empty() {
                return fetch;
            }
        }
    }

    /// The next fetch among the first queued transactions, and those of them that need none:
    /// known or asked for already, or with no peer left on record as their source.
    fn scan_transaction_head<F>(
        &mut self,
        now: Instant,
        ready: &mut F,
    ) -> (Option<RelayFetch>, Vec<Hash384>)
    where
        F: FnMut(PeerId, RelaySlot) -> FetchReadiness,
    {
        let candidates = self
            .transactions
            .iter()
            .take(MAX_TRANSACTION_BATCH_SCAN)
            .copied()
            .collect::<Vec<_>>();
        if !candidates.is_empty() {
            self.scan.scans += 1;
        }
        let mut settled = Vec::new();
        let mut fetch = None;
        for first in candidates.iter().copied() {
            let object = InventoryId::Transaction(first);
            if !self.queued.contains(&object) {
                continue;
            }
            if self.inventory.state(object, now) != InventoryState::Unknown {
                settled.push(first);
                continue;
            }
            let Some(peer) = self.inventory.next_provider(object, now) else {
                self.scan.no_provider += 1;
                // The peer's announcement cache can evict an item's last source.
                // Drop it so it cannot block the queue.
                // The next announcement can enqueue it again.
                if !self.inventory.has_provider(object, now) {
                    settled.push(first);
                }
                continue;
            };
            match ready(peer, RelaySlot::Transactions) {
                FetchReadiness::Ready => {}
                FetchReadiness::Deferred => {
                    self.scan.deferred += 1;
                    continue;
                }
                FetchReadiness::Unavailable => {
                    self.scan.unavailable += 1;
                    self.inventory.provider_failed(object, peer, now);
                    continue;
                }
            }
            let mut ids = Vec::with_capacity(MAX_TRANSACTION_FETCH_IDS);
            for candidate in &candidates {
                if ids.len() == MAX_TRANSACTION_FETCH_IDS {
                    break;
                }
                let candidate_object = InventoryId::Transaction(*candidate);
                if !self.queued.contains(&candidate_object)
                    || self.inventory.state(candidate_object, now) != InventoryState::Unknown
                    || self.inventory.next_provider(candidate_object, now) != Some(peer)
                {
                    continue;
                }
                ids.push(*candidate);
            }
            if !ids.is_empty() {
                self.scan.found += 1;
                fetch = Some(RelayFetch::Transactions { peer, ids });
                break;
            }
        }
        (fetch, settled)
    }

    /// Takes these transactions out of the fetch queue in one pass over it.
    pub(super) fn drop_queued_transactions(&mut self, ids: &[Hash384]) {
        let dropped = ids
            .iter()
            .filter(|id| self.queued.remove(&InventoryId::Transaction(**id)))
            .copied()
            .collect::<HashSet<_>>();
        if !dropped.is_empty() {
            self.transactions.retain(|id| !dropped.contains(id));
        }
    }

    pub(super) fn enqueue(&mut self, id: InventoryId) {
        if !self.queued.insert(id) {
            return;
        }
        match id {
            // Cuts are never fetched by ID; a node behind the tip range-syncs from its head.
            InventoryId::Cut(_) => {}
            InventoryId::Work(id) => {
                if self.work_queue.len() == MAX_QUEUED_WORK
                    && let Some(evicted) = self.work_queue.pop_front()
                {
                    self.queued.remove(&InventoryId::Work(evicted));
                }
                self.work_queue.push_back(id);
            }
            InventoryId::Transaction(id) => {
                if self.transactions.len() == MAX_QUEUED_TRANSACTIONS
                    && let Some(evicted) = self.transactions.pop_front()
                {
                    self.queued.remove(&InventoryId::Transaction(evicted));
                    self.transaction_fetches_evicted += 1;
                }
                self.transactions.push_back(id);
            }
        }
    }

    pub(super) fn remove_queued(&mut self, id: InventoryId) {
        if !self.queued.remove(&id) {
            return;
        }
        match id {
            InventoryId::Cut(_) => {}
            InventoryId::Work(id) => self.work_queue.retain(|queued| *queued != id),
            InventoryId::Transaction(id) => self.transactions.retain(|queued| *queued != id),
        }
    }
}

/// `true` when a full queue pushed out its oldest entry for this one.
pub(super) fn queue_local(
    queue: &mut VecDeque<Hash384>,
    known: &mut HashSet<Hash384>,
    id: Hash384,
    capacity: usize,
) -> bool {
    if !known.insert(id) {
        return false;
    }
    let evicted = queue.len() == capacity
        && queue
            .pop_front()
            .is_some_and(|evicted| known.remove(&evicted));
    queue.push_back(id);
    evicted
}

pub(super) fn take_local(
    queue: &mut VecDeque<Hash384>,
    known: &mut HashSet<Hash384>,
    maximum: usize,
) -> Vec<Hash384> {
    let count = maximum.min(queue.len());
    let mut ids = Vec::with_capacity(count);
    for _ in 0..count {
        let Some(id) = queue.pop_front() else {
            break;
        };
        known.remove(&id);
        ids.push(id);
    }
    ids
}
