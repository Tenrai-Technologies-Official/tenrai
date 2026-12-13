use super::*;

impl PendingByteCapacity {
    pub(super) fn new(global_limit: u64, peer_limit: u64) -> Self {
        Self {
            global_limit,
            peer_limit,
            global_used: 0,
            per_peer: HashMap::new(),
        }
    }

    fn can_reserve(&self, peer: PeerId, bytes: u64) -> bool {
        let peer_used = self.per_peer.get(&peer).copied().unwrap_or_default();
        self.global_used
            .checked_add(bytes)
            .is_some_and(|used| used <= self.global_limit)
            && peer_used
                .checked_add(bytes)
                .is_some_and(|used| used <= self.peer_limit)
    }

    pub(super) fn reserve(&mut self, peer: PeerId, bytes: u64) -> bool {
        if bytes == 0 {
            return true;
        }
        if !self.can_reserve(peer, bytes) {
            return false;
        }
        self.global_used = self
            .global_used
            .checked_add(bytes)
            .expect("response capacity was preflighted");
        let used = self.per_peer.entry(peer).or_default();
        *used = used
            .checked_add(bytes)
            .expect("response capacity was preflighted");
        true
    }

    /// Bytes reserved for `peer` and for all peers.
    fn used(&self, peer: PeerId) -> (u64, u64) {
        (
            self.per_peer.get(&peer).copied().unwrap_or_default(),
            self.global_used,
        )
    }

    pub(super) fn release(&mut self, peer: PeerId, bytes: u64) {
        if bytes == 0 {
            return;
        }
        self.global_used = self
            .global_used
            .checked_sub(bytes)
            .expect("response capacity is released once");
        let used = self
            .per_peer
            .get_mut(&peer)
            .expect("response capacity belongs to its peer");
        *used = used
            .checked_sub(bytes)
            .expect("response capacity is released once");
        if *used == 0 {
            self.per_peer.remove(&peer);
        }
    }
}

pub(super) struct PendingBodyCapacity {
    pub(super) limits: LiveWorkLimits,
    pub(super) bytes: PendingByteCapacity,
}

impl PendingBodyCapacity {
    pub(super) fn new(limits: LiveWorkLimits) -> Self {
        Self {
            limits,
            bytes: PendingByteCapacity::new(limits.global_bytes, limits.peer_bytes),
        }
    }

    fn can_reserve(&self, peer: PeerId, bytes: u64) -> bool {
        self.bytes.can_reserve(peer, bytes)
    }

    pub(super) fn reserve(&mut self, peer: PeerId, bytes: u64) -> bool {
        self.bytes.reserve(peer, bytes)
    }

    pub(super) fn release(&mut self, peer: PeerId, bytes: u64) {
        self.bytes.release(peer, bytes);
    }
}

#[derive(Default)]
pub(super) struct PendingCapacity {
    pub(super) totals: HashMap<PendingCapacityClass, usize>,
    pub(super) per_peer: HashMap<(PendingCapacityClass, PeerId), usize>,
}

impl PendingCapacity {
    fn can_reserve(&self, class: PendingCapacityClass, peer: PeerId) -> bool {
        self.totals.get(&class).copied().unwrap_or_default() < class.global_limit()
            && self
                .per_peer
                .get(&(class, peer))
                .copied()
                .unwrap_or_default()
                < class.peer_limit()
    }

    pub(super) fn reserve(&mut self, class: PendingCapacityClass, peer: PeerId) -> bool {
        if !self.can_reserve(class, peer) {
            return false;
        }
        *self.totals.entry(class).or_default() += 1;
        *self.per_peer.entry((class, peer)).or_default() += 1;
        true
    }

    pub(super) fn pending(&self, class: PendingCapacityClass, peer: PeerId) -> usize {
        self.per_peer
            .get(&(class, peer))
            .copied()
            .unwrap_or_default()
    }

    pub(super) fn total(&self, class: PendingCapacityClass) -> usize {
        self.totals.get(&class).copied().unwrap_or_default()
    }

    pub(super) fn available(&self, class: PendingCapacityClass, peer: PeerId) -> usize {
        let global = class
            .global_limit()
            .saturating_sub(self.totals.get(&class).copied().unwrap_or_default());
        let peer = class.peer_limit().saturating_sub(self.pending(class, peer));
        global.min(peer)
    }

    pub(super) fn release(&mut self, class: PendingCapacityClass, peer: PeerId) {
        let Some(count) = self.per_peer.get_mut(&(class, peer)) else {
            return;
        };
        if let Some(total) = self.totals.get_mut(&class) {
            *total = total.saturating_sub(1);
            if *total == 0 {
                self.totals.remove(&class);
            }
        }
        *count = count.saturating_sub(1);
        if *count == 0 {
            self.per_peer.remove(&(class, peer));
        }
    }
}

/// Tracks only outbound requests. Inbound work is bounded independently by each lane.
pub(in crate::p2p::swarm) struct RequestTracker {
    pub(super) pending: HashMap<TrackedRequestId, PendingRequest>,
    pub(super) downloads: downloads::Downloads,
    /// When each open request went out.
    pub(super) sent: HashMap<TrackedRequestId, std::time::Instant>,
    /// When each open sync body request is late, from its peer's measured rate.
    pub(super) due: HashMap<TrackedRequestId, SyncBodyDue>,
    pub(super) capacity: PendingCapacity,
    pub(super) live_bodies: PendingBodyCapacity,
    pub(super) transaction_bodies: PendingByteCapacity,
    pub(super) transaction_serves: Arc<Semaphore>,
    pub(super) transaction_serving_peers: Arc<Mutex<HashMap<PeerId, usize>>>,
}

impl RequestTracker {
    pub(in crate::p2p::swarm) fn pending_on(&self, lane: ProtocolLane) -> u64 {
        self.pending
            .keys()
            .filter(|key| key.lane == lane)
            .count()
            .try_into()
            .unwrap_or(u64::MAX)
    }

    pub(in crate::p2p::swarm) fn new(live_body_limits: LiveWorkLimits) -> Self {
        Self {
            pending: HashMap::new(),
            downloads: Default::default(),
            sent: HashMap::new(),
            due: HashMap::new(),
            capacity: PendingCapacity::default(),
            live_bodies: PendingBodyCapacity::new(live_body_limits),
            transaction_bodies: PendingByteCapacity::new(
                MAX_PENDING_TRANSACTION_RESPONSE_BYTES_GLOBAL,
                MAX_PENDING_TRANSACTION_RESPONSE_BYTES_PER_PEER,
            ),
            transaction_serves: Arc::new(Semaphore::new(MAX_CONCURRENT_TRANSACTION_SERVES)),
            transaction_serving_peers: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Limits storage reads separately from live transaction admission.
    pub(in crate::p2p::swarm) fn try_acquire_transaction_serve(
        &self,
        peer: PeerId,
    ) -> Option<TransactionServePermit> {
        let mut peers = self
            .transaction_serving_peers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if peers.get(&peer).copied().unwrap_or_default() >= MAX_TRANSACTION_SERVES_PER_PEER {
            return None;
        }
        let global = self.transaction_serves.clone().try_acquire_owned().ok()?;
        *peers.entry(peer).or_default() += 1;
        drop(peers);
        Some(TransactionServePermit {
            _global: global,
            peer,
            active_peers: Arc::clone(&self.transaction_serving_peers),
        })
    }

    pub(in crate::p2p::swarm) fn can_insert(&self, lane: ProtocolLane, peer: PeerId) -> bool {
        self.capacity.can_reserve(lane.default_capacity(), peer)
    }

    pub(in crate::p2p::swarm) fn has_relay_slot(&self, slot: RelaySlot, peer: PeerId) -> bool {
        let class = PendingCapacityClass::of_slot(slot);
        if slot == RelaySlot::Work {
            return self
                .capacity
                .pending(class, peer)
                .saturating_add(WANTED_WORK_FETCHES_PER_PEER)
                < class.peer_limit()
                && self
                    .capacity
                    .total(class)
                    .saturating_add(WANTED_WORK_FETCHES_GLOBAL)
                    < class.global_limit();
        }
        self.capacity.can_reserve(class, peer)
    }

    /// Fetched batches that wait for admission still hold their fetch slot, so that what a peer
    /// may have sent stays within the bulk reservation.
    pub(in crate::p2p::swarm) fn has_transaction_slot(
        &self,
        peer: PeerId,
        waiting_for_peer: usize,
        waiting: usize,
    ) -> bool {
        let class = PendingCapacityClass::TransactionFetches;
        self.capacity
            .pending(class, peer)
            .saturating_add(waiting_for_peer)
            < class.peer_limit()
            && self.capacity.total(class).saturating_add(waiting) < class.global_limit()
    }

    pub(in crate::p2p::swarm) fn can_insert_request(
        &self,
        lane: ProtocolLane,
        request: &PendingRequest,
    ) -> bool {
        self.capacity
            .can_reserve(request.kind.capacity_class(lane), request.peer)
            && self
                .live_bodies
                .can_reserve(request.peer, request.live_response_bytes)
            && self
                .transaction_bodies
                .can_reserve(request.peer, request.transaction_response_bytes)
    }

    pub(in crate::p2p::swarm) fn available_work_sync_slots(&self, peer: PeerId) -> usize {
        self.capacity
            .available(PendingCapacityClass::SyncBody, peer)
    }

    pub(in crate::p2p::swarm) fn pending_work_sync(&self, peer: PeerId) -> usize {
        self.capacity.pending(PendingCapacityClass::SyncBody, peer)
    }

    /// Whether a block the local finality waits for may be asked whole of `peer` now.
    pub(in crate::p2p::swarm) fn has_wanted_body_slot(&self, peer: PeerId) -> bool {
        self.capacity
            .can_reserve(PendingCapacityClass::WantedBody, peer)
    }

    /// Transaction fetches open with `peer` and with all peers, for the logs.
    pub(in crate::p2p::swarm) fn pending_transaction_fetches(
        &self,
        peer: PeerId,
    ) -> (usize, usize) {
        let class = PendingCapacityClass::TransactionFetches;
        (
            self.capacity.pending(class, peer),
            self.capacity.total(class),
        )
    }

    /// Bytes of live blocks and of their missing transactions on the way from `peer`, and from
    /// all peers.
    pub(in crate::p2p::swarm) fn live_bytes_owed(&self, peer: PeerId) -> (u64, u64) {
        self.live_bodies.bytes.used(peer)
    }

    pub(in crate::p2p::swarm) fn live_work_fetch(
        &self,
        peer: PeerId,
        ids: &[Hash384],
    ) -> Option<PendingRequest> {
        PendingRequest::live_work_fetch(peer, ids, self.live_bodies.limits)
    }

    pub(in crate::p2p::swarm) fn work_transactions_fetch(
        &self,
        peer: PeerId,
        partials: Vec<PartialWork>,
    ) -> Result<PendingRequest, Vec<PartialWork>> {
        PendingRequest::work_transactions_fetch(peer, partials, self.live_bodies.limits)
    }

    /// Whether a request for the transactions of `blocks` compact blocks fits now.
    pub(in crate::p2p::swarm) fn can_fetch_work_transactions(
        &self,
        peer: PeerId,
        blocks: usize,
    ) -> bool {
        self.live_bodies
            .limits
            .reservation_for(blocks)
            .is_some_and(|bytes| {
                self.capacity
                    .can_reserve(PendingCapacityClass::WorkFetches, peer)
                    && self.live_bodies.can_reserve(peer, bytes)
            })
    }

    pub(in crate::p2p::swarm) fn insert(
        &mut self,
        lane: ProtocolLane,
        id: OutboundRequestId,
        request: PendingRequest,
    ) -> bool {
        let key = TrackedRequestId { lane, id };
        if self.pending.contains_key(&key) || !self.can_insert_request(lane, &request) {
            return false;
        }
        let class = request.kind.capacity_class(lane);
        let peer = request.peer;
        let live_response_bytes = request.live_response_bytes;
        let transaction_response_bytes = request.transaction_response_bytes;
        let reserved_capacity = self.capacity.reserve(class, peer);
        let reserved_live_bodies =
            reserved_capacity && self.live_bodies.reserve(peer, live_response_bytes);
        let reserved_transaction_bodies = reserved_live_bodies
            && self
                .transaction_bodies
                .reserve(peer, transaction_response_bytes);
        debug_assert!(reserved_capacity && reserved_live_bodies && reserved_transaction_bodies);
        if !reserved_capacity || !reserved_live_bodies || !reserved_transaction_bodies {
            if reserved_capacity {
                self.capacity.release(class, peer);
            }
            if reserved_live_bodies {
                self.live_bodies.release(peer, live_response_bytes);
            }
            if reserved_transaction_bodies {
                self.transaction_bodies
                    .release(peer, transaction_response_bytes);
            }
            return false;
        }
        let replaced = self.pending.insert(key, request);
        debug_assert!(replaced.is_none());
        self.sent.insert(key, std::time::Instant::now());
        true
    }

    /// The open requests to `peer` for a stall dump: lane, kind and age of the oldest, and how
    /// many there are.
    pub(in crate::p2p::swarm) fn describe_open(
        &self,
        peer: PeerId,
        now: std::time::Instant,
    ) -> String {
        let mut open = self
            .pending
            .iter()
            .filter(|(_, request)| request.peer == peer)
            .map(|(key, request)| {
                let age = self
                    .sent
                    .get(key)
                    .map_or(0, |sent| now.saturating_duration_since(*sent).as_millis());
                (age, format!("{:?}/{:?} {age} ms", key.lane, request.kind))
            })
            .collect::<Vec<_>>();
        open.sort_by_key(|entry| std::cmp::Reverse(entry.0));
        let oldest = open
            .iter()
            .take(6)
            .map(|(_, text)| text.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        format!("{} open [{oldest}]", open.len())
    }

    /// When the oldest request `peer` has not answered yet went out.
    pub(in crate::p2p::swarm) fn oldest_unanswered(
        &self,
        peer: PeerId,
    ) -> Option<std::time::Instant> {
        self.pending
            .iter()
            .filter(|(key, request)| request.peer == peer && !self.downloads.cancelled(**key))
            .filter_map(|(key, _)| self.sent.get(key).copied())
            .min()
    }

    /// Records a sync body request like [`Self::insert`], with the times it is late at.
    pub(in crate::p2p::swarm) fn insert_sync_body(
        &mut self,
        id: OutboundRequestId,
        request: PendingRequest,
        due: SyncBodyDue,
    ) -> bool {
        let inserted = self.insert(ProtocolLane::Sync, id, request);
        if inserted {
            self.due.insert(
                TrackedRequestId {
                    lane: ProtocolLane::Sync,
                    id,
                },
                due,
            );
        }
        inserted
    }

    /// The open body requests of `owner`'s sync, to its own peer and to others, that should
    /// have been answered by `now` for a second peer to be asked as well: the peer each waits
    /// on, when it went out and the bodies it names, oldest first.
    pub(in crate::p2p::swarm) fn sync_bodies_to_hedge(
        &self,
        owner: PeerId,
        now: std::time::Instant,
    ) -> Vec<(PeerId, std::time::Instant, Vec<WorkTicket>)> {
        self.sync_bodies_late(owner, now, |due| due.hedge)
    }

    /// As [`Self::sync_bodies_to_hedge`], for the requests whose bodies go back to the queue.
    pub(in crate::p2p::swarm) fn sync_bodies_stuck(
        &self,
        owner: PeerId,
        now: std::time::Instant,
    ) -> Vec<(PeerId, std::time::Instant, Vec<WorkTicket>)> {
        self.sync_bodies_late(owner, now, |due| due.stuck)
    }

    fn sync_bodies_late(
        &self,
        owner: PeerId,
        now: std::time::Instant,
        at: impl Fn(SyncBodyDue) -> std::time::Instant,
    ) -> Vec<(PeerId, std::time::Instant, Vec<WorkTicket>)> {
        let mut late = self
            .pending
            .iter()
            .filter(|(_, request)| {
                request.kind == PendingKind::WorkBody
                    && request.owner.unwrap_or(request.peer) == owner
            })
            .filter_map(|(key, request)| {
                let sent = *self.sent.get(key)?;
                let due = self
                    .due
                    .get(key)
                    .copied()
                    .unwrap_or_else(|| SyncBodyDue::earliest(sent));
                (at(due) <= now).then(|| (request.peer, sent, request.work_tickets.clone()))
            })
            .collect::<Vec<_>>();
        late.sort_by_key(|(_, sent, _)| *sent);
        late
    }

    /// The bodies the open sync requests to `peer` still owe. Blocks asked whole are apart: they
    /// have a slot of their own, so one that hangs until its timeout holds no body of a sync back.
    pub(in crate::p2p::swarm) fn owed_sync_bodies(&self, peer: PeerId) -> usize {
        self.pending
            .values()
            .filter(|request| request.peer == peer && request.kind == PendingKind::WorkBody)
            .map(|request| request.work_tickets.len())
            .sum()
    }

    /// Whether `id` is already asked whole of some peer.
    pub(in crate::p2p::swarm) fn asks_whole(&self, id: &Hash384) -> bool {
        self.pending.values().any(|request| {
            request.kind == PendingKind::WantedWork
                && matches!(&request.expected_relay_response, ExpectedRelayResponse::Work(ids) if ids.contains(id))
        })
    }

    /// Whether an open request still asks for the body `ticket` names.
    pub(in crate::p2p::swarm) fn requests_ticket(&self, ticket: WorkTicket) -> bool {
        self.ticket_requests(ticket) > 0
    }

    /// How many open requests ask for the body `ticket` names.
    pub(in crate::p2p::swarm) fn ticket_requests(&self, ticket: WorkTicket) -> usize {
        self.pending
            .values()
            .filter(|request| request.work_tickets.contains(&ticket))
            .count()
    }

    /// The blocks the open sync requests to `peer` are still to bring.
    pub(in crate::p2p::swarm) fn owed_work(&self, peer: PeerId) -> Vec<Hash384> {
        self.pending
            .iter()
            .filter(|(key, request)| request.peer == peer && key.lane == ProtocolLane::Sync)
            .flat_map(|(_, request)| match &request.expected_relay_response {
                ExpectedRelayResponse::Work(ids) => ids.clone(),
                ExpectedRelayResponse::WorkTransactions(partials) => {
                    partials.iter().map(PartialWork::block_id).collect()
                }
                _ => Vec::new(),
            })
            .collect()
    }

    pub(in crate::p2p::swarm) fn remove(
        &mut self,
        lane: ProtocolLane,
        id: OutboundRequestId,
    ) -> Option<PendingRequest> {
        let key = TrackedRequestId { lane, id };
        let request = self.pending.remove(&key)?;
        self.sent.remove(&key);
        self.downloads.remove(key);
        self.due.remove(&key);
        self.capacity
            .release(request.kind.capacity_class(lane), request.peer);
        self.live_bodies
            .release(request.peer, request.live_response_bytes);
        self.transaction_bodies
            .release(request.peer, request.transaction_response_bytes);
        Some(request)
    }

    pub(in crate::p2p::swarm) fn tracks(&self, lane: ProtocolLane, id: OutboundRequestId) -> bool {
        self.pending.contains_key(&TrackedRequestId { lane, id })
    }

    /// How long the open request `id` has been on its way, for the logs.
    pub(in crate::p2p::swarm) fn waited(
        &self,
        lane: ProtocolLane,
        id: OutboundRequestId,
    ) -> Option<std::time::Duration> {
        self.sent
            .get(&TrackedRequestId { lane, id })
            .map(std::time::Instant::elapsed)
    }

    /// Verifies the sender before consuming its response slot.
    pub(in crate::p2p::swarm) fn take_response(
        &mut self,
        lane: ProtocolLane,
        id: OutboundRequestId,
        peer: PeerId,
    ) -> Result<PendingRequest, ResponseLookupError> {
        let key = TrackedRequestId { lane, id };
        let request = self.pending.get(&key).ok_or(ResponseLookupError::Missing)?;
        if request.peer != peer {
            return Err(ResponseLookupError::WrongPeer);
        }
        let cancelled = self.downloads.cancelled(key);
        self.remove(lane, id)
            .filter(|_| !cancelled)
            .ok_or(ResponseLookupError::Missing)
    }

    /// Drops what `peer` still owes and returns it, so that bodies it served for another
    /// session's sync go back to that session.
    pub(in crate::p2p::swarm) fn remove_peer(&mut self, peer: PeerId) -> Vec<PendingRequest> {
        let keys = self
            .pending
            .iter()
            .filter_map(|(key, request)| (request.peer == peer).then_some(*key))
            .collect::<Vec<_>>();
        keys.into_iter()
            .filter_map(|key| self.remove(key.lane, key.id))
            .collect()
    }
}

pub(super) fn valid_transaction_ids(ids: &[Hash384]) -> bool {
    valid_content_ids(ids, MAX_TRANSACTION_FETCH_IDS)
}

pub(super) fn valid_content_ids(ids: &[Hash384], maximum: usize) -> bool {
    !ids.is_empty()
        && ids.len() <= maximum
        && ids
            .iter()
            .enumerate()
            .all(|(index, id)| !ids[..index].contains(id))
}
