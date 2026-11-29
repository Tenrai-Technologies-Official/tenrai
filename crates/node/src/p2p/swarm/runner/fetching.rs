use super::*;

pub(super) fn defer_transaction_fetch(state: &mut RunnerState, peer: PeerId, ids: Vec<Hash384>) {
    state.relay.fetch_deferred(
        &RelayFetch::Transactions { peer, ids },
        std::time::Instant::now(),
    );
    state
        .metrics
        .record_deferred(crate::p2p::metrics::MessageClass::Transactions);
}

/// Starts admitting fetched transactions while slots are free, oldest batch first; one batch
/// per peer at a time.
pub(in crate::p2p::swarm) fn admit_waiting_transactions(
    node: &NodeHost,
    state: &mut RunnerState,
    work: &WorkQueues,
) {
    while !state.waiting_transactions.is_empty() {
        let Ok(permit) = work.transactions.clone().try_acquire_owned() else {
            return;
        };
        let sessions = &state.sessions;
        let Some(batch) = state.waiting_transactions.take_next(|peer| {
            sessions
                .get(&peer)
                .is_some_and(PeerSession::can_start_transaction_admission)
        }) else {
            return;
        };
        let session_generation = state.sessions.get_mut(&batch.peer).and_then(|session| {
            session
                .start_transaction_admission()
                .then_some(session.generation())
        });
        let Some(session_generation) = session_generation else {
            defer_transaction_fetch(state, batch.peer, batch.requested);
            continue;
        };
        start_work(
            node.clone(),
            Work::LiveTransactions {
                peer: batch.peer,
                session_generation,
                expected_ids: batch.requested,
                transactions: batch.transactions,
            },
            permit,
            work.completions.clone(),
        );
    }
}

/// Holds one frame before a worker reads from storage or builds a response.
pub(in crate::p2p::swarm) fn reserve_response(
    state: &mut RunnerState,
    peer: PeerId,
) -> Option<ResponseReservation> {
    reserve_response_for_identity(state, peer, None)
}

/// Reserves a historical sync response against the authenticated node identity
/// as well as the connection and global budgets.
pub(in crate::p2p::swarm) fn reserve_sync_response(
    state: &mut RunnerState,
    peer: PeerId,
) -> Option<ResponseReservation> {
    let identity = state.sessions.get(&peer)?.node_identity()?;
    reserve_response_for_identity(state, peer, Some(identity))
}

fn reserve_response_for_identity(
    state: &mut RunnerState,
    peer: PeerId,
    sync_identity: Option<NodeIdentityId>,
) -> Option<ResponseReservation> {
    let now = std::time::Instant::now();
    let class = if sync_identity.is_some() {
        ResponseClass::HistoricalSync
    } else {
        ResponseClass::Relay
    };
    let generation = {
        let session = state.sessions.get_mut(&peer)?;
        if !session.reserve_response_at(now, MAX_FRAME_BYTES, class) {
            return None;
        }
        session.generation()
    };
    let mut reservation = ResponseReservation::new(MAX_FRAME_BYTES, generation);
    if let Some(identity) = sync_identity {
        reservation = reservation.for_sync_identity(identity);
    }
    if !reserve_response_bytes(state, reservation, now) {
        if let Some(released) = state.sessions.get_mut(&peer).and_then(|session| {
            session.release_response_at(
                reservation.session_generation(),
                now,
                reservation.bytes(),
                reservation.class(),
            )
        }) {
            debug_assert!(
                released,
                "response reservation must release from its peer budget"
            );
        }
        return None;
    }
    if let Some(identity) = reservation.sync_identity()
        && !state
            .sync_serve
            .reserve_at(identity, now, reservation.bytes())
    {
        let released = release_response_bytes(state, reservation, now);
        debug_assert!(
            released,
            "response reservation must release from the global budget"
        );
        if let Some(released) = state.sessions.get_mut(&peer).and_then(|session| {
            session.release_response_at(
                reservation.session_generation(),
                now,
                reservation.bytes(),
                reservation.class(),
            )
        }) {
            debug_assert!(
                released,
                "response reservation must release from its peer budget"
            );
        }
        return None;
    }
    Some(reservation)
}

fn reserve_response_bytes(
    state: &mut RunnerState,
    reservation: ResponseReservation,
    now: std::time::Instant,
) -> bool {
    if reservation.sync_identity().is_some() {
        state
            .sync_response_bytes
            .reserve_at(now, reservation.bytes())
    } else {
        state.response_bytes.reserve_at(now, reservation.bytes())
    }
}

fn release_response_bytes(
    state: &mut RunnerState,
    reservation: ResponseReservation,
    now: std::time::Instant,
) -> bool {
    if reservation.sync_identity().is_some() {
        state
            .sync_response_bytes
            .release_at(now, reservation.bytes())
    } else {
        state.response_bytes.release_at(now, reservation.bytes())
    }
}

fn settle_response_bytes(
    state: &mut RunnerState,
    reservation: ResponseReservation,
    now: std::time::Instant,
    bytes: usize,
) -> bool {
    if reservation.sync_identity().is_some() {
        state
            .sync_response_bytes
            .settle_at(now, reservation.bytes(), bytes)
    } else {
        state
            .response_bytes
            .settle_at(now, reservation.bytes(), bytes)
    }
}

pub(super) fn release_response_reservation(
    state: &mut RunnerState,
    peer: PeerId,
    reservation: ResponseReservation,
) -> bool {
    let now = std::time::Instant::now();
    if let Some(identity) = reservation.sync_identity() {
        let released = state
            .sync_serve
            .release_at(identity, now, reservation.bytes());
        debug_assert!(
            released,
            "response reservation must release from its sync identity budget"
        );
    }
    let released_peer = state.sessions.get_mut(&peer).and_then(|session| {
        session.release_response_at(
            reservation.session_generation(),
            now,
            reservation.bytes(),
            reservation.class(),
        )
    });
    if let Some(released) = released_peer {
        debug_assert!(
            released,
            "response reservation must release from its peer budget"
        );
    }
    let released = release_response_bytes(state, reservation, now);
    debug_assert!(
        released,
        "response reservation must release from the global budget"
    );
    released_peer == Some(true)
}

pub(super) fn send_reserved_response(
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    peer: PeerId,
    channel: ResponseRoute,
    reservation: ResponseReservation,
    response: PeerMessage,
) {
    let bytes = response.encode().len();
    if bytes > reservation.bytes() {
        let active = release_response_reservation(state, peer, reservation);
        debug!(
            peer = %peer,
            bytes,
            reserved = reservation.bytes(),
            "public swarm response exceeded its reservation"
        );
        if active {
            send_response(swarm, channel, PeerMessage::Reject(REJECT_UNAVAILABLE));
        }
        return;
    }
    let now = std::time::Instant::now();
    let Some(charged_peer) = state.sessions.get_mut(&peer).and_then(|session| {
        session.settle_response_at(
            reservation.session_generation(),
            now,
            reservation.bytes(),
            bytes,
            reservation.class(),
        )
    }) else {
        let _ = release_response_reservation(state, peer, reservation);
        return;
    };
    let charged_sync = reservation.sync_identity().is_none_or(|identity| {
        state
            .sync_serve
            .settle_at(identity, now, reservation.bytes(), bytes)
    });
    let charged_global = settle_response_bytes(state, reservation, now, bytes);
    if !charged_peer || !charged_sync || !charged_global {
        debug!(peer = %peer, bytes, "public swarm response reservation was lost");
        send_response(swarm, channel, PeerMessage::Reject(REJECT_BUSY));
        return;
    }
    send_response(swarm, channel, response);
}

pub(in crate::p2p::swarm) fn send_or_disconnect(
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    peer: PeerId,
    request: PeerMessage,
) {
    if let Err(error) = send_sync_request(swarm, state, peer, request) {
        debug!(peer = %peer, %error, "public swarm could not queue a sync request");
        disconnect_peer(swarm, state, peer);
    }
}

/// Right after the handshake the request slots of a peer are often taken; the peer exchange
/// then waits for one instead of the next refresh minutes later, since a new node finds its
/// further peers this way.
pub(in crate::p2p::swarm) fn request_peer_list(
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    peer: PeerId,
) {
    let fits = PendingRequest::sync(peer, &PeerMessage::GetPeers).is_some_and(|pending| {
        state
            .requests
            .can_insert_request(ProtocolLane::Sync, &pending)
    });
    if !fits {
        if let Some(session) = state.sessions.get_mut(&peer) {
            session.defer_peer_exchange();
        }
        return;
    }
    if let Err(error) = send_sync_request(swarm, state, peer, PeerMessage::GetPeers) {
        debug!(peer = %peer, %error, "public swarm skipped optional peer exchange");
    }
}

pub(super) fn send_due_peer_exchanges(swarm: &mut Swarm<Behaviour>, state: &mut RunnerState) {
    let due = state
        .sessions
        .iter_mut()
        .filter_map(|(peer, session)| session.take_due_peer_exchange().then_some(*peer))
        .collect::<Vec<_>>();
    for peer in due {
        request_peer_list(swarm, state, peer);
    }
}

pub(super) fn refresh_peer_exchange(swarm: &mut Swarm<Behaviour>, state: &mut RunnerState) {
    let peers = state
        .sessions
        .iter_mut()
        .filter_map(|(peer, session)| session.request_peer_exchange().then_some(*peer))
        .collect::<Vec<_>>();
    for peer in peers {
        request_peer_list(swarm, state, peer);
    }
}

pub(in crate::p2p::swarm) fn request_alternate_sync(
    node: &NodeHost,
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
) {
    request_preferred_range(node, swarm, state);
    refresh_sync_status(node, swarm, state);
}

/// A stalled local head may ask for a bounded certificate probe. Status claims alone neither
/// stop the node nor authorize a handoff; finality must first be verified on its trusted path.
pub(super) fn note_history_gap(node: &NodeHost, state: &mut RunnerState) {
    let Ok(head) = node.try_head() else {
        return;
    };
    let now = Instant::now();
    let ahead_of_us = |session: &PeerSession| {
        session.is_authenticated()
            && session
                .remote_history_capability()
                .is_some_and(|(height, _, _)| height > head.height())
    };
    if !state.sessions.values().any(ahead_of_us) {
        state.history_gap_since = None;
        return;
    }
    let since = match state.history_gap_since {
        Some((known, since)) if known == head => since,
        _ => {
            state.history_gap_since = Some((head, now));
            now
        }
    };
    if now.duration_since(since) < HISTORY_GAP_HOLD {
        return;
    }
    if state
        .history_gap_warned
        .is_none_or(|warned| now.duration_since(warned) >= HISTORY_GAP_WARNING)
    {
        state.history_gap_warned = Some(now);
        warn!(
            height = head.height(),
            "finalized progress stalled while peers advertise newer cuts; checking certified recovery proof"
        );
    }
    super::bridges::request_recovery_probe(state);
    let peers = state
        .sessions
        .iter()
        .filter(|(_, session)| ahead_of_us(session))
        .map(|(peer, _)| *peer)
        .collect::<Vec<_>>();
    for peer in peers {
        emit_history_recovery(node, state, peer, true);
    }
}

/// A configured or persisted source may request a verified recovery handoff.
pub(in crate::p2p::swarm) fn maybe_emit_history_recovery_after_empty_range(
    node: &NodeHost,
    state: &mut RunnerState,
    _peer: PeerId,
) {
    super::bridges::request_recovery_probe(state);
    note_history_gap(node, state);
}

fn emit_history_recovery(node: &NodeHost, state: &RunnerState, peer: PeerId, gap_held: bool) {
    if !node.has_history_recovery_subscriber() {
        return;
    }
    let Ok(status) = node.storage_status() else {
        return;
    };
    if !status.permits_automatic_history_recovery() {
        return;
    }
    let Ok(head) = node.try_head() else {
        return;
    };
    let now = Instant::now();
    let Some(session) = state.sessions.get(&peer) else {
        return;
    };
    let remote_height = session
        .remote_history_capability()
        .map(|(height, _, _)| height);
    let evidence = HandoffEvidence {
        recovery_source: state.discovery.is_initial_snapshot_recovery_source(peer)
            || state.discovery.live_source_rank(peer).is_some()
            || state
                .discovery
                .is_directory_recovery_source(peer, session.node_identity()),
        authenticated: session.is_authenticated(),
        gap_held,
        remote_height,
        local_height: head.height(),
        verified_height: node.verified_sync_height(),
        verified_local_backlog: state.has_local_sync_backlog(),
    };
    if !evidence.qualifies() {
        return;
    }
    let Some(first_unserved_height) = head.height().checked_add(1) else {
        return;
    };
    let _ = node.notify_history_recovery_at(
        HistoryRecoveryNotice {
            local_head: head,
            local_history_floor: status.body_history_floor,
            first_unserved_height,
        },
        now,
    );
}

pub(super) struct HandoffEvidence {
    pub(super) recovery_source: bool,
    pub(super) authenticated: bool,
    /// The exact local finalized head did not advance for the complete recovery hold.
    pub(super) gap_held: bool,
    pub(super) remote_height: Option<u64>,
    pub(super) local_height: u64,
    pub(super) verified_height: Option<u64>,
    pub(super) verified_local_backlog: bool,
}

impl HandoffEvidence {
    pub(super) fn qualifies(&self) -> bool {
        self.gap_held
            && self.recovery_source
            && self.authenticated
            && self
                .verified_height
                .is_some_and(|height| height > self.local_height)
            && self
                .remote_height
                .is_some_and(|height| height > self.local_height)
            && !self.verified_local_backlog
    }
}
