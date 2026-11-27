use super::*;

/// Selects one eligible source for the next certified range. The rank is a local
/// scheduling preference only; every range and body remains independently verified.
pub(in crate::p2p::swarm) fn request_preferred_range(
    node: &NodeHost,
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
) {
    if let Some(active) = state.active_sync_peer {
        if state
            .sessions
            .get(&active)
            .is_some_and(PeerSession::sync_active)
        {
            return;
        }
        state.active_sync_peer = None;
    }
    let Ok(head) = node.try_head() else {
        state.stall.note_head_busy();
        return;
    };
    let local = node.storage_capability().mode;
    let mut candidates = state
        .sessions
        .iter()
        .filter_map(|(peer, session)| {
            (!session.deferred(Deferred::Range)
                && !state.silence.is_silent(peer)
                && state.requests.can_insert(ProtocolLane::Sync, *peer))
            .then(|| {
                session
                    .source_preference_at(head.height(), local)
                    .map(|rank| (sync_source_rank(state, *peer, rank), *peer))
            })
            .flatten()
        })
        .collect::<Vec<_>>();
    candidates.sort_unstable();
    for (_, peer) in candidates {
        let next = match state.sessions.get_mut(&peer) {
            Some(session) => session.request_sync_at_head(head, std::time::Instant::now()),
            None => continue,
        };
        match next {
            Ok(Some(next)) => {
                if let PeerMessage::GetCuts { from_height, .. } = &next {
                    debug!(peer = %peer, from_height, "public swarm asks for a cut range");
                    state.stall.note_step("cut range asked", *from_height);
                }
                state.active_sync_peer = Some(peer);
                send_or_disconnect(swarm, state, peer, next);
                refresh_catching_up_status(node, swarm, state);
                return;
            }
            Ok(None) => {}
            Err(error) => {
                handle_sync_fault(swarm, state, peer, error, "selecting sync source");
                return;
            }
        }
    }
    refresh_catching_up_status(node, swarm, state);
}

/// A peer that does not speak ping, as the download clients. Streams negotiate lazily here, so
/// its refusal reaches the ping as an error of the stream.
pub(super) fn speaks_no_ping(failure: &libp2p::ping::Failure) -> bool {
    match failure {
        libp2p::ping::Failure::Unsupported => true,
        libp2p::ping::Failure::Other { error } => error
            .downcast_ref::<io::Error>()
            .and_then(io::Error::get_ref)
            .is_some_and(|cause| cause.is::<libp2p::core::upgrade::NegotiationError>()),
        libp2p::ping::Failure::Timeout => false,
    }
}

/// Anything that came from `peer` shows it is there.
pub(in crate::p2p::swarm) fn note_heard(state: &mut RunnerState, peer: PeerId) {
    if state.silence.heard(peer, std::time::Instant::now()) {
        debug!(peer = %peer, "public swarm peer answers again");
    }
}

/// Peers whose open requests went unanswered too long are taken for gone until they are heard
/// again: other peers get the relay fetches and the next sync range, and the blocks they still
/// owe are asked of other holders.
pub(super) fn note_silent_peers(state: &mut RunnerState) {
    let now = std::time::Instant::now();
    let peers = state.sessions.keys().copied().collect::<Vec<_>>();
    for peer in peers {
        if !state
            .silence
            .turns_silent(peer, state.requests.oldest_unanswered(peer), now)
        {
            continue;
        }
        let mut owed = state.requests.owed_work(peer);
        owed.extend(state.partial_work.release_peer(peer));
        let sync_source = state.active_sync_peer == Some(peer);
        debug!(
            peer = %peer,
            blocks = owed.len(),
            sync_source,
            "public swarm peer answers nothing, other peers take its requests"
        );
        if !owed.is_empty() {
            state
                .relay
                .fetch_failed(&RelayFetch::Work { peer, ids: owed }, now);
        }
        if sync_source {
            state.active_sync_peer = None;
        }
    }
}

/// Among sources that serve alike, the one this node reaches fastest goes first: a far peer
/// carries less per second over a lossy link, and one cut height more is soon made up. Where a
/// source's history begins does not matter once it holds what comes next.
pub(super) fn sync_source_rank(
    state: &RunnerState,
    peer: PeerId,
    session_rank: (u8, u8, u8, Reverse<u64>),
) -> (u8, u8, u8, u8, u8, Duration, Reverse<u64>) {
    let (bridges_head, catching_up, kind, height) = session_rank;
    let round_trip = state
        .sessions
        .get(&peer)
        .and_then(PeerSession::round_trip)
        .unwrap_or(Duration::MAX);
    (
        u8::from(state.preferred_sync_peer != Some(peer)),
        bridges_head,
        catching_up,
        automatic_sync_source_rank(state, peer),
        kind,
        round_trip,
        height,
    )
}

fn automatic_sync_source_rank(state: &RunnerState, peer: PeerId) -> u8 {
    let configured_rank = if state.seed_peers.contains(&peer) {
        1
    } else {
        2
    };
    merge_sync_source_rank(configured_rank, state.discovery.live_source_rank(peer))
}

pub(super) fn merge_sync_source_rank(configured_rank: u8, live_rank: Option<u8>) -> u8 {
    live_rank.map_or(configured_rank, |rank| rank.min(configured_rank))
}

pub(super) fn publish_peers(node: &NodeHost, state: &RunnerState) {
    let peers = state
        .sessions
        .iter()
        .map(|(peer, session)| {
            let link = session.link();
            let history = session
                .is_authenticated()
                .then(|| session.remote_history_capability())
                .flatten();
            crate::p2p::network_status::PeerStatus {
                peer_id: peer.to_string(),
                address: link.map(|link| link.address.clone()),
                outbound: link.map(|link| link.outbound),
                authenticated: session.is_authenticated(),
                finalized_height: history.map(|(height, _, _)| height),
                advertised_history_floor: history.map(|(_, floor, _)| floor),
                connected_at: link.map(|link| link.since),
            }
        })
        .collect();
    node.publish_network_status(crate::p2p::network_status::NetworkStatus {
        swarm_running: true,
        peers,
    });
}

pub(super) fn sample_pressure(node: &NodeHost, state: &RunnerState, work: &WorkQueues) {
    let mut pending_cuts = 0;
    let mut queued_work = 0;
    let mut inflight_work = 0;
    for session in state.sessions.values() {
        let (cuts, queued, inflight) = session.queue_depth();
        pending_cuts += cuts;
        queued_work += queued;
        inflight_work += inflight;
    }
    queued_work += state.live_work.len() as u64;
    node.metrics().record_pressure(PressureSample {
        sessions: state.sessions.len() as u64,
        pending_sync: state.requests.pending_on(ProtocolLane::Sync),
        pending_relay: state.requests.pending_on(ProtocolLane::Relay),
        pending_cuts,
        queued_work,
        inflight_work,
        validation_active: (MAX_BLOCKING_SYNC_VALIDATION_WORK
            - work.sync_validation.available_permits()) as u64,
        validation_capacity: MAX_BLOCKING_SYNC_VALIDATION_WORK as u64,
        serve_active: (work.history_serve_capacity - work.history_serve.available_permits()) as u64,
        serve_capacity: work.history_serve_capacity as u64,
        peak_pending_cuts: 0,
        peak_queued_work: 0,
    });
}

pub(in crate::p2p::swarm) fn refresh_status_for(
    node: &NodeHost,
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    peer: PeerId,
) {
    let hello = match local_hello(node, state) {
        Ok(PeerMessage::Hello(hello)) => hello,
        Ok(_) => return,
        // The local status is locked while a cut installs; ask once it is free again.
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
            defer_status_refresh(state, peer);
            return;
        }
        Err(_) => return,
    };
    let Some(session) = state.sessions.get(&peer) else {
        return;
    };
    let ready = session.ready_for_status_refresh();
    let history_gap = ready && session.history_gap_at(hello.height);
    if history_gap {
        request_alternate_sync(node, swarm, state);
        return;
    }
    if !ready || !state.requests.can_insert(ProtocolLane::Sync, peer) {
        defer_status_refresh(state, peer);
        return;
    }
    send_or_disconnect(swarm, state, peer, PeerMessage::Hello(hello));
}

pub(super) fn defer_status_refresh(state: &mut RunnerState, peer: PeerId) {
    if let Some(session) = state.sessions.get_mut(&peer) {
        session.defer_status_refresh();
    }
    mark!(state, Some(peer), "StatusRefreshDeferred");
}

pub(super) fn send_due_status_refreshes(
    node: &NodeHost,
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
) {
    let now = Instant::now();
    let due = state
        .sessions
        .iter_mut()
        .filter_map(|(peer, session)| session.take_due_status_refresh_at(now).then_some(*peer))
        .collect::<Vec<_>>();
    for peer in due {
        refresh_status_for(node, swarm, state, peer);
    }
}

/// Where this node's transaction relay stands: what waits to be announced or fetched, what full
/// queues pushed out, and announcements that waited for the locked chain state or were lost.
pub(super) fn report_transaction_relay(state: &RunnerState) {
    let backlog = state.relay.transaction_backlog();
    let deferred = state.deferred_inventory.counts();
    debug!(
        to_announce = backlog.to_announce,
        announce_evicted = backlog.announce_evicted,
        to_fetch = backlog.to_fetch,
        fetch_evicted = backlog.fetch_evicted,
        waiting_admission = state.waiting_transactions.len(),
        inventory_waiting = deferred.waiting,
        inventory_deferred = deferred.deferred,
        inventory_overflowed = deferred.overflowed,
        inventory_expired = deferred.expired,
        scans = backlog.scan.scans,
        scan_found = backlog.scan.found,
        scan_no_provider = backlog.scan.no_provider,
        scan_deferred = backlog.scan.deferred,
        scan_unavailable = backlog.scan.unavailable,
        "public swarm transaction relay"
    );
    for (peer, session) in &state.sessions {
        let (pending, all_pending) = state.requests.pending_transaction_fetches(*peer);
        debug!(
            peer = %peer,
            pending,
            all_pending,
            waiting = state.waiting_transactions.for_peer(*peer),
            admitting = session.transaction_admissions(),
            silent = state.silence.is_silent(peer),
            "public swarm transaction fetch slots"
        );
    }
}

/// Names every peer this node is behind and what its sync is waiting on.
pub(super) fn report_stalls(node: &NodeHost, state: &RunnerState) {
    let local = match node.try_head() {
        Ok(local) => local,
        Err(error) => {
            debug!(%error, "public swarm could not read its head for sync diagnostics");
            return;
        }
    };
    for (peer, session) in &state.sessions {
        if !session.is_authenticated() {
            continue;
        }
        if session
            .remote_height()
            .is_none_or(|ahead| ahead <= local.height())
        {
            continue;
        }
        debug!(peer = %peer, local = local.height(), state = %session.stall(),
            control_slot = state.requests.can_insert(ProtocolLane::Sync, *peer),
            silent = state.silence.is_silent(peer), active = state.active_sync_peer == Some(*peer),
            "public swarm sync is behind");
    }
}

fn status_refresh_peers(
    state: &RunnerState,
    local_height: u64,
    local: crate::StorageMode,
) -> Vec<PeerId> {
    let sessions = &state.sessions;
    let requests = &state.requests;
    let mut peers = sessions
        .iter()
        .filter_map(|(peer, session)| {
            (session.ready_for_status_refresh_at(local_height)
                && requests.can_insert(ProtocolLane::Sync, *peer))
            .then(|| {
                session
                    .source_preference_at(local_height, local)
                    .map(|rank| (sync_source_rank(state, *peer, rank), *peer))
            })
            .flatten()
        })
        .collect::<Vec<_>>();
    peers.sort_unstable();
    peers.into_iter().map(|(_, peer)| peer).collect()
}

pub(super) fn refresh_sync_status(
    node: &NodeHost,
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
) {
    let hello = match local_hello(node, state) {
        Ok(PeerMessage::Hello(hello)) => hello,
        Ok(_) => return,
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
            // A cut install can coincide with every periodic status tick. Keep a
            // wakeup for the relay dispatcher so it retries a fresh history floor.
            for session in state.sessions.values_mut() {
                if session.ready_for_status_refresh() {
                    session.defer_status_refresh();
                }
            }
            debug!("public swarm deferred anti-entropy while local state is busy");
            return;
        }
        Err(error) => {
            warn!(%error, "public swarm could not read the local tip for anti-entropy");
            return;
        }
    };
    state.catching_up_advertised = hello.catching_up;
    for peer in status_refresh_peers(state, hello.height, node.storage_capability().mode) {
        mark!(state, Some(peer), "AntiEntropy", peer_state(state, peer));
        if let Err(error) = send_sync_request(swarm, state, peer, PeerMessage::Hello(hello)) {
            debug!(peer = %peer, %error, "public swarm skipped an anti-entropy status refresh");
        }
    }
}

fn refresh_catching_up_status(
    node: &NodeHost,
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
) {
    let status = match node.try_sync_status() {
        Ok(status) => status,
        Err(_) => return,
    };
    let catching_up = state.advertises_catching_up_at(node, status.head.height());
    if catching_up == state.catching_up_advertised {
        return;
    }
    state.catching_up_advertised = catching_up;
    let hello = hello_at(node, status, catching_up);
    for peer in status_refresh_peers(state, hello.height, node.storage_capability().mode) {
        send_or_disconnect(swarm, state, peer, PeerMessage::Hello(hello));
    }
}

/// Retries the first status exchange after a local read yielded or the peer was busy. It runs
/// with the relay dispatch: a read that yielded is tried again within that interval, and a busy
/// peer is asked again once its doubling wait has passed.
pub(super) fn refresh_initial_status(
    node: &NodeHost,
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
) {
    let now = std::time::Instant::now();
    // The dialer sends the first status, as on a new connection.
    // Snapshot clients use the bootstrap protocol.
    let peers = state
        .sessions
        .iter()
        .filter_map(|(peer, session)| {
            (session.is_outbound()
                && session.initial_status_due_at(now)
                && state.requests.can_insert(ProtocolLane::Sync, *peer))
            .then_some(*peer)
        })
        .collect::<Vec<_>>();
    if peers.is_empty() {
        return;
    }
    let hello = match local_hello(node, state) {
        Ok(PeerMessage::Hello(hello)) => hello,
        Ok(_) => return,
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => return,
        Err(error) => {
            debug!(%error, "public swarm deferred an initial status handshake");
            return;
        }
    };
    for peer in peers {
        mark!(
            state,
            Some(peer),
            "InitialStatusRetry",
            peer_state(state, peer)
        );
        if let Err(error) = send_sync_request(swarm, state, peer, PeerMessage::Hello(hello)) {
            debug!(peer = %peer, %error, "public swarm skipped an initial status retry");
        }
    }
}

pub(in crate::p2p::swarm) fn relay_request_failed(
    state: &mut RunnerState,
    pending: PendingRequest,
    timed_out: bool,
) {
    dispatch::relay_request_failed(state, pending, timed_out);
}

pub(in crate::p2p::swarm) fn relay_expected_failed(
    relay: &mut RelayState,
    peer: PeerId,
    expected: super::super::request_tracker::ExpectedRelayResponse,
) {
    dispatch::relay_expected_failed(relay, peer, expected);
}
