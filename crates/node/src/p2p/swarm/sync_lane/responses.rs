use super::*;

pub(super) fn handle_sync_response(
    node: &NodeHost,
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    work: &WorkQueues,
    peer: PeerId,
    request_id: OutboundRequestId,
    response: PeerMessage,
) {
    let waited = state.requests.waited(ProtocolLane::Sync, request_id);
    let pending = match state
        .requests
        .take_response(ProtocolLane::Sync, request_id, peer)
    {
        Ok(pending) => pending,
        Err(ResponseLookupError::Missing) => {
            // The request can expire before its reply arrives.
            mark!(state, Some(peer), "SyncResponseDropped", String::new());
            debug!(peer = %peer, "public swarm dropped a sync response it no longer tracks");
            return;
        }
        Err(ResponseLookupError::WrongPeer) => {
            protocol_violation(
                swarm,
                state,
                peer,
                invalid_data("sync response peer did not match its request"),
            );
            return;
        }
    };
    if pending.kind == PendingKind::AheadProbe {
        ahead_probe_answered(node, swarm, state, work, peer, request_id, response);
        return;
    }
    let shared = pending.owner.is_some_and(|owner| owner != peer);
    if pending.kind == PendingKind::WantedWork {
        note_body_delivery(state, peer, Some(&response));
        wanted_work_response(swarm, state, peer, &pending, response, waited);
        return;
    }
    if pending.kind == PendingKind::WorkBody {
        note_body_delivery(state, peer, Some(&response));
        if let Some(waited) = waited {
            debug!(
                peer = %peer,
                shared,
                bodies = pending.work_tickets.len(),
                answered = matches!(response, PeerMessage::Work(_)),
                millis = waited.as_millis(),
                "public swarm got a sync body answer"
            );
        }
    }
    if shared {
        shared_work_response(node, swarm, state, work, peer, pending, response);
        return;
    }
    let local_head = if pending.kind == PendingKind::Hello {
        match node.try_head() {
            Ok(head) => Some(head),
            Err(HostError::Busy) => {
                if let Some(session) = state.sessions.get_mut(&peer) {
                    session.back_off_status_refresh_at(std::time::Instant::now());
                }
                debug!(peer = %peer, "public swarm retries a status response after local state is no longer busy");
                return;
            }
            Err(error) => {
                debug!(peer = %peer, %error, "public swarm deferred a status response while local state is busy");
                return;
            }
        }
    } else {
        None
    };
    let Some(session) = state.sessions.get_mut(&peer) else {
        return;
    };
    if !session.node_authenticated() {
        protocol_violation(
            swarm,
            state,
            peer,
            invalid_data("peer sent a sync response before node authentication"),
        );
        return;
    }
    let node_identity = session.node_identity();
    let is_status_handshake = pending.kind == PendingKind::Hello;
    let awaiting_cuts = session.awaiting_cuts();
    let mut empty_advertised_range = false;
    let mut history_gap = false;
    let mut acknowledged_head = None;
    let result = match (pending.kind, response) {
        (PendingKind::Hello, PeerMessage::Hello(remote)) => {
            let accepted = match peer_rules(node, remote) {
                Ok(()) => session.accept_hello_at_head(
                    local_head.expect("status responses capture a local finalized head"),
                    remote,
                ),
                Err(error) => Err(error.into()),
            };
            match accepted {
                Ok(accepted_history_gap) => {
                    history_gap = accepted_history_gap;
                    acknowledged_head = Some((remote.height, remote.tip));
                    Ok(())
                }
                Err(error) => Err(error),
            }
        }
        (PendingKind::Cuts, PeerMessage::Cuts { cuts }) => {
            if !awaiting_cuts {
                mark!(state, Some(peer), "StaleCuts", String::new());
                return;
            }
            mark!(
                state,
                Some(peer),
                "CutsReceived",
                format!("n={}", cuts.len())
            );
            let first = cuts.first().map(|cut| cut.candidate.commitment().height());
            debug!(peer = %peer, cuts = cuts.len(), first = ?first, "public swarm got a cut range");
            if let Some(first) = first {
                state.stall.note_step("cut range received", first);
            }
            match session.accept_cut_range(cuts).and_then(|acceptance| {
                if acceptance == CutRangeAcceptance::Empty {
                    let head = node
                        .try_head()
                        .map_err(super::super::session::SyncFault::local)?;
                    session.settle_empty_cut_range(head)
                } else {
                    Ok(acceptance)
                }
            }) {
                Ok(CutRangeAcceptance::Accepted) => Ok(()),
                Ok(CutRangeAcceptance::EmptyAhead) => {
                    empty_advertised_range = true;
                    Ok(())
                }
                Ok(CutRangeAcceptance::Empty) => unreachable!("empty ranges are settled above"),
                Err(error) => Err(error),
            }
        }
        (PendingKind::WorkBody, PeerMessage::Work(items)) => {
            if pending.work_tickets.is_empty() || items.len() > pending.work_tickets.len() {
                protocol_violation(
                    swarm,
                    state,
                    peer,
                    invalid_data("work response did not answer the request"),
                );
                return;
            }
            // A partial answer cannot safely share this session's queued bodies with
            // another peer. Restart the certified range at the local head instead.
            mark!(
                state,
                Some(peer),
                "WorkResponse",
                format!(
                    "got={} want={} {}",
                    items.len(),
                    pending.work_tickets.len(),
                    session.stall()
                )
            );
            let mut expected = pending.work_tickets.iter();
            let mut accepted = 0_usize;
            let mut answered = Vec::with_capacity(items.len());
            for received in items {
                let id = received.header.block_id();
                let Some(ticket) = expected.find(|ticket| ticket.expected_id == id) else {
                    protocol_violation(
                        swarm,
                        state,
                        peer,
                        invalid_data("work response named work that was not requested"),
                    );
                    return;
                };
                answered.push(*ticket);
                match session.accept_work_for(*ticket, received) {
                    Ok(WorkResponse::Accepted) => accepted += 1,
                    Ok(WorkResponse::Stale) => {}
                    Err(error) => {
                        protocol_violation(swarm, state, peer, error);
                        return;
                    }
                }
            }
            let requests = state.request_stats.peer(peer);
            requests.bodies_taken += accepted as u64;
            requests.bodies_stale += (answered.len() - accepted) as u64;
            let partial = answered.len() < pending.work_tickets.len();
            if !partial {
                session.body_request_answered();
            }
            if partial {
                if let Err(error) = session.abandon_pending_sync() {
                    protocol_violation(swarm, state, peer, error);
                    return;
                }
                session.back_off_range_retry();
                mark!(
                    state,
                    Some(peer),
                    "WorkPartial",
                    format!("abandoned={}", pending.work_tickets.len())
                );
                request_alternate_sync(node, swarm, state);
                return;
            }
            if accepted == 0 {
                return;
            }
            // The completion path and the dispatch after this event pick up the rest.
            start_sync_validation(node, swarm, state, work, peer);
            return;
        }
        (PendingKind::PeerList, PeerMessage::Peers(advertisements)) => {
            if !session.is_authenticated() {
                protocol_violation(
                    swarm,
                    state,
                    peer,
                    invalid_data("unauthenticated peer list response"),
                );
                return;
            }
            state.discovery.observe_referrals(peer, advertisements);
            return;
        }
        (_, PeerMessage::Reject(code)) => {
            // Retry a busy response after a short delay.
            if code != REJECT_BUSY {
                debug!(peer = %peer, code, request = ?pending.kind, "peer rejected a public swarm sync request");
            }
            if refusal_of(code) == Refused::Incompatible {
                disconnect_peer(swarm, state, peer);
                request_alternate_sync(node, swarm, state);
                return;
            }
            if pending.kind == PendingKind::Hello {
                if refusal_of(code) == Refused::Transient {
                    // Retry promptly so new cuts need not wait for anti-entropy.
                    session.back_off_status_refresh_at(std::time::Instant::now());
                    mark!(state, Some(peer), "StatusDeferred", format!("code={code}"));
                    return;
                }
                disconnect_peer(swarm, state, peer);
                request_alternate_sync(node, swarm, state);
                return;
            }
            if pending.kind == PendingKind::WorkBody && code == REJECT_BUSY {
                // The same request goes out again once the peer has room for it.
                let waiting = state.requests.pending_work_sync(peer);
                session.requeue_work_requests(&unrequested(&state.requests, &pending.work_tickets));
                session.back_off_body_requests_at(waiting, std::time::Instant::now());
                session.note_body_refusal();
                mark!(
                    state,
                    Some(peer),
                    "WorkBusy",
                    format!(
                        "code={code} requeued={} waiting={waiting}",
                        pending.work_tickets.len()
                    )
                );
                return;
            }
            if pending.kind == PendingKind::WorkBody {
                // Restart at the local finalized head so another authenticated source can
                // supply a self-consistent pipeline.
                if let Err(error) = session.abandon_pending_sync() {
                    protocol_violation(swarm, state, peer, error);
                    return;
                }
                session.back_off_range_retry();
                mark!(
                    state,
                    Some(peer),
                    if code == REJECT_BUSY {
                        "WorkBusy"
                    } else if code == REJECT_UNAVAILABLE {
                        "WorkUnavailable"
                    } else {
                        "WorkRejected"
                    },
                    format!("code={code} abandoned={}", pending.work_tickets.len())
                );
                request_alternate_sync(node, swarm, state);
                return;
            }
            if pending.kind == PendingKind::Cuts {
                session.release_cut_request();
                session.back_off_range_retry();
                debug!(peer = %peer, code, "public swarm cut range was refused");
                mark!(
                    state,
                    Some(peer),
                    if code == REJECT_BUSY {
                        "RangeBusy"
                    } else if code == REJECT_UNAVAILABLE {
                        "RangeUnavailable"
                    } else {
                        "RangeRejected"
                    },
                    format!("code={code}")
                );
                request_alternate_sync(node, swarm, state);
                return;
            }
            // A session without pending requests needs an explicit wakeup.
            match pending.kind {
                PendingKind::WorkBody => {
                    session.requeue_work_requests(&unrequested(
                        &state.requests,
                        &pending.work_tickets,
                    ));
                }
                PendingKind::Cuts => session.release_cut_request(),
                _ => {}
            }
            // Asking again here would spin on the budget that refused us.
            session.defer(if pending.kind == PendingKind::Cuts {
                Deferred::Range
            } else {
                Deferred::Bodies
            });
            mark!(
                state,
                Some(peer),
                "Rejected",
                format!("{:?} code={code}", pending.kind)
            );
            return;
        }
        _ => {
            protocol_violation(
                swarm,
                state,
                peer,
                invalid_data("sync response did not match its request"),
            );
            return;
        }
    };
    if let Err(error) = result {
        handle_sync_fault(swarm, state, peer, error, "handling a sync response");
        return;
    }
    let request_peers = is_status_handshake && session.request_peer_exchange();
    let greet = is_status_handshake && session.request_greeting();
    let remote_history = is_status_handshake
        .then(|| session.remote_history_capability())
        .flatten();
    if is_status_handshake {
        let Some(node_identity) = node_identity else {
            protocol_violation(
                swarm,
                state,
                peer,
                invalid_data("peer completed node authentication without an identity"),
            );
            return;
        };
        state.discovery.authenticate(peer, node_identity);
        if let Some((height, cut_id)) = acknowledged_head
            && let Ok(chain) = node.chain_store()
        {
            // Responses carry the same authenticated durable head as inbound Hello requests.
            crate::p2p::bootstrap_server::acknowledge_transfer(
                chain,
                node_identity,
                height,
                cut_id,
            );
        }
        if let Some((height, history_floor, storage)) = remote_history {
            state.discovery.observe_history_capability(
                peer,
                node_identity,
                height,
                history_floor,
                storage,
            );
        }
    }
    // The central selector chooses the first range source after every successful status
    // handshake. Peer exchange remains best-effort and cannot bypass source priority.
    if is_status_handshake {
        request_preferred_range(node, swarm, state);
    }
    if history_gap {
        mark!(state, Some(peer), "HistoryGap", String::new());
        request_alternate_sync(node, swarm, state);
    }
    if request_peers {
        request_peer_list(swarm, state, peer);
    }
    if greet {
        state.relay.greet_later(peer);
    }
    if empty_advertised_range {
        mark!(state, Some(peer), "EmptyCutRange", String::new());
        maybe_emit_history_recovery_after_empty_range(node, state, peer);
        request_alternate_sync(node, swarm, state);
    }
}

/// Hands the next buffered body of `peer`'s sync to a validation worker.
fn start_sync_validation(
    node: &NodeHost,
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    work: &WorkQueues,
    peer: PeerId,
) {
    let Some(session) = state.sessions.get_mut(&peer) else {
        return;
    };
    let pending_work = match session.take_ready_work_validation() {
        Ok(Some(pending_work)) => pending_work,
        Ok(None) => return,
        Err(error) => {
            protocol_violation(swarm, state, peer, error);
            return;
        }
    };
    let Ok(permit) = work.sync_validation.clone().try_acquire_owned() else {
        node.metrics().record_deferred(MessageClass::WorkBody);
        if let Err(error) = session.defer_work_validation(pending_work) {
            protocol_violation(swarm, state, peer, error);
            return;
        }
        warn!(peer = %peer, "public swarm sync validation queue is saturated");
        return;
    };
    let session_generation = session.generation();
    start_work(
        node.clone(),
        Work::Sync {
            peer,
            session_generation,
            raw: Box::new(pending_work.raw),
            ticket: pending_work.ticket,
        },
        permit,
        work.completions.clone(),
    );
}

/// Bodies the owner's sync still needs go back to the front of its queue.
pub(in crate::p2p::swarm) fn requeue_shared_bodies(
    state: &mut RunnerState,
    owner: PeerId,
    tickets: &[WorkTicket],
) {
    let tickets = unrequested(&state.requests, tickets);
    if let Some(session) = state.sessions.get_mut(&owner) {
        session.requeue_work_requests(&tickets);
    }
}

/// The tickets no other open request asks for: a body asked of two peers stays awaited until
/// both gave up on it.
fn unrequested(requests: &RequestTracker, tickets: &[WorkTicket]) -> Vec<WorkTicket> {
    tickets
        .iter()
        .filter(|ticket| !requests.requests_ticket(**ticket))
        .copied()
        .collect()
}

/// Bodies a peer served for another session's sync. Each must be the certified block the ticket
/// names, header and contents, so one that is not counts against this peer and never against
/// the owner; whatever it leaves out goes back to the owner's queue for any peer to take.
fn shared_work_response(
    node: &NodeHost,
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    work: &WorkQueues,
    peer: PeerId,
    pending: PendingRequest,
    response: PeerMessage,
) {
    let Some(owner) = pending.owner else {
        return;
    };
    let now = std::time::Instant::now();
    let items = match response {
        PeerMessage::Work(items) if items.len() <= pending.work_tickets.len() => items,
        PeerMessage::Reject(code) => {
            requeue_shared_bodies(state, owner, &pending.work_tickets);
            if code != REJECT_BUSY {
                debug!(peer = %peer, code, "peer refused bodies of another sync");
            }
            back_off_shared_bodies(state, peer, now);
            return;
        }
        _ => {
            requeue_shared_bodies(state, owner, &pending.work_tickets);
            protocol_violation(
                swarm,
                state,
                peer,
                invalid_data("work response did not answer the request"),
            );
            return;
        }
    };
    let mut answered = Vec::with_capacity(items.len());
    let mut accepted = 0_usize;
    for received in items {
        let id = received.header.block_id();
        let certified = received.body.payload_root() == received.header.payload_root()
            && received.body.parents_root() == received.header.parents_root();
        let ticket = pending
            .work_tickets
            .iter()
            .find(|ticket| ticket.expected_id == id && !answered.contains(*ticket))
            .copied()
            .filter(|_| certified);
        let Some(ticket) = ticket else {
            requeue_shared_bodies(state, owner, &pending.work_tickets);
            protocol_violation(
                swarm,
                state,
                peer,
                invalid_data("work response is not the requested certified block"),
            );
            return;
        };
        answered.push(ticket);
        let Some(session) = state.sessions.get_mut(&owner) else {
            return;
        };
        match session.accept_work_for(ticket, received) {
            Ok(WorkResponse::Accepted) => accepted += 1,
            Ok(WorkResponse::Stale) => {}
            Err(error) => {
                requeue_shared_bodies(state, owner, &pending.work_tickets);
                protocol_violation(swarm, state, peer, error);
                return;
            }
        }
    }
    let requests = state.request_stats.peer(peer);
    requests.bodies_taken += accepted as u64;
    requests.bodies_stale += (answered.len() - accepted) as u64;
    let unanswered = pending
        .work_tickets
        .iter()
        .filter(|ticket| !answered.contains(ticket))
        .copied()
        .collect::<Vec<_>>();
    if unanswered.is_empty() {
        if let Some(session) = state.sessions.get_mut(&peer) {
            session.body_request_answered();
        }
    } else {
        requeue_shared_bodies(state, owner, &unanswered);
        back_off_shared_bodies(state, peer, now);
    }
    if accepted > 0 {
        start_sync_validation(node, swarm, state, work, owner);
    }
}

/// Blocks the local finality waits for, asked whole, join the live work as blocks relayed whole
/// would. Those a peer no longer holds, or all of them when it refuses, are asked for again of
/// the next provider.
fn wanted_work_response(
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    peer: PeerId,
    pending: &PendingRequest,
    response: PeerMessage,
    waited: Option<std::time::Duration>,
) {
    let ExpectedRelayResponse::Work(asked) = &pending.expected_relay_response else {
        return;
    };
    let now = std::time::Instant::now();
    let items = match response {
        PeerMessage::Work(items) if items.len() <= asked.len() => items,
        PeerMessage::Reject(_) => {
            wanted_work_failed(state, peer, asked.clone(), now);
            return;
        }
        _ => {
            wanted_work_failed(state, peer, asked.clone(), now);
            protocol_violation(
                swarm,
                state,
                peer,
                invalid_data("work response did not answer the request"),
            );
            return;
        }
    };
    state.relay.note_answer(peer, now);
    let mut missing = asked.clone();
    for item in items {
        let id = item.header.block_id();
        let whole = item.body.payload_root() == item.header.payload_root()
            && item.body.parents_root() == item.header.parents_root();
        let Some(position) = missing
            .iter()
            .position(|asked| *asked == id)
            .filter(|_| whole)
        else {
            wanted_work_failed(state, peer, missing, now);
            protocol_violation(
                swarm,
                state,
                peer,
                invalid_data("work response is not the requested block"),
            );
            return;
        };
        missing.swap_remove(position);
        queue_live_work(state, peer, id, LiveWork::Full(item), now);
    }
    debug!(
        peer = %peer,
        blocks = asked.len() - missing.len(),
        missing = missing.len(),
        millis = waited.map(|waited| waited.as_millis()),
        "public swarm got blocks its finality waits for whole"
    );
    if !missing.is_empty() {
        wanted_work_failed(state, peer, missing, now);
    }
}

/// Blocks asked whole that did not come are asked for again of the next provider.
fn wanted_work_failed(
    state: &mut RunnerState,
    peer: PeerId,
    ids: Vec<Hash384>,
    now: std::time::Instant,
) {
    state
        .relay
        .fetch_failed(&RelayFetch::Work { peer, ids }, now);
}

/// Counts what a body request brought toward its peer's delivery rate: bodies that came too
/// late to be used count as well, they took the link's time all the same. A refusal or a
/// failure brings nothing over the time it took.
fn note_body_delivery(state: &mut RunnerState, peer: PeerId, response: Option<&PeerMessage>) {
    let (bodies, bytes) = match response {
        Some(PeerMessage::Work(items)) => (
            items.len(),
            items
                .iter()
                .map(|item| u64::from(item.header.payload_length()) + HEADER_BYTES)
                .sum(),
        ),
        _ => (0, 0),
    };
    let still_open = state.requests.pending_work_sync(peer) > 0;
    state
        .sync_rates
        .ended(peer, bodies, bytes, still_open, std::time::Instant::now());
}

/// A peer that did not serve its share gets fewer at once, or a pause when it owes none.
fn back_off_shared_bodies(state: &mut RunnerState, peer: PeerId, now: std::time::Instant) {
    let waiting = state.requests.pending_work_sync(peer);
    if let Some(session) = state.sessions.get_mut(&peer) {
        session.back_off_body_requests_at(waiting, now);
    }
}

pub(super) fn handle_sync_failure(
    node: &NodeHost,
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    peer: PeerId,
    connection: ConnectionId,
    request_id: OutboundRequestId,
    error: &request_response::OutboundFailure,
) {
    let pending = match state
        .requests
        .take_response(ProtocolLane::Sync, request_id, peer)
    {
        Ok(pending) => pending,
        Err(ResponseLookupError::Missing) => return,
        Err(ResponseLookupError::WrongPeer) => {
            protocol_violation(
                swarm,
                state,
                peer,
                invalid_data("sync failure peer did not match its request"),
            );
            return;
        }
    };
    mark!(
        state,
        Some(peer),
        "SyncRequestFailed",
        format!("{:?} {error}", pending.kind)
    );
    if matches!(
        pending.kind,
        PendingKind::WorkBody | PendingKind::WantedWork
    ) {
        note_body_delivery(state, peer, None);
    }
    if pending.kind == PendingKind::AheadProbe {
        debug!(peer = %peer, %error, "a peer did not answer the ahead probe");
        ahead_probe_failed(state, request_id);
        return;
    }
    if pending.kind == PendingKind::WantedWork {
        debug!(peer = %peer, %error, "a peer did not answer for blocks the finality waits for");
        if let ExpectedRelayResponse::Work(ids) = pending.expected_relay_response {
            wanted_work_failed(state, peer, ids, std::time::Instant::now());
        }
        return;
    }
    if let Some(owner) = pending.owner.filter(|owner| *owner != peer) {
        // A peer that did not answer its share only loses it; the owner's sync goes on.
        debug!(peer = %peer, %error, "a peer did not answer bodies of another sync");
        requeue_shared_bodies(state, owner, &pending.work_tickets);
        back_off_shared_bodies(state, peer, std::time::Instant::now());
        return;
    }
    if state.was_retired(connection) {
        // Retry on the replacement connection.
        if pending.kind.requires_reconnect()
            && let Some(session) = state.sessions.get_mut(&peer)
            && let Err(error) = session.abandon_pending_sync()
        {
            protocol_violation(swarm, state, peer, error);
            return;
        }
        request_alternate_sync(node, swarm, state);
        return;
    }
    debug!(peer = %peer, request = ?pending.kind, %error, "public swarm sync request failed");
    if pending.kind == PendingKind::Hello {
        // Treat a timeout as a connectivity failure.
        disconnect_peer(swarm, state, peer);
        request_alternate_sync(node, swarm, state);
        return;
    }
    if pending.kind.requires_reconnect() {
        if let Some(session) = state.sessions.get_mut(&peer)
            && let Err(error) = session.abandon_pending_sync()
        {
            protocol_violation(swarm, state, peer, error);
            return;
        }
        disconnect_peer(swarm, state, peer);
        request_alternate_sync(node, swarm, state);
    }
}
