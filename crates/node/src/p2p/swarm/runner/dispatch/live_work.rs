use super::*;
use crate::p2p::swarm::live_work::LiveWorkOutcome;

/// Starts TenQ admissions behind sync and cut replay while live block permits are free.
pub(in crate::p2p::swarm::runner) fn dispatch_live_work(
    node: &NodeHost,
    state: &mut RunnerState,
    work: &WorkQueues,
) {
    // Cleanup still runs while optional ingress is paused or no finalized cut arrives.
    let now = std::time::Instant::now();
    for (peer, expected_id) in state.live_work.expire_parked(now) {
        state.relay.fetch_failed(
            &RelayFetch::Work {
                peer,
                ids: vec![expected_id],
            },
            now,
        );
    }
    if node.require_optional_ingress().is_err() {
        if state.live_work.len() > 0 {
            state
                .metrics
                .record_deferred(crate::p2p::metrics::MessageClass::WorkBody);
        }
        return;
    }
    let installing = node.installing();
    while let Ok(permit) = work.live_blocks.clone().try_acquire_owned() {
        let relay = &state.relay;
        let queued = match state.live_work.take_ready_while(
            std::time::Instant::now(),
            |id| relay.wants(id),
            installing,
        ) {
            LiveWorkTake::Ready(queued) => queued,
            LiveWorkTake::Deferred => {
                state
                    .metrics
                    .record_deferred(crate::p2p::metrics::MessageClass::WorkBody);
                return;
            }
            LiveWorkTake::Empty => return,
        };
        crate::block_trace::note(
            &queued.expected_id,
            crate::block_trace::Stage::Taken,
            format_args!(
                "queue={} free_workers={}",
                state.live_work.len(),
                work.live_blocks.available_permits()
            ),
        );
        let Some(session_generation) = state
            .sessions
            .get(&queued.peer)
            .filter(|session| session.is_authenticated())
            .map(PeerSession::generation)
        else {
            // This work never started, so return its rate reservation as well.
            state.live_work.settle(
                queued.peer,
                queued.expected_id,
                LiveWorkOutcome::Incomplete,
                std::time::Instant::now(),
            );
            continue;
        };
        start_work(
            node.clone(),
            Work::LiveRaw {
                peer: queued.peer,
                session_generation,
                work: queued.work,
                expected_id: queued.expected_id,
            },
            permit,
            work.completions.clone(),
        );
    }
}

pub(in crate::p2p::swarm::runner) fn dispatch_pending_sync_validations(
    node: &NodeHost,
    state: &mut RunnerState,
    work: &WorkQueues,
) {
    loop {
        let Ok(permit) = work.sync_validation.clone().try_acquire_owned() else {
            return;
        };
        // Otherwise buffered bodies only move when a response arrives.
        let next = state.sessions.iter_mut().find_map(|(peer, session)| {
            session
                .take_deferred_work_validation()
                .or_else(|| session.take_ready_work_validation().ok().flatten())
                .map(|work| (*peer, session.generation(), work))
        });
        let Some((peer, session_generation, pending)) = next else {
            drop(permit);
            return;
        };
        start_work(
            node.clone(),
            Work::Sync {
                peer,
                session_generation,
                raw: Box::new(pending.raw),
                ticket: pending.ticket,
            },
            permit,
            work.completions.clone(),
        );
    }
}

/// The selected source is retried or failed over by the central range selector.
pub(in crate::p2p::swarm::runner) fn dispatch_cut_requests(
    node: &NodeHost,
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
) {
    request_preferred_range(node, swarm, state);
}

pub(in crate::p2p::swarm::runner) fn resume_deferred_peers(state: &mut RunnerState) {
    for session in state.sessions.values_mut() {
        session.resume();
    }
}

/// Gives every authenticated peer a fair chance to fill its bounded body window.
pub(in crate::p2p::swarm::runner) fn dispatch_work_sync_requests(
    node: &NodeHost,
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
) {
    let mut peers = authenticated_peers(&state.sessions);
    peers.sort_by_key(|peer| peer.to_bytes());
    if peers.is_empty() {
        return;
    }
    let start = state.sync_dispatch_cursor % peers.len();
    peers.rotate_left(start);
    state.sync_dispatch_cursor = (start + 1) % peers.len();

    let now = std::time::Instant::now();
    let owner = state.active_sync_peer;
    for peer in peers.iter().copied() {
        start_prefetch(node, state, peer);
        if Some(peer) == owner || state.silence.is_silent(&peer) {
            continue;
        }
        let slots = state.requests.available_work_sync_slots(peer);
        if slots == 0 {
            continue;
        }
        let pending = state.requests.pending_work_sync(peer);
        let allowance = state
            .sync_rates
            .allowance(&peer, state.requests.owed_sync_bodies(peer));
        let requests = state
            .sessions
            .get_mut(&peer)
            .filter(|session| !session.deferred(Deferred::Bodies))
            .map(|session| {
                let room = session.body_request_room_at(pending, now);
                session.take_work_requests_within(slots.min(room), allowance)
            })
            .unwrap_or_default();
        let mut requests = requests.into_iter();
        while let Some(request) = requests.next() {
            if let Err(error) = send_work_sync_request(swarm, state, peer, &request) {
                let unsent = std::iter::once(request).chain(requests).collect::<Vec<_>>();
                let requeued = state.sessions.get_mut(&peer).map_or(0, |session| {
                    let tickets = unsent
                        .iter()
                        .flat_map(|request| request.tickets.iter())
                        .copied()
                        .collect::<Vec<_>>();
                    session.requeue_work_requests(&tickets)
                });
                debug!(peer = %peer, %error, requeued, "public swarm deferred body requests");
                break;
            }
        }
    }
    if let Some(owner) = owner {
        release_stuck_sync_bodies(state, owner, now);
        share_sync_bodies(swarm, state, owner, &peers, now);
        hedge_slow_sync_bodies(swarm, state, owner, &peers, now);
    }
}

/// Bodies of the active sync whose request is late past its stuck time, from its peer's rate
/// (see `sync_rate`), go back to its queue, so the next round shares them out again; a body
/// that a younger request also asks for stays with it.
fn release_stuck_sync_bodies(state: &mut RunnerState, owner: PeerId, now: std::time::Instant) {
    let stuck = state.requests.sync_bodies_stuck(owner, now);
    let mut stuck_requests = HashMap::<WorkTicket, usize>::new();
    for ticket in stuck.iter().flat_map(|(_, _, tickets)| tickets) {
        *stuck_requests.entry(*ticket).or_default() += 1;
    }
    for (peer, sent, tickets) in stuck {
        let released = tickets
            .into_iter()
            .filter(|ticket| state.requests.ticket_requests(*ticket) == stuck_requests[ticket])
            .collect::<Vec<_>>();
        let Some(session) = state.sessions.get_mut(&owner) else {
            return;
        };
        let requeued = session.requeue_work_requests(&released);
        if requeued > 0 {
            // The stuck peer gets nothing new until it answers, or it would take the bodies back.
            let waiting = state.requests.pending_work_sync(peer);
            if let Some(slow) = state.sessions.get_mut(&peer) {
                slow.back_off_body_requests_at(waiting, now);
            }
            debug!(
                peer = %peer,
                waited = now.saturating_duration_since(sent).as_millis(),
                bodies = requeued,
                "public swarm takes back the bodies a stuck request still owes"
            );
        }
    }
}

/// Retry overdue bodies once with another eligible peer within its request
/// budget. Keep the first valid result and wait while another request is open.
fn hedge_slow_sync_bodies(
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    owner: PeerId,
    peers: &[PeerId],
    now: std::time::Instant,
) {
    let Some(session) = state.sessions.get(&owner) else {
        return;
    };
    state
        .sync_hedges
        .retain(|ticket| session.awaits_body(ticket));
    let waiting = state.requests.sync_bodies_to_hedge(owner, now);
    if waiting.is_empty() {
        return;
    }
    let slow = waiting
        .iter()
        .map(|(peer, _, _)| *peer)
        .collect::<std::collections::HashSet<_>>();
    let mut targets = peers
        .iter()
        .filter(|peer| !slow.contains(peer))
        .filter_map(|peer| {
            let session = state.sessions.get(peer)?;
            let served = session.served_cuts();
            if session.deferred(Deferred::Bodies) || state.silence.is_silent(peer) {
                return None;
            }
            let room = state
                .requests
                .available_work_sync_slots(*peer)
                .min(session.body_request_room_at(state.requests.pending_work_sync(*peer), now));
            let allowance = state
                .sync_rates
                .allowance(peer, state.requests.owed_sync_bodies(*peer));
            (room > 0 && allowance > 0).then_some((*peer, room, allowance, served))
        })
        .collect::<Vec<_>>();
    let mut asked = Vec::new();
    for (slow_peer, _, tickets) in waiting {
        let awaited = tickets
            .into_iter()
            .filter(|ticket| {
                state
                    .sessions
                    .get(&owner)
                    .is_some_and(|session| session.awaits_body(*ticket))
            })
            .collect::<Vec<WorkTicket>>();
        // A lower-head provider may already hold some exact bodies named by the verified plan.
        let Some((target, room, allowance, tickets)) =
            targets
                .iter_mut()
                .find_map(|(target, room, allowance, served)| {
                    if *room == 0 || *allowance == 0 {
                        return None;
                    }
                    let offered = awaited
                        .iter()
                        .copied()
                        .filter(|ticket| {
                            *target == owner
                                || served.is_some_and(|served| served.holds(ticket.cut_height))
                                || state
                                    .relay
                                    .work_announced_by(*target, ticket.expected_id, now)
                        })
                        .collect::<Vec<_>>();
                    let tickets = state.sync_hedges.take(
                        &offered,
                        (*allowance).min(PeerSession::bodies_per_request()),
                    );
                    (!tickets.is_empty()).then_some((target, room, allowance, tickets))
                })
        else {
            continue;
        };
        *room -= 1;
        let left = allowance.saturating_sub(tickets.len());
        *allowance = if left < MIN_OWED_BODIES { 0 } else { left };
        asked.push((slow_peer, *target, WorkSyncRequest { tickets }));
    }
    for (slow_peer, target, request) in asked {
        let sent = if target == owner {
            send_work_sync_request(swarm, state, owner, &request)
        } else {
            send_shared_work_sync_request(swarm, state, target, owner, &request)
        };
        match sent {
            Ok(()) => {
                state.request_stats.peer(target).hedged_requests += 1;
                debug!(
                    slow = %slow_peer,
                    asked = %target,
                    bodies = request.tickets.len(),
                    "public swarm asks another peer for the bodies a slow peer owes"
                );
            }
            Err(error) => {
                state.sync_hedges.release(&request.tickets);
                debug!(peer = %target, %error, "public swarm could not ask for bodies again");
            }
        }
    }
}

/// Logged reason for skipping a peer when assigning sync body requests.
#[derive(Clone, Copy)]
enum ShareSkip {
    /// None of the cuts those bodies belong to lies in what the peer last reported holding.
    NotServing(u64),
    Deferred,
    Silent,
    NoRoom,
}

/// Distribute sync bodies by measured peer rate and available request slots.
/// Use peers that reported the relevant cuts or announced the exact bodies.
/// Keep each ticket in one request and verify each body against its certified ID.
fn share_sync_bodies(
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    owner: PeerId,
    peers: &[PeerId],
    now: std::time::Instant,
) {
    let Some((queued, (lowest, highest))) = state.sessions.get(&owner).and_then(|session| {
        session
            .queued_heights()
            .map(|heights| (session.queued_work(), heights))
    }) else {
        return;
    };
    let mut sources = Vec::with_capacity(peers.len());
    for peer in peers.iter().copied() {
        let Some(session) = state.sessions.get(&peer) else {
            continue;
        };
        // Claimed ranges and exact inventories only select sources; ticket validation is unchanged.
        let served = (peer != owner).then(|| session.served_cuts());
        let room = state
            .requests
            .available_work_sync_slots(peer)
            .min(session.body_request_room_at(state.requests.pending_work_sync(peer), now));
        let allowance = state
            .sync_rates
            .allowance(&peer, state.requests.owed_sync_bodies(peer));
        let remote_height = session.remote_height().unwrap_or(0);
        let deferred = session.deferred(Deferred::Bodies);
        let covered = peer == owner
            || served
                .flatten()
                .is_some_and(|range| range.holds_any(lowest, highest));
        let announced = !covered
            && state.sessions.get(&owner).is_some_and(|owner_session| {
                owner_session.has_queued_work_matching(|ticket| {
                    state.relay.work_announced_by(peer, ticket.expected_id, now)
                })
            });
        let skip = match served {
            Some(served)
                if !served.is_some_and(|served| served.holds_any(lowest, highest))
                    && !announced =>
            {
                Some(ShareSkip::NotServing(remote_height))
            }
            _ if deferred => Some(ShareSkip::Deferred),
            _ if state.silence.is_silent(&peer) => Some(ShareSkip::Silent),
            _ if room == 0 || allowance == 0 => Some(ShareSkip::NoRoom),
            _ => None,
        };
        if peer != owner
            && let Some(skip) = skip
        {
            let shares = &mut state.request_stats.peer(peer).shares;
            match skip {
                ShareSkip::NotServing(remote_height) => {
                    shares.not_serving += 1;
                    shares.remote_height = remote_height;
                    shares.from = lowest;
                    shares.through = highest;
                }
                ShareSkip::Deferred => shares.deferred += 1,
                ShareSkip::Silent => shares.silent += 1,
                ShareSkip::NoRoom => shares.no_room += 1,
            }
        }
        if skip.is_none() {
            sources.push((peer, room, served.flatten(), allowance));
        }
    }
    let parts = shares(
        queued,
        &sources
            .iter()
            .map(|(_, _, _, allowance)| *allowance)
            .collect::<Vec<_>>(),
    );
    let mut sources = sources
        .into_iter()
        .zip(parts)
        .map(|((peer, room, served, _), part)| {
            let bodies = part
                .div_ceil(room.max(1))
                .clamp(MIN_SHARED_BODIES, PeerSession::bodies_per_request());
            (peer, room, served, part, bodies)
        })
        .collect::<Vec<_>>();
    while sources
        .iter()
        .any(|(_, room, _, part, _)| *room > 0 && *part > 0)
    {
        for (peer, room, served, part, bodies) in &mut sources {
            if *room == 0 || *part == 0 {
                continue;
            }
            *room -= 1;
            let served = *served;
            let relay = &mut state.relay;
            let held = |ticket: &WorkTicket| {
                *peer == owner
                    || served.is_some_and(|served| served.holds(ticket.cut_height))
                    || relay.work_announced_by(*peer, ticket.expected_id, now)
            };
            let size = (*bodies).min(*part);
            let Some(request) = state
                .sessions
                .get_mut(&owner)
                .and_then(|session| session.take_work_requests_matching(1, size, held).pop())
            else {
                // Nothing queued that this peer holds; the others may still take theirs.
                *room = 0;
                continue;
            };
            *part = part.saturating_sub(request.tickets.len());
            let sent = if *peer == owner {
                send_work_sync_request(swarm, state, owner, &request)
            } else {
                let sent = send_shared_work_sync_request(swarm, state, *peer, owner, &request);
                if sent.is_ok() {
                    state.request_stats.peer(*peer).shares.given += 1;
                }
                sent
            };
            if let Err(error) = sent {
                let requeued = state
                    .sessions
                    .get_mut(&owner)
                    .map_or(0, |session| session.requeue_work_requests(&request.tickets));
                debug!(peer = %peer, %error, requeued, "public swarm deferred body requests");
                *room = 0;
            }
        }
    }
}

/// Only blocks missing from the pool are fetched ahead; a busy engine just waits a turn.
pub(super) fn start_prefetch(node: &NodeHost, state: &mut RunnerState, peer: PeerId) {
    let Some((cut_id, cut_height, ids)) = state
        .sessions
        .get(&peer)
        .and_then(PeerSession::prefetch_candidate)
    else {
        return;
    };
    let Ok(held) = node.try_has_work(&ids) else {
        return;
    };
    let missing = ids
        .into_iter()
        .zip(held)
        .filter_map(|(id, held)| (!held).then_some(id))
        .collect();
    if let Some(session) = state.sessions.get_mut(&peer) {
        session.start_prefetch(cut_id, cut_height, missing);
    }
}

pub(in crate::p2p::swarm::runner) fn relay_request_failed(
    state: &mut RunnerState,
    pending: PendingRequest,
    timed_out: bool,
) {
    if let ExpectedRelayResponse::SnapshotBridge(_) = pending.expected_relay_response {
        super::super::bridges::unanswered(state, pending.peer);
        return;
    }
    if let ExpectedRelayResponse::PrivateItems { fetch, asked } = &pending.expected_relay_response {
        if timed_out {
            let now = std::time::Instant::now();
            state.private_relay.fetch_timed_out(*fetch, asked, now);
        } else {
            state.private_relay.fetch_ended(*fetch);
        }
        return;
    }
    if let ExpectedRelayResponse::PrivateInventory(ids) = &pending.expected_relay_response {
        state.private_relay.announcement_lost(pending.peer, ids);
        return;
    }
    relay_expected_failed(
        &mut state.relay,
        pending.peer,
        pending.expected_relay_response,
    );
}

pub(in crate::p2p::swarm::runner) fn relay_expected_failed(
    relay: &mut RelayState,
    peer: PeerId,
    expected: ExpectedRelayResponse,
) {
    let now = std::time::Instant::now();
    match expected {
        ExpectedRelayResponse::Announcements(ids) => {
            for id in ids {
                relay.cancel_announcement(peer, id, now);
            }
        }
        ExpectedRelayResponse::Work(ids) => {
            relay.fetch_failed(&RelayFetch::Work { peer, ids }, now)
        }
        ExpectedRelayResponse::WorkTransactions(partials) => relay.fetch_failed(
            &RelayFetch::Work {
                peer,
                ids: partials.iter().map(PartialWork::block_id).collect(),
            },
            now,
        ),
        ExpectedRelayResponse::Transactions(ids) => {
            relay.fetch_failed(&RelayFetch::Transactions { peer, ids }, now)
        }
        ExpectedRelayResponse::None
        | ExpectedRelayResponse::SnapshotBridge(_)
        | ExpectedRelayResponse::PrivateItems { .. }
        | ExpectedRelayResponse::PrivateInventory(_) => {}
    }
}

pub(super) fn authenticated_peers(sessions: &HashMap<PeerId, PeerSession>) -> Vec<PeerId> {
    sessions
        .iter()
        .filter_map(|(peer, session)| session.is_authenticated().then_some(*peer))
        .collect()
}

/// A spread, not security material: a different cut takes different first hops.
fn affinity(object: Hash384, peer: PeerId) -> u64 {
    let mut value = 0xcbf2_9ce4_8422_2325_u64;
    for byte in object.as_bytes().iter().chain(peer.to_bytes().iter()) {
        value ^= u64::from(*byte);
        value = value.wrapping_mul(0x0000_0100_0000_01b3);
    }
    value
}

/// The rest hear it a hop later, which stops the echo.
pub(super) fn relay_targets(state: &RunnerState, object: Hash384) -> Vec<PeerId> {
    let mut peers = authenticated_peers(&state.sessions);
    if peers.len() <= state.relay_fanout {
        return peers;
    }
    peers.sort_unstable_by_key(|peer| affinity(object, *peer));
    peers.truncate(state.relay_fanout);
    peers
}

/// Every authenticated peer, in the order `object` spreads to them.
pub(in crate::p2p::swarm::runner) fn relay_order(
    state: &RunnerState,
    object: Hash384,
) -> Vec<PeerId> {
    let mut peers = authenticated_peers(&state.sessions);
    peers.sort_unstable_by_key(|peer| affinity(object, *peer));
    peers
}

#[cfg(test)]
#[path = "live_work/body_sources_tests.rs"]
mod body_sources_tests;
