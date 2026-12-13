#[cfg(test)]
use super::cut_position::{Position, announcement_position};
use super::{
    behaviour::Behaviour,
    inventory::InventoryId,
    inventory_check,
    live_work::Enqueued,
    relay::{DirectCutAdmission, RelayFetch},
    request_tracker::{ExpectedRelayResponse, PendingKind, ProtocolLane, ResponseLookupError},
    runner::{
        MAX_BODY_SERVE_PER_PEER, REJECT_BUSY, REJECT_PROTOCOL, REJECT_UNAVAILABLE, RunnerState,
        WorkQueues, admit_waiting_transactions, bridges, mark, protocol_violation,
        relay_expected_failed, relay_request_failed, reserve_response, send_response,
    },
    session::PeerSession,
    waiting_transactions::WaitingBatch,
    work::{CutApplyMode, ResponseReservation, ResponseRoute, Work, start_work},
};
use crate::chain::follow::RawWorkPayload;
use crate::p2p::compact_work::{CompactWork, LiveWork, PartialWork};
use crate::p2p::host::NodeHost;
use crate::p2p::metrics::MessageClass;
use libp2p::{
    PeerId, Swarm,
    request_response::{self, OutboundRequestId},
};
use std::io;
use tenrai_primitives::Hash384;
use tenrai_traidag::WorkBodyLimits;
use tokio::sync::OwnedSemaphorePermit;
use tracing::debug;

use super::super::{
    codec::{WireRequest, WireResponse},
    invalid_data,
    wire::{BlockTransactions, MAX_LIVE_WORK_IDS, PeerMessage},
};

pub(super) fn handle_relay_event(
    node: &NodeHost,
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    work: &WorkQueues,
    event: request_response::Event<WireRequest, WireResponse>,
) {
    if let request_response::Event::Message {
        peer,
        connection_id,
        message: request_response::Message::Request { .. },
    } = &event
        && state
            .sessions
            .get(peer)
            .is_some_and(|session| session.connection() == Some(*connection_id))
    {
        super::runner::note_heard(state, *peer);
    }
    match event {
        request_response::Event::Message { peer, message, .. } => match message {
            request_response::Message::Request {
                request, channel, ..
            } => handle_relay_request(node, swarm, state, work, peer, request.0, channel),
            request_response::Message::Response {
                request_id,
                response,
            } => handle_relay_response(node, swarm, state, work, peer, request_id, response.0),
        },
        request_response::Event::OutboundFailure {
            peer,
            connection_id,
            request_id,
            error,
        } => {
            let pending = match state
                .requests
                .take_response(ProtocolLane::Relay, request_id, peer)
            {
                Ok(pending) => pending,
                Err(ResponseLookupError::Missing) => return,
                Err(ResponseLookupError::WrongPeer) => {
                    protocol_violation(
                        swarm,
                        state,
                        peer,
                        invalid_data("relay failure peer did not match its request"),
                    );
                    return;
                }
            };
            // Release requests with their superseded connection without penalizing the peer.
            if !state.was_retired(connection_id) {
                debug!(peer = %peer, request = ?pending.kind, %error, "public swarm relay request failed");
            }
            let timed_out = matches!(error, request_response::OutboundFailure::Timeout);
            relay_request_failed(state, pending, timed_out);
        }
        request_response::Event::InboundFailure { peer, error, .. } => {
            debug!(peer = %peer, %error, "public swarm relay request failed");
        }
        request_response::Event::ResponseSent { .. } => {}
    }
}

fn handle_relay_request(
    node: &NodeHost,
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    work: &WorkQueues,
    peer: PeerId,
    request: PeerMessage,
    channel: request_response::ResponseChannel<WireResponse>,
) {
    let route = ResponseRoute::Relay(channel);
    let inventory_ids = match &request {
        PeerMessage::CutInventory(ids)
        | PeerMessage::WorkInventory(ids)
        | PeerMessage::TransactionInventory(ids) => ids.len(),
        PeerMessage::PrivateInventory(ids) => ids.len(),
        _ => 0,
    };
    let authenticated = state
        .sessions
        .get(&peer)
        .is_some_and(PeerSession::is_authenticated);
    if !authenticated {
        // The peer authenticated before its local session was registered. Wait for its retry.
        send_response(swarm, route, PeerMessage::Reject(REJECT_UNAVAILABLE));
        return;
    }
    if state
        .sessions
        .get_mut(&peer)
        .expect("authenticated session exists")
        .take_relay_request(inventory_ids)
        .is_err()
    {
        send_response(swarm, route, PeerMessage::Reject(REJECT_BUSY));
        protocol_violation(
            swarm,
            state,
            peer,
            invalid_data("peer exceeded its relay request budget"),
        );
        return;
    }

    match request {
        PeerMessage::CutInventory(ids) => {
            mark!(
                state,
                Some(peer),
                "CutInventoryReceived",
                format!("n={}", ids.len())
            );
            send_response(swarm, route, PeerMessage::Ack);
            let ids = ids.into_iter().map(InventoryId::Cut).collect();
            inventory_check::check(node, swarm, state, peer, ids);
        }
        PeerMessage::WorkInventory(ids) => {
            send_response(swarm, route, PeerMessage::Ack);
            if crate::block_trace::on() {
                let name = peer.to_base58();
                let from = crate::block_trace::short(&name);
                for id in &ids {
                    crate::block_trace::note(
                        id,
                        crate::block_trace::Stage::Announced,
                        format_args!("peer={from}"),
                    );
                }
            }
            let ids = ids.into_iter().map(InventoryId::Work).collect();
            inventory_check::check(node, swarm, state, peer, ids);
        }
        PeerMessage::TransactionInventory(ids) => {
            send_response(swarm, route, PeerMessage::Ack);
            state.request_stats.peer(peer).transactions_offered += ids.len() as u64;
            let ids = ids.into_iter().map(InventoryId::Transaction).collect();
            inventory_check::check(node, swarm, state, peer, ids);
        }
        PeerMessage::PrivateInventory(ids) => {
            send_response(swarm, route, PeerMessage::Ack);
            state
                .private_relay
                .offer(peer, ids, std::time::Instant::now());
        }
        PeerMessage::GetPrivateItems { ids } => {
            #[cfg(test)]
            match node.private_lies_for_test().map(|lies| lies.answer) {
                Some(crate::p2p::host::PrivateLie::Refuse) => {
                    send_response(swarm, route, PeerMessage::Reject(REJECT_BUSY));
                    return;
                }
                Some(crate::p2p::host::PrivateLie::NeverAnswer) => {
                    std::mem::forget(route);
                    return;
                }
                Some(crate::p2p::host::PrivateLie::SendNothing) | None => {}
            }
            let Some((permit, reservation)) =
                reserve_body_serve(state, work, peer, MessageClass::TransactionRequest)
            else {
                send_response(swarm, route, PeerMessage::Reject(REJECT_BUSY));
                return;
            };
            start_work(
                node.clone(),
                Work::PrivateItems {
                    peer,
                    channel: route,
                    reservation,
                    ids,
                },
                permit,
                work.completions.clone(),
            );
        }
        PeerMessage::GetCompactWork { ids } => {
            if ids.len() > MAX_LIVE_WORK_IDS {
                send_response(swarm, route, PeerMessage::Reject(REJECT_PROTOCOL));
                protocol_violation(
                    swarm,
                    state,
                    peer,
                    invalid_data("peer asked for more live work than one relay request carries"),
                );
                return;
            }
            let Some((permit, reservation)) =
                reserve_body_serve(state, work, peer, MessageClass::CompactWork)
            else {
                send_response(swarm, route, PeerMessage::Reject(REJECT_BUSY));
                return;
            };
            start_work(
                node.clone(),
                Work::CompactBodies {
                    peer,
                    channel: route,
                    reservation,
                    ids,
                },
                permit,
                work.completions.clone(),
            );
        }
        PeerMessage::GetWorkTransactions(blocks) => {
            let Some((permit, reservation)) =
                reserve_body_serve(state, work, peer, MessageClass::WorkTransactions)
            else {
                send_response(swarm, route, PeerMessage::Reject(REJECT_BUSY));
                return;
            };
            start_work(
                node.clone(),
                Work::BlockTransactions {
                    peer,
                    channel: route,
                    reservation,
                    blocks,
                },
                permit,
                work.completions.clone(),
            );
        }
        PeerMessage::Cut(announcement) => {
            if node.require_durable_commit_headroom().is_err() {
                state.metrics.record_deferred(MessageClass::CutAnnounce);
                send_response(swarm, route, PeerMessage::Reject(REJECT_BUSY));
                return;
            }
            let expected_id = announcement.candidate.id();
            match state
                .relay
                .begin_direct_cut(expected_id, std::time::Instant::now())
            {
                DirectCutAdmission::KnownOrInFlight => {
                    send_response(swarm, route, PeerMessage::Ack);
                    return;
                }
                DirectCutAdmission::Busy => {
                    send_response(swarm, route, PeerMessage::Reject(REJECT_BUSY));
                    return;
                }
                DirectCutAdmission::Start => {}
            }
            let height = announcement.candidate.commitment().height();
            if let Some(session) = state.sessions.get_mut(&peer)
                && let Err(error) = session.observe_remote(height, announcement.candidate.id())
            {
                state.relay.cancel_direct_cut(expected_id);
                send_response(swarm, route, PeerMessage::Reject(REJECT_PROTOCOL));
                protocol_violation(swarm, state, peer, error);
                return;
            }
            let Ok(permit) = work.cut_apply.clone().try_acquire_owned() else {
                state.relay.cancel_direct_cut(expected_id);
                send_response(swarm, route, PeerMessage::Reject(REJECT_BUSY));
                return;
            };
            send_response(swarm, route, PeerMessage::Ack);
            start_work(
                node.clone(),
                Work::LiveCut {
                    peer,
                    cut: announcement,
                    expected_id,
                    mode: CutApplyMode::Relay,
                    ticket: None,
                },
                permit,
                work.completions.clone(),
            );
        }
        PeerMessage::SnapshotBridgeVotes(votes) => {
            send_response(swarm, route, PeerMessage::Ack);
            bridges::offered(node, state, work, peer, votes);
        }
        PeerMessage::GetSnapshotBridge { source } => {
            let Some((permit, reservation)) =
                reserve_body_serve(state, work, peer, MessageClass::SnapshotBridge)
            else {
                send_response(swarm, route, PeerMessage::Reject(REJECT_BUSY));
                return;
            };
            start_work(
                node.clone(),
                Work::SnapshotBridge {
                    peer,
                    channel: route,
                    reservation,
                    source,
                },
                permit,
                work.completions.clone(),
            );
        }
        PeerMessage::GetTransactions { ids } => {
            let Some(serve_permit) = state.requests.try_acquire_transaction_serve(peer) else {
                send_response(swarm, route, PeerMessage::Reject(REJECT_BUSY));
                return;
            };
            let Some(reservation) = reserve_response(state, peer) else {
                state
                    .metrics
                    .record_rejected_busy(MessageClass::TransactionRequest);
                send_response(swarm, route, PeerMessage::Reject(REJECT_BUSY));
                return;
            };
            start_work(
                node.clone(),
                Work::Transactions {
                    peer,
                    channel: route,
                    reservation,
                    ids,
                },
                serve_permit,
                work.completions.clone(),
            );
        }
        _ => {
            send_response(swarm, route, PeerMessage::Reject(REJECT_PROTOCOL));
            protocol_violation(
                swarm,
                state,
                peer,
                invalid_data("peer used a sync message on the relay protocol"),
            );
        }
    }
}

/// Blocks and their transactions are read under one per-peer and one global serving bound;
/// `None` means the peer is answered busy.
fn reserve_body_serve(
    state: &mut RunnerState,
    work: &WorkQueues,
    peer: PeerId,
    class: MessageClass,
) -> Option<(OwnedSemaphorePermit, ResponseReservation)> {
    let busy = state
        .sessions
        .get(&peer)
        .is_none_or(|session| session.serving_bodies >= MAX_BODY_SERVE_PER_PEER);
    let permit = (!busy)
        .then(|| work.body_serve.clone().try_acquire_owned().ok())
        .flatten();
    let Some(permit) = permit else {
        state.metrics.record_rejected_busy(class);
        return None;
    };
    if let Some(session) = state.sessions.get_mut(&peer) {
        session.serving_bodies += 1;
    }
    let Some(reservation) = reserve_response(state, peer) else {
        if let Some(session) = state.sessions.get_mut(&peer) {
            session.serving_bodies = session.serving_bodies.saturating_sub(1);
        }
        state.metrics.record_rejected_busy(class);
        return None;
    };
    Some((permit, reservation))
}

fn handle_relay_response(
    node: &NodeHost,
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    work: &WorkQueues,
    peer: PeerId,
    request_id: OutboundRequestId,
    response: PeerMessage,
) {
    let pending = match state
        .requests
        .take_response(ProtocolLane::Relay, request_id, peer)
    {
        Ok(pending) => pending,
        Err(ResponseLookupError::Missing) => {
            // The local node opened this request stream.
            // The session was dropped before the reply arrived,
            // for example when a new connection replaced it.
            mark!(state, Some(peer), "RelayResponseDropped", String::new());
            debug!(peer = %peer, "public swarm dropped a relay response it no longer tracks");
            return;
        }
        Err(ResponseLookupError::WrongPeer) => {
            protocol_violation(
                swarm,
                state,
                peer,
                invalid_data("relay response peer did not match its request"),
            );
            return;
        }
    };
    if !state
        .sessions
        .get(&peer)
        .is_some_and(PeerSession::is_authenticated)
    {
        return;
    }

    if let ExpectedRelayResponse::PrivateItems { fetch, .. } = &pending.expected_relay_response
        && (!state.private_relay.owns_fetch(*fetch) || !fetch.source.is_current(&state.sessions))
    {
        return;
    }
    super::runner::note_heard(state, peer);
    state.relay.note_answer(peer, std::time::Instant::now());
    match (pending.kind, pending.expected_relay_response, response) {
        (
            PendingKind::CutInventory
            | PendingKind::WorkInventory
            | PendingKind::TransactionInventory,
            ExpectedRelayResponse::Announcements(_),
            PeerMessage::Ack,
        ) => {}
        (
            PendingKind::LiveWorkFetch,
            ExpectedRelayResponse::Work(expected),
            PeerMessage::CompactWork(items),
        ) => {
            let now = std::time::Instant::now();
            let unanswered = match check_compact_answer(&expected, &items) {
                Ok(unanswered) => unanswered,
                Err(reason) => {
                    state.relay.fetch_failed(
                        &RelayFetch::Work {
                            peer,
                            ids: expected.clone(),
                        },
                        now,
                    );
                    protocol_violation(swarm, state, peer, invalid_data(reason));
                    return;
                }
            };
            if !unanswered.is_empty() {
                state.relay.fetch_failed(
                    &RelayFetch::Work {
                        peer,
                        ids: unanswered,
                    },
                    now,
                );
            }
            for received in items {
                let expected_id = received.block_id();
                queue_live_work(state, peer, expected_id, received.into(), now);
            }
        }
        (
            PendingKind::WorkTransactionsFetch,
            ExpectedRelayResponse::WorkTransactions(partials),
            PeerMessage::WorkTransactions(answers),
        ) => {
            let now = std::time::Instant::now();
            state.partial_work.answered(peer);
            let ids = partials.iter().map(PartialWork::block_id).collect();
            match complete_works(partials, answers, state.work_body) {
                Ok((works, unanswered)) => {
                    if !unanswered.is_empty() {
                        state.relay.fetch_failed(
                            &RelayFetch::Work {
                                peer,
                                ids: unanswered,
                            },
                            now,
                        );
                    }
                    for work in works {
                        let expected_id = work.header.block_id();
                        queue_live_work(state, peer, expected_id, work.into(), now);
                    }
                }
                Err(error) => {
                    state
                        .relay
                        .fetch_failed(&RelayFetch::Work { peer, ids }, now);
                    protocol_violation(swarm, state, peer, error);
                }
            }
        }
        // Retry the same blocks when the sender reports busy.
        (
            PendingKind::WorkTransactionsFetch,
            ExpectedRelayResponse::WorkTransactions(partials),
            PeerMessage::Reject(REJECT_BUSY),
        ) => {
            let now = std::time::Instant::now();
            let given_up = state.partial_work.busy(peer, partials, now);
            if !given_up.is_empty() {
                state.relay.fetch_failed(
                    &RelayFetch::Work {
                        peer,
                        ids: given_up.iter().map(PartialWork::block_id).collect(),
                    },
                    now,
                );
            }
        }
        (
            PendingKind::TransactionFetch,
            ExpectedRelayResponse::Transactions(requested),
            PeerMessage::Transactions(transactions),
        ) => {
            state.request_stats.peer(peer).transactions_received += transactions.len() as u64;
            if transactions.is_empty() {
                state.relay.fetch_failed(
                    &RelayFetch::Transactions {
                        peer,
                        ids: requested,
                    },
                    std::time::Instant::now(),
                );
                return;
            }
            state.waiting_transactions.push(WaitingBatch {
                peer,
                requested,
                transactions,
            });
            admit_waiting_transactions(node, state, work);
        }
        (PendingKind::SnapshotBridgeVotes, ExpectedRelayResponse::None, PeerMessage::Ack) => {}
        (
            PendingKind::PrivateInventory,
            ExpectedRelayResponse::PrivateInventory(_),
            PeerMessage::Ack,
        ) => {}
        // A refused announcement is not repeated at once; what the pool still holds is announced
        // to every peer again after ANNOUNCE_AGAIN_AFTER.
        (
            PendingKind::PrivateInventory,
            ExpectedRelayResponse::PrivateInventory(_),
            PeerMessage::Reject(_),
        ) => {}
        (
            PendingKind::PrivateFetch,
            ExpectedRelayResponse::PrivateItems { asked, fetch },
            PeerMessage::PrivateItems(items),
        ) => super::private_relay::answered(node, swarm, state, work, fetch, asked, items),
        (
            PendingKind::PrivateFetch,
            ExpectedRelayResponse::PrivateItems { fetch, .. },
            PeerMessage::Reject(_),
        ) => state
            .private_relay
            .fetch_refused(fetch, std::time::Instant::now()),
        (
            PendingKind::SnapshotBridgeFetch,
            ExpectedRelayResponse::SnapshotBridge(source),
            PeerMessage::SnapshotBridge(answer),
        ) => bridges::answered(node, state, work, peer, *source, answer),
        (
            PendingKind::SnapshotBridgeFetch,
            ExpectedRelayResponse::SnapshotBridge(_),
            PeerMessage::Reject(_),
        ) => bridges::unanswered(state, peer),
        (_, expected, PeerMessage::Reject(code)) => {
            debug!(peer = %peer, code, "peer rejected a public swarm relay request");
            relay_expected_failed(&mut state.relay, peer, expected);
        }
        (_, expected, _) => {
            if let ExpectedRelayResponse::SnapshotBridge(_) = expected {
                bridges::unanswered(state, peer);
            }
            if let ExpectedRelayResponse::PrivateItems { fetch, .. } = expected {
                state.private_relay.fetch_ended(fetch);
            }
            relay_expected_failed(&mut state.relay, peer, expected);
            protocol_violation(
                swarm,
                state,
                peer,
                invalid_data("relay response did not match its request"),
            );
        }
    }
}

/// The blocks a compact answer leaves out, or why no honest peer sends it.
fn check_compact_answer(
    expected: &[Hash384],
    items: &[CompactWork],
) -> Result<Vec<Hash384>, &'static str> {
    let received = items.iter().map(CompactWork::block_id).collect::<Vec<_>>();
    let unanswered = unanswered_work(expected, &received)
        .ok_or("compact work names work that was not requested")?;
    if items.iter().any(|item| item.check().is_err()) {
        return Err("compact work does not match its header");
    }
    Ok(unanswered)
}

/// The blocks an answer completes and those it left out, which are fetched again. An answer
/// for a block nobody asked about, or with transactions other than the listed ones, is a
/// protocol violation.
fn complete_works(
    mut partials: Vec<PartialWork>,
    answers: Vec<BlockTransactions>,
    limits: WorkBodyLimits,
) -> io::Result<(Vec<RawWorkPayload>, Vec<Hash384>)> {
    let mut works = Vec::with_capacity(answers.len());
    for answer in answers {
        let position = partials
            .iter()
            .position(|partial| partial.block_id() == answer.block_id)
            .ok_or_else(|| {
                invalid_data("work transactions named a block that was not asked for")
            })?;
        let work = partials
            .swap_remove(position)
            .complete_with(&answer.transactions, limits)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?;
        works.push(work);
    }
    Ok((works, partials.iter().map(PartialWork::block_id).collect()))
}

/// Displaced or refused work is asked for again once there is room.
pub(super) fn queue_live_work(
    state: &mut RunnerState,
    peer: PeerId,
    expected_id: Hash384,
    work: LiveWork,
    now: std::time::Instant,
) {
    state.wanted_timeline.queued(expected_id, now);
    let relay = &state.relay;
    let enqueued = state
        .live_work
        .enqueue(peer, expected_id, work, |id| relay.wants(id));
    trace_enqueued(peer, expected_id, &enqueued, state.live_work.len());
    let (peer, expected_id) = match enqueued {
        Enqueued::Queued => return,
        Enqueued::Displaced { peer, expected_id } => (peer, expected_id),
        Enqueued::Refused => (peer, expected_id),
    };
    state.relay.fetch_deferred(
        &RelayFetch::Work {
            peer,
            ids: vec![expected_id],
        },
        now,
    );
    state.metrics.record_deferred(MessageClass::WorkBody);
}

fn trace_enqueued(peer: PeerId, expected_id: Hash384, enqueued: &Enqueued, queued: usize) {
    use crate::block_trace::{Stage, note, on, short};
    if !on() {
        return;
    }
    let name = peer.to_base58();
    let from = short(&name);
    match enqueued {
        Enqueued::Queued => note(
            &expected_id,
            Stage::Queued,
            format_args!("peer={from} queue={queued}"),
        ),
        Enqueued::Displaced {
            expected_id: displaced,
            ..
        } => {
            note(
                &expected_id,
                Stage::Queued,
                format_args!("peer={from} queue={queued}"),
            );
            note(
                displaced,
                Stage::Deferred,
                format_args!("displaced queue={queued}"),
            );
        }
        Enqueued::Refused => note(
            &expected_id,
            Stage::Deferred,
            format_args!("peer={from} refused queue={queued}"),
        ),
    }
}

/// `None` if the peer named work nobody asked for. A short batch is honest.
fn unanswered_work(expected: &[Hash384], received: &[Hash384]) -> Option<Vec<Hash384>> {
    let mut answered = Vec::with_capacity(received.len());
    for id in received {
        if !expected.contains(id) || answered.contains(id) {
            return None;
        }
        answered.push(*id);
    }
    Some(
        expected
            .iter()
            .filter(|id| !answered.contains(id))
            .copied()
            .collect(),
    )
}

#[cfg(test)]
#[path = "../tests/relay/relay_lane.rs"]
mod tests;

#[cfg(test)]
pub(super) fn private_response_for_test(
    node: &NodeHost,
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    work: &WorkQueues,
    peer: PeerId,
    request_id: OutboundRequestId,
    response: PeerMessage,
) {
    handle_relay_response(node, swarm, state, work, peer, request_id, response);
}
