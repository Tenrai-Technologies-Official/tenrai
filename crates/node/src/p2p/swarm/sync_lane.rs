use super::runner::mark;
use super::{
    behaviour::Behaviour,
    relay::RelayFetch,
    relay_lane::queue_live_work,
    request_tracker::{
        ExpectedRelayResponse, PendingKind, PendingRequest, ProtocolLane, RequestTracker,
        ResponseLookupError,
    },
    runner::{
        REJECT_BUSY, REJECT_INCOMPATIBLE, REJECT_PROTOCOL, REJECT_UNAVAILABLE, Refused,
        RunnerState, WorkQueues, ahead_probe_answered, ahead_probe_failed, disconnect_peer,
        handle_sync_fault, maybe_emit_history_recovery_after_empty_range, protocol_violation,
        refusal_of, request_alternate_sync, request_peer_list, request_preferred_range,
        reserve_sync_response, send_response,
    },
    session::{
        CONFLICTING_FINALIZED_HEAD, CutRangeAcceptance, Deferred, PeerSession, WorkResponse,
        WorkTicket,
    },
    sync_rate::HEADER_BYTES,
    work::{ResponseRoute, Work, start_work},
};
use crate::p2p::{
    compact_work::LiveWork,
    host::{HostError, NodeHost},
    node_auth::NodeIdentityId,
};
use libp2p::{
    PeerId, Swarm,
    request_response::{self, OutboundRequestId},
    swarm::ConnectionId,
};
use tenrai_primitives::Hash384;
use tracing::{debug, warn};

use super::super::{
    codec::{WireRequest, WireResponse},
    invalid_data,
    metrics::MessageClass,
    wire::{Hello, PeerMessage},
};

mod responses;
pub(in crate::p2p::swarm) use responses::*;

/// A history request that waits for its identity's serve worker.
pub(super) struct HeldHistoryRequest {
    pub(super) peer: PeerId,
    request: PeerMessage,
    channel: request_response::ResponseChannel<WireResponse>,
    held_at: std::time::Instant,
}

/// Answers the held history requests whose identity has a free serve worker again.
pub(super) fn serve_waiting_history(
    node: &NodeHost,
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    work: &WorkQueues,
) {
    while let Some(held) = state.take_waiting_history() {
        debug!(
            peer = %held.peer,
            millis = held.held_at.elapsed().as_millis(),
            "public swarm takes up a history request that waited for its serve worker"
        );
        handle_sync_request(
            node,
            swarm,
            state,
            work,
            held.peer,
            held.request,
            held.channel,
        );
    }
}

/// A peer on another history of rules for this chain is refused like any incompatible peer.
fn peer_rules(node: &NodeHost, remote: Hello) -> std::io::Result<()> {
    node.check_peer_rules(remote.rules)
        .map_err(|_| invalid_data("peer follows other rules for this chain"))
}

fn historical_request_class(request: &PeerMessage) -> MessageClass {
    match request {
        PeerMessage::GetCuts { .. } => MessageClass::CutRange,
        PeerMessage::GetWork { .. } | PeerMessage::GetPrivateItems { .. } => MessageClass::WorkBody,
        _ => unreachable!("only historical requests have a serving class"),
    }
}

fn release_historical_worker(state: &mut RunnerState, identity: NodeIdentityId) {
    let released = state.release_historical_sync_worker(identity);
    debug_assert!(released, "historical sync worker must be owned");
}

pub(super) fn handle_sync_event(
    node: &NodeHost,
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    work: &WorkQueues,
    event: request_response::Event<WireRequest, WireResponse>,
) {
    if let request_response::Event::Message { peer, .. } = &event {
        super::runner::note_heard(state, *peer);
    }
    match event {
        request_response::Event::Message {
            peer,
            connection_id,
            message,
        } => match message {
            request_response::Message::Request {
                request, channel, ..
            } => {
                if matches!(request.0, PeerMessage::Hello(_)) {
                    super::runner::adopt_duplicate(node, swarm, state, peer, connection_id);
                }
                handle_sync_request(node, swarm, state, work, peer, request.0, channel)
            }
            request_response::Message::Response {
                request_id,
                response,
            } => handle_sync_response(node, swarm, state, work, peer, request_id, response.0),
        },
        request_response::Event::OutboundFailure {
            peer,
            connection_id,
            request_id,
            error,
        } => handle_sync_failure(node, swarm, state, peer, connection_id, request_id, &error),
        request_response::Event::InboundFailure { peer, error, .. } => {
            if !matches!(error, request_response::InboundFailure::ConnectionClosed) {
                debug!(peer = %peer, %error, "public swarm sync request failed");
            }
        }
        request_response::Event::ResponseSent { .. } => {}
    }
}

fn handle_sync_request(
    node: &NodeHost,
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    work: &WorkQueues,
    peer: PeerId,
    request: PeerMessage,
    channel: request_response::ResponseChannel<WireResponse>,
) {
    let historical_request = matches!(
        &request,
        PeerMessage::GetCuts { .. }
            | PeerMessage::GetWork { .. }
            | PeerMessage::GetPrivateItems { .. }
    );
    // Queue pipelined history requests to keep reads serial per node identity.
    let (request, channel) = if historical_request && !state.historical_worker_free_for(peer) {
        match state.hold_history_request(HeldHistoryRequest {
            peer,
            request,
            channel,
            held_at: std::time::Instant::now(),
        }) {
            None => return,
            Some(held) => (held.request, held.channel),
        }
    } else {
        (request, channel)
    };
    let route = ResponseRoute::Sync(channel);
    {
        let Some(session) = state.sessions.get_mut(&peer) else {
            send_response(swarm, route, PeerMessage::Reject(REJECT_PROTOCOL));
            return;
        };
        if !session.node_authenticated() {
            send_response(swarm, route, PeerMessage::Reject(REJECT_PROTOCOL));
            protocol_violation(
                swarm,
                state,
                peer,
                invalid_data("peer used the sync protocol before node authentication"),
            );
            return;
        }
        if !session.is_authenticated() && !matches!(&request, PeerMessage::Hello(_)) {
            // Same race as the relay lane: refuse, do not judge.
            send_response(swarm, route, PeerMessage::Reject(REJECT_UNAVAILABLE));
            return;
        }
    }
    if historical_request && !state.admit_historical_sync_request(peer) {
        let class = historical_request_class(&request);
        node.metrics().record_rejected_busy(class);
        debug!(peer = %peer, "public swarm refused history: the peer used up its serve budget");
        send_response(swarm, route, PeerMessage::Reject(REJECT_BUSY));
        return;
    }
    // Historical reads use separate workers and byte budgets so replay can
    // continue while serving peers under load or disk pressure.
    let historical_worker = if historical_request {
        let Some(identity) = state.reserve_historical_sync_worker(peer) else {
            let class = historical_request_class(&request);
            node.metrics().record_rejected_busy(class);
            debug!(peer = %peer, "public swarm refused history: its low-priority workers are busy");
            send_response(swarm, route, PeerMessage::Reject(REJECT_BUSY));
            return;
        };
        Some(identity)
    } else {
        None
    };
    if !state.sessions.contains_key(&peer) {
        if let Some(identity) = historical_worker {
            release_historical_worker(state, identity);
        }
        return;
    }
    // Historical responses are bounded separately from control traffic.
    let inbound_admitted = matches!(&request, PeerMessage::GetWork { .. })
        || state
            .sessions
            .get_mut(&peer)
            .is_some_and(|session| session.take_inbound_request().is_ok());
    if !inbound_admitted {
        if let Some(identity) = historical_worker {
            release_historical_worker(state, identity);
        }
        debug!(peer = %peer, "public swarm refused a request: the peer used up its request budget");
        send_response(swarm, route, PeerMessage::Reject(REJECT_BUSY));
        return;
    }

    match request {
        PeerMessage::Hello(remote) => {
            let Some(session) = state.sessions.get_mut(&peer) else {
                return;
            };
            let Some(node_identity) = session.node_identity() else {
                send_response(swarm, route, PeerMessage::Reject(REJECT_PROTOCOL));
                protocol_violation(
                    swarm,
                    state,
                    peer,
                    invalid_data("peer completed node authentication without an identity"),
                );
                return;
            };
            let status = match node.try_sync_status() {
                Ok(status) => status,
                Err(HostError::Busy) => {
                    debug!(peer = %peer, "public swarm deferred its status response while local state is busy");
                    send_response(swarm, route, PeerMessage::Reject(REJECT_BUSY));
                    return;
                }
                Err(error) => {
                    debug!(peer = %peer, %error, "public swarm could not build a local status response");
                    send_response(swarm, route, PeerMessage::Reject(REJECT_UNAVAILABLE));
                    return;
                }
            };
            let response = PeerMessage::Hello(super::runner::hello_at(
                node,
                status,
                state.advertises_catching_up_at(node, status.head.height()),
            ));
            let Some(session) = state.sessions.get_mut(&peer) else {
                return;
            };
            let accepted = match peer_rules(node, remote) {
                Ok(()) => session.accept_hello_at_head(status.head, remote),
                Err(error) => Err(error.into()),
            };
            match accepted {
                Ok(history_gap) => {
                    state.discovery.authenticate(peer, node_identity);
                    if let Some((height, history_floor, storage)) =
                        session.remote_history_capability()
                    {
                        state.discovery.observe_history_capability(
                            peer,
                            node_identity,
                            height,
                            history_floor,
                            storage,
                        );
                    }
                    let request_peers = session.request_peer_exchange();
                    if session.request_greeting() {
                        state.relay.greet_later(peer);
                    }
                    if let Ok(chain) = node.chain_store() {
                        crate::p2p::bootstrap_server::acknowledge_transfer(
                            chain,
                            node_identity,
                            remote.height,
                            remote.tip,
                        );
                    }
                    send_response(swarm, route, response);
                    request_preferred_range(node, swarm, state);
                    if history_gap {
                        mark!(state, Some(peer), "HistoryGap", String::new());
                        request_alternate_sync(node, swarm, state);
                    }
                    if request_peers {
                        request_peer_list(swarm, state, peer);
                    }
                }
                Err(super::session::SyncFault::Local(error)) => {
                    debug!(peer = %peer, %error, "public swarm could not read local state during the status handshake");
                    send_response(swarm, route, PeerMessage::Reject(REJECT_UNAVAILABLE));
                }
                Err(super::session::SyncFault::FinalizedHeadConflict) => {
                    send_response(swarm, route, PeerMessage::Reject(REJECT_INCOMPATIBLE));
                    protocol_violation(
                        swarm,
                        state,
                        peer,
                        invalid_data(CONFLICTING_FINALIZED_HEAD),
                    );
                }
                Err(super::session::SyncFault::Peer(_)) => {
                    send_response(swarm, route, PeerMessage::Reject(REJECT_INCOMPATIBLE));
                    disconnect_peer(swarm, state, peer);
                }
            }
        }
        PeerMessage::GetCuts {
            from_height,
            from_cut_id,
            maximum,
        } => {
            let identity = historical_worker.expect("historical request reserves a worker");
            let serving = state
                .sessions
                .get_mut(&peer)
                .is_some_and(PeerSession::start_serving_range);
            if !serving {
                release_historical_worker(state, identity);
                mark!(state, Some(peer), "ServeRangeBusy", String::new());
                debug!(peer = %peer, "public swarm refused a cut range: this peer already has a range in flight");
                node.metrics().record_rejected_busy(MessageClass::CutRange);
                send_response(swarm, route, PeerMessage::Reject(REJECT_BUSY));
                return;
            }
            let Ok(permit) = work.history_serve.clone().try_acquire_owned() else {
                if let Some(session) = state.sessions.get_mut(&peer) {
                    let generation = session.generation();
                    let _ = session.finish_serving_range(generation);
                }
                release_historical_worker(state, identity);
                mark!(state, Some(peer), "ServeRangeBusy", String::new());
                debug!(peer = %peer, "public swarm refused a cut range: every history worker is busy");
                node.metrics().record_rejected_busy(MessageClass::CutRange);
                send_response(swarm, route, PeerMessage::Reject(REJECT_BUSY));
                return;
            };
            let Some(reservation) = reserve_sync_response(state, peer) else {
                if let Some(session) = state.sessions.get_mut(&peer) {
                    let generation = session.generation();
                    let _ = session.finish_serving_range(generation);
                }
                release_historical_worker(state, identity);
                mark!(state, Some(peer), "ServeRangeBusy", String::new());
                debug!(peer = %peer, "public swarm refused a cut range: the response budget is used up");
                node.metrics().record_rejected_busy(MessageClass::CutRange);
                send_response(swarm, route, PeerMessage::Reject(REJECT_BUSY));
                return;
            };
            debug!(peer = %peer, from_height, maximum, "public swarm takes a cut range request");
            start_work(
                node.clone(),
                Work::Cuts {
                    peer,
                    channel: route,
                    reservation: reservation.with_historical_worker(),
                    from_height,
                    from_cut_id,
                    maximum,
                },
                permit,
                work.completions.clone(),
            );
        }
        PeerMessage::GetWork { ids } => {
            let identity = historical_worker.expect("historical request reserves a worker");
            let serving = state
                .sessions
                .get_mut(&peer)
                .is_some_and(PeerSession::start_serving_historical_body);
            if !serving {
                release_historical_worker(state, identity);
                mark!(
                    state,
                    Some(peer),
                    "ServeBusy",
                    format!("ids={} peer", ids.len())
                );
                debug!(peer = %peer, "public swarm refused work bodies: this peer already has bodies in flight");
                node.metrics().record_rejected_busy(MessageClass::WorkBody);
                send_response(swarm, route, PeerMessage::Reject(REJECT_BUSY));
                return;
            }
            let Ok(permit) = work.history_serve.clone().try_acquire_owned() else {
                if let Some(session) = state.sessions.get_mut(&peer) {
                    session.stop_serving_historical_body();
                }
                release_historical_worker(state, identity);
                mark!(
                    state,
                    Some(peer),
                    "ServeBusy",
                    format!("ids={} pool", ids.len())
                );
                debug!(peer = %peer, "public swarm refused work bodies: every history worker is busy");
                node.metrics().record_rejected_busy(MessageClass::WorkBody);
                send_response(swarm, route, PeerMessage::Reject(REJECT_BUSY));
                return;
            };
            let Some(reservation) = reserve_sync_response(state, peer) else {
                if let Some(session) = state.sessions.get_mut(&peer) {
                    session.stop_serving_historical_body();
                }
                release_historical_worker(state, identity);
                mark!(
                    state,
                    Some(peer),
                    "ServeBusy",
                    format!("ids={} response-budget", ids.len())
                );
                debug!(peer = %peer, "public swarm refused work bodies: the response budget is used up");
                node.metrics().record_rejected_busy(MessageClass::WorkBody);
                send_response(swarm, route, PeerMessage::Reject(REJECT_BUSY));
                return;
            };
            mark!(
                state,
                Some(peer),
                "ServeWork",
                format!(
                    "ids={} free={}",
                    ids.len(),
                    work.history_serve.available_permits()
                )
            );
            start_work(
                node.clone(),
                Work::Bodies {
                    peer,
                    channel: route,
                    reservation: reservation.with_historical_worker(),
                    ids,
                },
                permit,
                work.completions.clone(),
            );
        }
        // A node that replays history asks for the private items of its cuts as for bodies.
        PeerMessage::GetPrivateItems { ids } => {
            let identity = historical_worker.expect("historical request reserves a worker");
            #[cfg(test)]
            if busy_for_private_items(*swarm.local_peer_id()) {
                release_historical_worker(state, identity);
                debug!(peer = %peer, "public swarm refused private items: a test holds them busy");
                send_response(swarm, route, PeerMessage::Reject(REJECT_BUSY));
                return;
            }
            let serving = state
                .sessions
                .get_mut(&peer)
                .is_some_and(PeerSession::start_serving_historical_body);
            let admitted = match serving {
                true => work.history_serve.clone().try_acquire_owned().ok(),
                false => None,
            }
            .and_then(|permit| Some((permit, reserve_sync_response(state, peer)?)));
            let Some((permit, reservation)) = admitted else {
                if serving && let Some(session) = state.sessions.get_mut(&peer) {
                    session.stop_serving_historical_body();
                }
                release_historical_worker(state, identity);
                debug!(peer = %peer, "public swarm refused private items: the history budget is used up");
                node.metrics().record_rejected_busy(MessageClass::WorkBody);
                send_response(swarm, route, PeerMessage::Reject(REJECT_BUSY));
                return;
            };
            start_work(
                node.clone(),
                Work::PrivateItems {
                    peer,
                    channel: route,
                    reservation: reservation.with_historical_worker(),
                    ids,
                },
                permit,
                work.completions.clone(),
            );
        }
        PeerMessage::GetPeers => {
            // A reconnect gives the peer a fresh budget before this side forgot the old one;
            // asking early costs one refusal, nothing more.
            let admitted = state
                .sessions
                .get_mut(&peer)
                .is_some_and(|session| session.take_peer_exchange_request().is_ok());
            if !admitted {
                send_response(swarm, route, PeerMessage::Reject(REJECT_BUSY));
                return;
            }
            send_response(
                swarm,
                route,
                PeerMessage::Peers(state.discovery.advertisements(peer)),
            );
        }
        PeerMessage::Ping(nonce) => send_response(swarm, route, PeerMessage::Pong(nonce)),
        _ => {
            send_response(swarm, route, PeerMessage::Reject(REJECT_PROTOCOL));
            protocol_violation(
                swarm,
                state,
                peer,
                invalid_data("peer used a relay message on the sync protocol"),
            );
        }
    }
}

/// For tests: the provider, by its peer ID, that serves this many more private item requests
/// before it answers busy to every one, as a provider under load does. No other node is touched.
#[cfg(test)]
pub(crate) static PRIVATE_ITEMS_BEFORE_BUSY: std::sync::Mutex<Option<(PeerId, u32)>> =
    std::sync::Mutex::new(None);

#[cfg(test)]
fn busy_for_private_items(provider: PeerId) -> bool {
    let mut held = PRIVATE_ITEMS_BEFORE_BUSY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match held.as_mut() {
        Some((holder, 0)) if *holder == provider => true,
        Some((holder, served)) if *holder == provider => {
            *served -= 1;
            false
        }
        _ => false,
    }
}
