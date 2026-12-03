#[path = "../consensus_relay.rs"]
pub(super) mod relay;

#[path = "../current_vote_replay.rs"]
mod current_vote_replay;
pub(super) use current_vote_replay::{reoffer_current_votes, reoffer_new_session};

pub(super) use relay::ConsensusRelay;
use relay::{ConsensusResponseLookup, InboundAdmission, RetryClass, RetryOutcome};

use super::{
    behaviour::Behaviour,
    forwarding::{Origin, consensus_origin, consensus_signed},
    runner::{
        REJECT_BUSY, REJECT_PROTOCOL, REJECT_UNAVAILABLE, RunnerState, disconnect_peer,
        protocol_violation,
    },
};
use crate::p2p::{
    codec::{ConsensusRequest, ConsensusResponse},
    consensus::{
        ConsensusChannelError, ConsensusEvent, ConsensusIngressDisposition, ConsensusIngressResult,
        ConsensusMessage,
    },
    host::NodeHost,
    invalid_data,
    metrics::MessageClass,
};
use libp2p::{
    PeerId, Swarm,
    request_response::{self, OutboundRequestId},
};
use std::{collections::HashSet, sync::Arc, time::Instant};
use tracing::debug;

pub(super) fn handle_consensus_event(
    node: &NodeHost,
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    event: request_response::Event<ConsensusRequest, ConsensusResponse>,
) {
    match event {
        request_response::Event::Message {
            peer,
            connection_id,
            message,
        } => match message {
            request_response::Message::Request {
                request, channel, ..
            } => {
                if !state.is_session(&peer, connection_id) {
                    send_response(
                        swarm,
                        channel,
                        ConsensusResponse::Reject(REJECT_UNAVAILABLE),
                    );
                    return;
                }
                match request {
                    ConsensusRequest::Message(message) => {
                        let message = Arc::unwrap_or_clone(message);
                        handle_request(node, swarm, state, peer, message, channel);
                    }
                    ConsensusRequest::Certificate(height) => {
                        answer_certificate_request(swarm, state, peer, height, channel);
                    }
                    ConsensusRequest::Holdings(report) => {
                        super::holdings_lane::answer(node, swarm, state, peer, report, channel);
                    }
                    ConsensusRequest::Abstention(abstention) => {
                        super::abstention_lane::answer(
                            node,
                            swarm,
                            state,
                            peer,
                            *abstention,
                            channel,
                        );
                    }
                }
            }
            request_response::Message::Response {
                request_id,
                response,
            } => {
                handle_response(swarm, state, peer, request_id, response);
                if state.holdings.height_due() {
                    super::holdings_lane::flush(node, swarm, state);
                }
            }
        },
        request_response::Event::OutboundFailure { request_id, .. }
            if state.certificate_requests.remove(&request_id)
                || state.holdings.answered(request_id)
                || state.abstentions.answered(request_id) => {}
        request_response::Event::OutboundFailure {
            peer,
            connection_id,
            request_id,
            error,
        } => match state.consensus.complete(peer, request_id) {
            ConsensusResponseLookup::Matched(queued)
                if super::runner::failed_on_duplicate(state, &peer, connection_id) =>
            {
                trace_proposal_delivery(
                    &queued.message,
                    peer,
                    Some(request_id),
                    "retry_connection",
                );
                defer_response(state, peer, queued, RetryClass::Busy);
            }
            ConsensusResponseLookup::Matched(queued) => {
                trace_proposal_delivery(&queued.message, peer, Some(request_id), "failed");
                debug!(peer = %peer, %error, "validator overlay consensus request failed");
                disconnect_peer(swarm, state, peer, false);
            }
            ConsensusResponseLookup::Missing => {}
            ConsensusResponseLookup::WrongPeer => protocol_violation(
                swarm,
                state,
                peer,
                invalid_data("consensus failure peer did not match its request"),
            ),
        },
        request_response::Event::InboundFailure { peer, error, .. } => {
            debug!(peer = %peer, %error, "validator overlay consensus request failed");
        }
        request_response::Event::ResponseSent { .. } => {}
    }
}

pub(super) fn queue_outbound(state: &mut RunnerState, message: ConsensusMessage) {
    let class = MessageClass::of_consensus(&message);
    let now = Instant::now();
    if !state.consensus.retain_local(message, now) {
        state.metrics.record_deferred(class);
        return;
    }
    refill_authenticated(state, now);
}

pub(super) fn authenticated(state: &mut RunnerState, peer: PeerId) {
    if !state.sessions.contains_key(&peer) {
        return;
    }
    state.consensus.authenticated(peer);
}

pub(super) fn flush_outbound(swarm: &mut Swarm<Behaviour>, state: &mut RunnerState) {
    let now = Instant::now();
    flush_due_outbound_at(swarm, state, now);
    refill_authenticated(state, now);
    flush_due_outbound_at(swarm, state, now);
}

pub(super) fn flush_due_outbound(swarm: &mut Swarm<Behaviour>, state: &mut RunnerState) {
    flush_due_outbound_at(swarm, state, Instant::now());
}

fn flush_due_outbound_at(swarm: &mut Swarm<Behaviour>, state: &mut RunnerState, now: Instant) {
    let authenticated = authenticated_peers(state);
    loop {
        let mut sent = false;
        for peer in state.consensus.outbound_peers(&authenticated, now) {
            let Some(queued) = state.consensus.next_outbound(peer, now) else {
                continue;
            };
            let request_id = swarm.behaviour_mut().consensus.send_request(
                &peer,
                ConsensusRequest::Message(Arc::clone(&queued.message)),
            );
            if let ConsensusMessage::Proposal(envelope) = queued.message.as_ref() {
                let body = envelope.proposal().body();
                debug!(
                    target: "tenrai_node::finality_timing",
                    height = body.height(),
                    view = body.view(),
                    candidate = %body.candidate_id(),
                    %peer,
                    %request_id,
                    "finality proposal sent"
                );
            }
            state.consensus.sent(peer, request_id, queued);
            sent = true;
        }
        if !sent {
            return;
        }
    }
}

pub(super) fn disconnected(state: &mut RunnerState, peer: PeerId) {
    state.consensus.remove_peer(peer);
    state.certificate_wants.forget(peer);
}

/// Asks a member that finalized the height this node still works on for its certificate; the
/// next one if the height is still open after the retry wait.
pub(super) fn request_certificate(swarm: &mut Swarm<Behaviour>, state: &mut RunnerState) {
    let Some((peer, height)) = state.certificate_wants.due(Instant::now()) else {
        return;
    };
    if !state.sessions.contains_key(&peer) {
        state.certificate_wants.forget(peer);
        return;
    }
    debug!(peer = %peer, height, "asking a validator for the certificate of a height it finalized");
    let request_id = swarm
        .behaviour_mut()
        .consensus
        .send_request(&peer, ConsensusRequest::Certificate(height));
    state.certificate_requests.insert(request_id);
}

/// A member's own message for a height shows it finalized every height below.
pub(super) fn note_member_height(
    state: &mut RunnerState,
    peer: PeerId,
    origin: Option<Origin>,
    height: u64,
    now: Instant,
) {
    let from = state
        .authority
        .as_ref()
        .and_then(|authority| authority.index_of(&peer));
    if from.is_some() && origin.and_then(|origin| origin.member()) == from {
        state.certificate_wants.saw(peer, height, now);
        super::abstention_lane::saw(state, peer, height);
    }
}

/// A member one height behind asks for the certificate of that height. It gets the one this node
/// keeps, at most once per retry wait, and nothing for a height this node does not keep.
fn answer_certificate_request(
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    peer: PeerId,
    height: u64,
    channel: request_response::ResponseChannel<ConsensusResponse>,
) {
    if !state.sessions.contains_key(&peer) {
        send_response(swarm, channel, ConsensusResponse::Reject(REJECT_PROTOCOL));
        return;
    }
    let now = Instant::now();
    let sources = state.routes.sources_through(&peer);
    if !state.consensus.take_inbound_slot(peer, sources, now) {
        state.metrics.record_rejected_busy(MessageClass::Control);
        send_response(swarm, channel, ConsensusResponse::Reject(REJECT_BUSY));
        return;
    }
    send_response(swarm, channel, ConsensusResponse::Ack);
    let Some(certificate) = state.kept_certificates.answer(peer, height, now) else {
        return;
    };
    if state
        .consensus
        .queue_to(peer, ConsensusMessage::Certificate(certificate), now)
    {
        flush_due_outbound_at(swarm, state, now);
    }
}

pub(super) fn handle_ingress_result(state: &mut RunnerState, result: ConsensusIngressResult) {
    let Some(pending) = state.consensus.complete_ingress(result.ticket()) else {
        return;
    };
    if !matches!(
        result.disposition(),
        ConsensusIngressDisposition::AcceptedForLocalProcessing | ConsensusIngressDisposition::Late
    ) {
        state.consensus.forget_ingress(&pending);
    }
    if !state
        .sessions
        .get(&pending.peer)
        .is_some_and(|session| session.matches_generation(pending.session_generation))
    {
        return;
    }
    if !matches!(
        result.disposition(),
        ConsensusIngressDisposition::AcceptedForLocalProcessing | ConsensusIngressDisposition::Late
    ) {
        debug!(peer = %pending.peer, ?result, "local finality did not retain a consensus message");
    }
}

pub(super) fn expire_ingress(state: &mut RunnerState, now: Instant) {
    state.consensus.expire_ingress(now);
}

fn refill_authenticated(state: &mut RunnerState, now: Instant) {
    let peers = authenticated_peers(state).into_iter().collect::<Vec<_>>();
    state.consensus.refill_replays(&peers, now);
    let Some(authority) = &state.authority else {
        return;
    };
    let routes = &state.routes;
    let committee = authority.committee();
    state.consensus.refill_forwarded(
        &peers,
        now,
        |peer, origin, from| routes.wants(peer, origin, from),
        |message| consensus_signed(message, committee),
    );
}

fn authenticated_peers(state: &RunnerState) -> HashSet<PeerId> {
    state.sessions.keys().copied().collect()
}

fn handle_request(
    node: &NodeHost,
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    peer: PeerId,
    message: ConsensusMessage,
    channel: request_response::ResponseChannel<ConsensusResponse>,
) {
    let Some(session_generation) = state
        .sessions
        .get(&peer)
        .map(|session| session.generation())
    else {
        send_response(swarm, channel, ConsensusResponse::Reject(REJECT_PROTOCOL));
        return;
    };
    let class = MessageClass::of_consensus(&message);
    let now = Instant::now();
    let Ok(id) = message.id() else {
        send_response(swarm, channel, ConsensusResponse::Reject(REJECT_PROTOCOL));
        protocol_violation(
            swarm,
            state,
            peer,
            invalid_data("consensus message could not be canonically identified"),
        );
        return;
    };
    trace_proposal_delivery(&message, peer, None, "received_by_overlay");
    let origin = state
        .authority
        .as_ref()
        .and_then(|authority| consensus_origin(&message, authority.committee()));
    note_member_height(state, peer, origin, message.position().1, now);
    let sources = state.routes.sources_through(&peer);
    let admission = match state.consensus.admit_inbound(peer, id, sources, now) {
        InboundAdmission::Known
            if !current_vote_replay::answer_handoff(node, state, peer, &message, now)
                && current_vote_replay::readmit_known_vote(
                    node, state, peer, id, &message, now,
                ) =>
        {
            InboundAdmission::New
        }
        admission => admission,
    };
    match admission {
        InboundAdmission::Known => {
            send_response(swarm, channel, ConsensusResponse::Ack);
        }
        InboundAdmission::Busy => {
            state.metrics.record_rejected_busy(class);
            send_response(swarm, channel, ConsensusResponse::Reject(REJECT_BUSY));
        }
        InboundAdmission::New => {
            if current_vote_replay::answer_handoff(node, state, peer, &message, now) {
                state.consensus.remember(id, now);
                send_response(swarm, channel, ConsensusResponse::Ack);
                return;
            }
            let Some(ticket) = state
                .consensus
                .reserve_ingress(peer, session_generation, now)
            else {
                state.metrics.record_rejected_busy(class);
                send_response(swarm, channel, ConsensusResponse::Reject(REJECT_BUSY));
                return;
            };
            let forwardable = forwardable(state, &peer, &message);
            let proposal = match &message {
                ConsensusMessage::Proposal(envelope) => Some(envelope.proposal().body()),
                _ => None,
            };
            match node.admit_consensus(ConsensusEvent { ticket, message }) {
                Ok(()) => {
                    if let Some(body) = proposal {
                        debug!(
                            target: "tenrai_node::finality_timing",
                            height = body.height(),
                            view = body.view(),
                            candidate = %body.candidate_id(),
                            %peer,
                            "finality proposal received"
                        );
                    }
                    state.consensus.remember_ingress(ticket, id, now);
                    send_response(swarm, channel, ConsensusResponse::Ack);
                    if let Some(forward) = forwardable {
                        state.consensus.keep_for_forwarding(
                            id,
                            forward.message,
                            forward.bytes,
                            forward.origin,
                            forward.from,
                            now,
                        );
                    }
                }
                Err(ConsensusChannelError::Full) => {
                    state.consensus.cancel_ingress(ticket);
                    state.metrics.record_rejected_busy(class);
                    send_response(swarm, channel, ConsensusResponse::Reject(REJECT_BUSY));
                }
                Err(ConsensusChannelError::Unavailable) => {
                    state.consensus.cancel_ingress(ticket);
                    send_response(
                        swarm,
                        channel,
                        ConsensusResponse::Reject(REJECT_UNAVAILABLE),
                    );
                }
                Err(ConsensusChannelError::Invalid) => {
                    state.consensus.cancel_ingress(ticket);
                    send_response(swarm, channel, ConsensusResponse::Reject(REJECT_PROTOCOL));
                    protocol_violation(
                        swarm,
                        state,
                        peer,
                        invalid_data("consensus message failed local admission"),
                    );
                }
            }
        }
    }
}

struct Forwardable {
    message: Arc<ConsensusMessage>,
    bytes: usize,
    origin: Option<usize>,
    from: Option<usize>,
}

/// Messages of another committee are not forwarded.
fn forwardable(
    state: &RunnerState,
    peer: &PeerId,
    message: &ConsensusMessage,
) -> Option<Forwardable> {
    let authority = state.authority.as_ref()?;
    let origin = consensus_origin(message, authority.committee())?;
    let bytes = message.encoded_len().ok()?;
    Some(Forwardable {
        message: Arc::new(message.clone()),
        bytes,
        origin: origin.member(),
        from: authority.index_of(peer),
    })
}

fn handle_response(
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    peer: PeerId,
    request_id: OutboundRequestId,
    response: ConsensusResponse,
) {
    // The peer sends a certificate in a separate request.
    // A reply to this request or a holdings report is just an acknowledgement.
    if state.certificate_requests.remove(&request_id)
        || state.holdings.answered(request_id)
        || state.abstentions.answered(request_id)
    {
        return;
    }
    match state.consensus.complete(peer, request_id) {
        ConsensusResponseLookup::Matched(queued) => {
            let stage = match response {
                ConsensusResponse::Ack => "acknowledged",
                ConsensusResponse::Reject(REJECT_BUSY) => "retry_busy",
                ConsensusResponse::Reject(REJECT_UNAVAILABLE) => "retry_unavailable",
                ConsensusResponse::Reject(_) => "rejected",
            };
            trace_proposal_delivery(&queued.message, peer, Some(request_id), stage);
            match response {
                ConsensusResponse::Ack => state.consensus.acknowledge(peer, queued),
                ConsensusResponse::Reject(REJECT_BUSY) => {
                    defer_response(state, peer, queued, RetryClass::Busy)
                }
                ConsensusResponse::Reject(REJECT_UNAVAILABLE) => {
                    defer_response(state, peer, queued, RetryClass::Unavailable)
                }
                ConsensusResponse::Reject(REJECT_PROTOCOL) => protocol_violation(
                    swarm,
                    state,
                    peer,
                    invalid_data("validator peer rejected a locally valid consensus message"),
                ),
                ConsensusResponse::Reject(code) => {
                    protocol_violation(
                        swarm,
                        state,
                        peer,
                        invalid_data("validator peer returned an unknown consensus response"),
                    );
                    debug!(peer = %peer, code, "validator peer rejected a consensus message");
                }
            }
        }
        // libp2p delivers replies only to locally opened requests.
        // Here the local session has ended, for example after a connection replacement.
        ConsensusResponseLookup::Missing => {
            debug!(peer = %peer, "validator peer answered a consensus request given up here");
        }
        ConsensusResponseLookup::WrongPeer => protocol_violation(
            swarm,
            state,
            peer,
            invalid_data("consensus response peer did not match its request"),
        ),
    }
}

fn trace_proposal_delivery(
    message: &ConsensusMessage,
    peer: PeerId,
    request_id: Option<OutboundRequestId>,
    stage: &'static str,
) {
    if let ConsensusMessage::Proposal(envelope) = message {
        let body = envelope.proposal().body();
        debug!(
            target: "tenrai_node::finality_timing",
            height = body.height(),
            view = body.view(),
            candidate = %body.candidate_id(),
            %peer,
            ?request_id,
            stage,
            "finality proposal delivery"
        );
    }
}

fn defer_response(
    state: &mut RunnerState,
    peer: PeerId,
    queued: relay::QueuedConsensus,
    class: RetryClass,
) {
    match state.consensus.retry(peer, queued, class, Instant::now()) {
        RetryOutcome::Scheduled => {}
        RetryOutcome::Expired => {
            debug!(peer = %peer, "validator consensus retry expired");
        }
        RetryOutcome::Exhausted => {
            debug!(peer = %peer, "validator consensus retry exceeded its retained byte budget");
        }
        RetryOutcome::ReplayRequired => {
            debug!(peer = %peer, "validator consensus retry lost its active session");
        }
    }
}

fn send_response(
    swarm: &mut Swarm<Behaviour>,
    channel: request_response::ResponseChannel<ConsensusResponse>,
    response: ConsensusResponse,
) {
    if swarm
        .behaviour_mut()
        .consensus
        .send_response(channel, response)
        .is_err()
    {
        debug!("validator overlay consensus response channel was already closed");
    }
}

#[cfg(test)]
#[path = "../tests/consensus_lane.rs"]
mod tests;

#[cfg(test)]
#[path = "../tests/consensus_fairness.rs"]
mod fairness_tests;

#[cfg(test)]
#[path = "../tests/consensus_heights.rs"]
mod heights_tests;
