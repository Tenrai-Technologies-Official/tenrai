#[path = "../availability_relay.rs"]
mod relay;

pub(super) use relay::AvailabilityRelay;
use relay::{AvailabilityResponseLookup, InboundAdmission, RetryClass, RetryOutcome};

use super::{
    behaviour::Behaviour,
    forwarding::{availability_origin, availability_signed},
    runner::{
        REJECT_BUSY, REJECT_PROTOCOL, REJECT_UNAVAILABLE, RunnerState, disconnect_peer,
        protocol_violation,
    },
};
use crate::p2p::{
    availability::{
        AvailabilityChannelError, AvailabilityEvent, AvailabilityIngressDisposition,
        AvailabilityIngressResult, AvailabilityMessage, AvailabilityOutbound,
        AvailabilityRecipients,
    },
    codec::{AvailabilityRequest, ConsensusResponse},
    host::NodeHost,
    invalid_data,
    metrics::MessageClass,
};
use libp2p::{
    PeerId, Swarm,
    request_response::{self, OutboundRequestId},
};
use std::{collections::HashSet, time::Instant};
use tracing::debug;

pub(super) fn handle_availability_event(
    node: &NodeHost,
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    event: request_response::Event<AvailabilityRequest, ConsensusResponse>,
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
                handle_request(node, swarm, state, peer, request.0, channel);
            }
            request_response::Message::Response {
                request_id,
                response,
            } => handle_response(swarm, state, peer, request_id, response),
        },
        request_response::Event::OutboundFailure {
            peer,
            connection_id,
            request_id,
            error,
        } => match state.availability.complete(peer, request_id) {
            AvailabilityResponseLookup::Matched(queued)
                if super::runner::failed_on_duplicate(state, &peer, connection_id) =>
            {
                defer_response(state, peer, queued, RetryClass::Busy);
            }
            AvailabilityResponseLookup::Matched(_) => {
                debug!(peer = %peer, %error, "validator overlay availability request failed");
                disconnect_peer(swarm, state, peer, false);
            }
            AvailabilityResponseLookup::Missing => {}
            AvailabilityResponseLookup::WrongPeer => protocol_violation(
                swarm,
                state,
                peer,
                invalid_data("availability failure peer did not match its request"),
            ),
        },
        request_response::Event::InboundFailure { peer, error, .. } => {
            debug!(peer = %peer, %error, "validator overlay availability request failed");
        }
        request_response::Event::ResponseSent { .. } => {}
    }
}

pub(super) fn queue_outbound(state: &mut RunnerState, outbound: AvailabilityOutbound) {
    let class = MessageClass::of_availability(&outbound.message);
    let now = Instant::now();
    let AvailabilityOutbound { message, to } = outbound;
    let members = match to {
        AvailabilityRecipients::Committee => Vec::new(),
        AvailabilityRecipients::Members(members) => members,
    };
    // Use normal forwarding for members without a direct session.
    // Other validators can relay the message to them.
    let mut to_everyone = members.is_empty();
    for member in members {
        let session = state
            .authority
            .as_ref()
            .and_then(|authority| authority.peer_of(member))
            .filter(|peer| state.sessions.contains_key(peer));
        match session {
            Some(peer) => {
                if !state.availability.queue_to(peer, message.clone(), now) {
                    state.metrics.record_deferred(class);
                }
            }
            None => to_everyone = true,
        }
    }
    if !to_everyone {
        return;
    }
    if !state.availability.retain_local(message, now) {
        state.metrics.record_deferred(class);
        return;
    }
    refill_authenticated(state, now);
}

pub(super) fn authenticated(state: &mut RunnerState, peer: PeerId) {
    if !state.sessions.contains_key(&peer) {
        return;
    }
    state.availability.authenticated(peer);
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
        for peer in state.availability.outbound_peers(&authenticated, now) {
            let Some(queued) = state.availability.next_outbound(peer, now) else {
                continue;
            };
            let request_id = swarm
                .behaviour_mut()
                .availability
                .send_request(&peer, AvailabilityRequest((*queued.message).clone()));
            if let AvailabilityMessage::Proposal(proposal) = &*queued.message {
                debug!(
                    peer = %peer,
                    height = proposal.outcome().context().target_height(),
                    view = proposal.view(),
                    "validator overlay sent an availability proposal"
                );
            }
            state.availability.sent(peer, request_id, queued);
            sent = true;
        }
        if !sent {
            return;
        }
    }
}

pub(super) fn disconnected(state: &mut RunnerState, peer: PeerId) {
    state.availability.remove_peer(peer);
}

pub(super) fn handle_ingress_result(state: &mut RunnerState, result: AvailabilityIngressResult) {
    let now = Instant::now();
    let Some(completion) = state.availability.handle_ingress_result(result, now) else {
        return;
    };
    if !completion.accepted {
        if result.disposition() == AvailabilityIngressDisposition::Rejected {
            debug!(peer = %completion.peer, ?result, "local finality rejected an availability message");
        }
        return;
    }
    let session_current = state
        .sessions
        .get(&completion.peer)
        .is_some_and(|session| session.matches_generation(completion.session_generation));
    if !session_current {
        debug!(peer = %completion.peer, "availability message completed after its peer disconnected");
    }
    refill_authenticated(state, now);
}

pub(super) fn expire_ingress(state: &mut RunnerState, now: Instant) {
    state.availability.expire(now);
}

fn refill_authenticated(state: &mut RunnerState, now: Instant) {
    let peers = authenticated_peers(state).into_iter().collect::<Vec<_>>();
    state.availability.refill_replays(&peers, now);
    let Some(authority) = &state.authority else {
        return;
    };
    let routes = &state.routes;
    let committee = authority.committee();
    state.availability.refill_forwarded(
        &peers,
        now,
        |peer, origin, from| routes.wants(peer, origin, from),
        |message| availability_signed(message, committee),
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
    message: AvailabilityMessage,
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
    let class = MessageClass::of_availability(&message);
    let now = Instant::now();
    if let AvailabilityMessage::Proposal(proposal) = &message {
        debug!(
            peer = %peer,
            height = proposal.outcome().context().target_height(),
            view = proposal.view(),
            "validator overlay received an availability proposal"
        );
    }
    let origin = state
        .authority
        .as_ref()
        .and_then(|authority| availability_origin(&message, authority.committee()));
    super::consensus_lane::note_member_height(state, peer, origin, message.target_height(), now);
    let sources = state.routes.sources_through(&peer);
    match state
        .availability
        .admit_inbound(peer, &message, sources, now)
    {
        InboundAdmission::Known => {
            send_response(swarm, channel, ConsensusResponse::Ack);
        }
        InboundAdmission::Busy => {
            state.metrics.record_rejected_busy(class);
            send_response(swarm, channel, ConsensusResponse::Reject(REJECT_BUSY));
        }
        InboundAdmission::New => {
            let Some(ticket) =
                state
                    .availability
                    .reserve_ingress(peer, session_generation, &message, now)
            else {
                state.metrics.record_rejected_busy(class);
                send_response(swarm, channel, ConsensusResponse::Reject(REJECT_BUSY));
                return;
            };
            let forwardable = state.authority.as_ref().and_then(|authority| {
                availability_origin(&message, authority.committee())
                    .map(|origin| (message.clone(), origin.member(), authority.index_of(&peer)))
            });
            match node.admit_availability(AvailabilityEvent { ticket, message }) {
                Ok(()) => {
                    send_response(swarm, channel, ConsensusResponse::Ack);
                    if let Some((message, origin, from)) = forwardable {
                        state
                            .availability
                            .keep_for_forwarding(&message, origin, from, now);
                    }
                }
                Err(AvailabilityChannelError::Full) => {
                    state.availability.cancel_ingress(ticket);
                    state.metrics.record_rejected_busy(class);
                    send_response(swarm, channel, ConsensusResponse::Reject(REJECT_BUSY));
                }
                Err(AvailabilityChannelError::Unavailable) => {
                    state.availability.cancel_ingress(ticket);
                    send_response(
                        swarm,
                        channel,
                        ConsensusResponse::Reject(REJECT_UNAVAILABLE),
                    );
                }
                Err(AvailabilityChannelError::Invalid) => {
                    state.availability.cancel_ingress(ticket);
                    send_response(swarm, channel, ConsensusResponse::Reject(REJECT_PROTOCOL));
                    protocol_violation(
                        swarm,
                        state,
                        peer,
                        invalid_data("availability message failed local admission"),
                    );
                }
            }
        }
    }
}

fn handle_response(
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    peer: PeerId,
    request_id: OutboundRequestId,
    response: ConsensusResponse,
) {
    match state.availability.complete(peer, request_id) {
        AvailabilityResponseLookup::Matched(queued) => match response {
            ConsensusResponse::Ack => state.availability.acknowledge(peer, queued),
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
                invalid_data("validator peer rejected a locally valid availability message"),
            ),
            ConsensusResponse::Reject(code) => {
                protocol_violation(
                    swarm,
                    state,
                    peer,
                    invalid_data("validator peer returned an unknown availability response"),
                );
                debug!(peer = %peer, code, "validator peer rejected an availability message");
            }
        },
        // As with consensus requests: an answer this node no longer tracks was dropped here.
        AvailabilityResponseLookup::Missing => {
            debug!(peer = %peer, "validator peer answered an availability request given up here");
        }
        AvailabilityResponseLookup::WrongPeer => protocol_violation(
            swarm,
            state,
            peer,
            invalid_data("availability response peer did not match its request"),
        ),
    }
}

fn defer_response(
    state: &mut RunnerState,
    peer: PeerId,
    queued: relay::QueuedAvailability,
    class: RetryClass,
) {
    match state
        .availability
        .retry(peer, queued, class, Instant::now())
    {
        RetryOutcome::Scheduled => {}
        RetryOutcome::Expired => {
            debug!(peer = %peer, "validator availability retry expired");
        }
        RetryOutcome::Exhausted => {
            debug!(peer = %peer, "validator availability retry exceeded its retained byte budget");
        }
        RetryOutcome::ReplayRequired => {
            debug!(peer = %peer, "validator availability retry lost its active session");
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
        .availability
        .send_response(channel, response)
        .is_err()
    {
        debug!("validator overlay availability response channel was already closed");
    }
}
