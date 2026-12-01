use super::{
    authority::ValidatorOverlayAuthority,
    behaviour::Behaviour,
    route_update::RouteUpdate,
    routes::{Members, RouteState, RouteTable},
    runner::{REJECT_PROTOCOL, REJECT_UNAVAILABLE, RunnerState, protocol_violation},
};
use crate::p2p::{
    codec::{ConsensusResponse, RouteRequest},
    invalid_data,
};
use libp2p::{
    PeerId, Swarm,
    request_response::{self, OutboundRequestId},
};
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};
use tenrai_primitives::Hash384;
use tracing::{debug, info};

const MIN_UPDATE_INTERVAL: Duration = Duration::from_millis(50);
const RETRY_DELAY: Duration = Duration::from_millis(250);
const REFRESH_INTERVAL: Duration = Duration::from_secs(15);

pub(super) struct RouteLane {
    table: Option<RouteTable>,
    validator_set_id: Hash384,
    sequence: u64,
    neighbours: HashMap<PeerId, Neighbour>,
    reported_missing: Option<(usize, usize)>,
}

struct Neighbour {
    index: usize,
    sent: Option<RouteState>,
    not_before: Instant,
    refresh_at: Instant,
    in_flight: Option<OutboundRequestId>,
    received: Option<u64>,
}

/// Members a neighbour has just started asking us for.
pub(super) struct NewRequest {
    pub(super) origins: Members,
    pub(super) aggregates: bool,
}

impl RouteLane {
    pub(super) fn new(
        authority: Option<&ValidatorOverlayAuthority>,
        local_validator: Option<Hash384>,
    ) -> Self {
        let mut lane = Self {
            table: None,
            validator_set_id: Hash384([0; 48]),
            sequence: 0,
            neighbours: HashMap::new(),
            reported_missing: None,
        };
        lane.reset(authority, local_validator, &[]);
        lane
    }

    pub(super) fn reset(
        &mut self,
        authority: Option<&ValidatorOverlayAuthority>,
        local_validator: Option<Hash384>,
        retained: &[PeerId],
    ) {
        self.neighbours.retain(|peer, _| retained.contains(peer));
        self.reported_missing = None;
        self.table = authority
            .zip(local_validator)
            .and_then(|(authority, local)| {
                self.validator_set_id = authority.validator_set_id();
                let index = authority
                    .members()
                    .iter()
                    .position(|member| member.validator_id() == local)?;
                RouteTable::new(index, authority.members().len())
            });
    }

    pub(super) fn authenticated(&mut self, peer: PeerId, index: usize, now: Instant) {
        let Some(table) = &mut self.table else {
            return;
        };
        table.link_up(index);
        let received = self
            .neighbours
            .get(&peer)
            .and_then(|current| current.received);
        self.neighbours.insert(
            peer,
            Neighbour {
                index,
                sent: None,
                not_before: now,
                refresh_at: now,
                in_flight: None,
                received,
            },
        );
    }

    pub(super) fn disconnected(&mut self, peer: &PeerId) {
        if let (Some(neighbour), Some(table)) = (self.neighbours.remove(peer), &mut self.table) {
            table.link_down(neighbour.index);
        }
    }

    pub(super) fn observe_rtt(&mut self, peer: &PeerId, rtt: Duration) {
        if let (Some(neighbour), Some(table)) = (self.neighbours.get(peer), &mut self.table) {
            table.observe_rtt(neighbour.index, rtt);
        }
    }

    /// Updates that arrive before the session is replayed are answered with a retry.
    pub(super) fn ready(&self, peer: &PeerId) -> bool {
        self.neighbours.contains_key(peer)
    }

    pub(super) fn wants(&self, peer: &PeerId, origin: Option<usize>, from: Option<usize>) -> bool {
        match (self.neighbours.get(peer), &self.table) {
            (Some(neighbour), Some(table)) => table.asks(neighbour.index, origin, from),
            _ => false,
        }
    }

    pub(super) fn sources_through(&self, peer: &PeerId) -> usize {
        match (self.neighbours.get(peer), &self.table) {
            (Some(neighbour), Some(table)) => table.sources_through(neighbour.index),
            _ => 1,
        }
    }

    fn receive(
        &mut self,
        peer: &PeerId,
        update: RouteUpdate,
    ) -> Result<Option<NewRequest>, &'static str> {
        let (Some(neighbour), Some(table)) = (self.neighbours.get_mut(peer), &mut self.table)
        else {
            return Ok(None);
        };
        if update.validator_set_id != self.validator_set_id {
            return Ok(None);
        }
        if update.state.reach.len() != table.size()
            || update.state.reach.get(neighbour.index) != Some(&0)
        {
            return Err("validator route update does not match the committee");
        }
        if neighbour
            .received
            .is_some_and(|received| update.sequence <= received)
        {
            return Ok(None);
        }
        neighbour.received = Some(update.sequence);
        let before = table.requested_by(neighbour.index);
        table.report(neighbour.index, update.state);
        let after = table.requested_by(neighbour.index);
        let origins = after.0.without(before.0);
        let aggregates = after.1 && !before.1;
        Ok((!origins.is_empty() || aggregates).then_some(NewRequest {
            origins,
            aggregates,
        }))
    }

    fn due(&mut self, now: Instant) -> Vec<(PeerId, RouteUpdate)> {
        let Some(table) = &self.table else {
            return Vec::new();
        };
        let mut due = Vec::new();
        for (peer, neighbour) in &mut self.neighbours {
            if neighbour.in_flight.is_some() || now < neighbour.not_before {
                continue;
            }
            let state = table.state_for(neighbour.index);
            if neighbour.sent.as_ref() == Some(&state) && now < neighbour.refresh_at {
                continue;
            }
            self.sequence = self.sequence.saturating_add(1);
            due.push((
                *peer,
                RouteUpdate {
                    validator_set_id: self.validator_set_id,
                    sequence: self.sequence,
                    state,
                },
            ));
        }
        due
    }

    fn sent(
        &mut self,
        peer: &PeerId,
        request_id: OutboundRequestId,
        state: RouteState,
        now: Instant,
    ) {
        if let Some(neighbour) = self.neighbours.get_mut(peer) {
            neighbour.in_flight = Some(request_id);
            neighbour.sent = Some(state);
            neighbour.not_before = now + MIN_UPDATE_INTERVAL;
            neighbour.refresh_at = now + REFRESH_INTERVAL;
        }
    }

    fn completed(
        &mut self,
        peer: &PeerId,
        request_id: OutboundRequestId,
        delivered: bool,
        now: Instant,
    ) {
        let Some(neighbour) = self.neighbours.get_mut(peer) else {
            return;
        };
        if neighbour.in_flight != Some(request_id) {
            return;
        }
        neighbour.in_flight = None;
        if !delivered {
            neighbour.sent = None;
            neighbour.not_before = now + RETRY_DELAY;
        }
    }

    /// Logs only when the counts change.
    fn report_missing(&mut self) {
        let Some(table) = &self.table else {
            return;
        };
        let missing = table.missing();
        let forwarded = missing
            .iter()
            .filter(|origin| !table.upstreams(*origin).is_empty())
            .count();
        let summary = (missing.len(), forwarded);
        if self.reported_missing == Some(summary) {
            return;
        }
        self.reported_missing = Some(summary);
        if missing.is_empty() {
            info!("validator overlay is connected to every committee member");
        } else {
            info!(
                direct = table.links().len(),
                forwarded,
                unreachable = missing.len() - forwarded,
                "validator overlay reaches some committee members through other validators"
            );
        }
    }
}

pub(super) fn authenticated(state: &mut RunnerState, peer: PeerId) {
    let Some(index) = state
        .authority
        .as_ref()
        .and_then(|authority| authority.index_of(&peer))
    else {
        return;
    };
    state.routes.authenticated(peer, index, Instant::now());
    state.consensus.attach_forwarding(peer);
    state.availability.attach_forwarding(peer);
}

pub(super) fn flush(swarm: &mut Swarm<Behaviour>, state: &mut RunnerState) {
    let now = Instant::now();
    for (peer, update) in state.routes.due(now) {
        let route_state = update.state.clone();
        let request_id = swarm
            .behaviour_mut()
            .routes
            .send_request(&peer, RouteRequest(update));
        state.routes.sent(&peer, request_id, route_state, now);
    }
    state.routes.report_missing();
}

pub(super) fn handle_route_event(
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    event: request_response::Event<RouteRequest, ConsensusResponse>,
) {
    let now = Instant::now();
    match event {
        request_response::Event::Message {
            peer,
            connection_id,
            message,
        } => match message {
            request_response::Message::Request {
                request, channel, ..
            } => {
                if !state.is_session(&peer, connection_id) || !state.routes.ready(&peer) {
                    respond(
                        swarm,
                        channel,
                        ConsensusResponse::Reject(REJECT_UNAVAILABLE),
                    );
                    return;
                }
                match state.routes.receive(&peer, request.0) {
                    Ok(request) => {
                        respond(swarm, channel, ConsensusResponse::Ack);
                        if let Some(request) = request {
                            state
                                .consensus
                                .catch_up(&peer, request.origins, request.aggregates);
                            state
                                .availability
                                .catch_up(&peer, request.origins, request.aggregates);
                        }
                    }
                    Err(reason) => {
                        respond(swarm, channel, ConsensusResponse::Reject(REJECT_PROTOCOL));
                        protocol_violation(swarm, state, peer, invalid_data(reason));
                    }
                }
            }
            request_response::Message::Response {
                request_id,
                response,
            } => {
                let delivered = matches!(response, ConsensusResponse::Ack);
                state.routes.completed(&peer, request_id, delivered, now);
            }
        },
        request_response::Event::OutboundFailure {
            peer,
            request_id,
            error,
            ..
        } => {
            // A new session resends any route update lost on the previous connection.
            if !matches!(error, request_response::OutboundFailure::ConnectionClosed) {
                debug!(peer = %peer, %error, "validator route update failed");
            }
            state.routes.completed(&peer, request_id, false, now);
        }
        request_response::Event::InboundFailure { peer, error, .. } => {
            debug!(peer = %peer, %error, "validator route update failed");
        }
        request_response::Event::ResponseSent { .. } => {}
    }
}

fn respond(
    swarm: &mut Swarm<Behaviour>,
    channel: request_response::ResponseChannel<ConsensusResponse>,
    response: ConsensusResponse,
) {
    if swarm
        .behaviour_mut()
        .routes
        .send_response(channel, response)
        .is_err()
    {
        debug!("validator route response channel was already closed");
    }
}
