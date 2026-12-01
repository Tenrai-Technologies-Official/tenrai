use super::{
    abstention_lane::{self, AbstentionLane},
    announce::Announcer,
    authority::ValidatorOverlayAuthority,
    availability_lane::{self, AvailabilityRelay},
    behaviour::{Behaviour, BehaviourEvent},
    consensus_lane::{self, ConsensusRelay},
    dialing::{self, DialBackoff},
    gate::CommitteeGate,
    holdings_lane::{self, HOLDINGS_INTERVAL, HoldingsLane},
    reach,
    relays::Relays,
    route_lane::{self, RouteLane},
};
use crate::p2p::{
    availability::{AvailabilityIngressResultInbox, AvailabilityOutbox},
    certificate_wants::{self, CertificateWants, KeptCertificates},
    consensus::{ConsensusIngressResultInbox, ConsensusOutbox},
    host::{NodeHost, host_error},
    links,
    node_auth::NodeIdentityId,
    overlay_hints::RelayHint,
    validator_address::AddressBook,
};
use futures_util::StreamExt;
use libp2p::{
    Multiaddr, PeerId, Swarm,
    request_response::OutboundRequestId,
    swarm::{ConnectionId, SwarmEvent},
};
use std::{
    collections::{HashMap, HashSet},
    io,
    sync::Arc,
    time::{Duration, Instant},
};
use tenrai_primitives::Hash384;
use tenrai_traidag::RuleSchedule;
use tokio::time::{self, MissedTickBehavior};
use tracing::{debug, info, warn};

const REPAIR_INTERVAL: Duration = Duration::from_secs(1);
const CONSENSUS_RETRY_INTERVAL: Duration = Duration::from_millis(100);

pub(super) const REJECT_PROTOCOL: u8 = 2;
pub(super) const REJECT_BUSY: u8 = 3;
pub(super) const REJECT_UNAVAILABLE: u8 = 4;

pub(super) struct OverlayReach {
    pub(super) listen_addrs: Vec<Multiaddr>,
    pub(super) allow_private: bool,
    pub(super) announcer: Option<Announcer>,
}

pub(super) struct FinalityLanes {
    pub(super) consensus_outbox: ConsensusOutbox,
    pub(super) consensus_results: ConsensusIngressResultInbox,
    pub(super) availability_outbox: AvailabilityOutbox,
    pub(super) availability_results: AvailabilityIngressResultInbox,
}

/// Runs the direct, committee-bound transport for finality traffic.
pub(crate) async fn run(
    node: NodeHost,
    swarm: &mut Swarm<Behaviour>,
    local_identity: NodeIdentityId,
    gate: Arc<CommitteeGate>,
    overlay_reach: OverlayReach,
    lanes: FinalityLanes,
) -> io::Result<()> {
    let FinalityLanes {
        mut consensus_outbox,
        mut consensus_results,
        mut availability_outbox,
        mut availability_results,
    } = lanes;
    let local_peer = *swarm.local_peer_id();
    let authority = authority_for(&node)?;
    let local_validator = authority.local_validator(&local_peer, local_identity);
    let mut state = RunnerState::new(
        &node,
        authority,
        local_validator,
        local_identity,
        gate,
        overlay_reach,
    )?;
    match local_validator {
        Some(validator) => info!(validator = %validator, "validator overlay is ready"),
        None => info!("validator overlay waits until this node's endpoint is in the committee"),
    }

    let mut hints = node.overlay_hints().subscribe();
    let mut book_changes = state.book.subscribe();
    reach::hints_changed(swarm, &mut state, hints.borrow_and_update().clone());
    dialing::dial_missing(swarm, &mut state);
    let mut cuts = node.subscribe_cuts();
    let mut repair_tick = time::interval(REPAIR_INTERVAL);
    repair_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut consensus_retry_tick = time::interval(CONSENSUS_RETRY_INTERVAL);
    let mut own_vote_reoffer_due = Instant::now();
    consensus_retry_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut work = node.subscribe_work();
    let mut holdings_tick = time::interval(HOLDINGS_INTERVAL);
    holdings_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            event = swarm.select_next_some() => {
                handle_swarm_event(&node, swarm, &mut state, event);
                route_lane::flush(swarm, &mut state);
                consensus_lane::flush_outbound(swarm, &mut state);
                availability_lane::flush_outbound(swarm, &mut state);
            }
            outbound = consensus_outbox.recv() => match outbound {
                Some(message) => {
                    consensus_lane::queue_outbound(&mut state, message.into_inner());
                    consensus_lane::flush_due_outbound(swarm, &mut state);
                }
                None => return Err(io::Error::other("validator overlay consensus outbox closed")),
            },
            result = consensus_results.recv() => match result {
                Some(result) => consensus_lane::handle_ingress_result(&mut state, result.into_inner()),
                None => return Err(io::Error::other("validator overlay consensus result receiver closed")),
            },
            outbound = availability_outbox.recv() => match outbound {
                Some(message) => {
                    availability_lane::queue_outbound(&mut state, message.into_inner());
                    availability_lane::flush_due_outbound(swarm, &mut state);
                }
                None => return Err(io::Error::other("validator overlay availability outbox closed")),
            },
            result = availability_results.recv() => match result {
                Some(result) => availability_lane::handle_ingress_result(&mut state, result.into_inner()),
                None => return Err(io::Error::other("validator overlay availability result receiver closed")),
            },
            cut = cuts.recv() => match cut {
                Ok(cut) => {
                    // The messages of the cut just finalized stay one cut longer for stragglers.
                    let height = cut.candidate.commitment().height();
                    state.consensus.forget_heights_before(height);
                    state.availability.forget_heights_before(height);
                    let wait = state.certificate_wait(height.saturating_add(1));
                    state.certificate_wants.finalized(height, wait);
                    state.kept_certificates.keep(height, cut.certificate, wait);
                    if refresh_authority(&node, swarm, &mut state) {
                        own_vote_reoffer_due = Instant::now();
                    }
                    holdings_lane::flush(&node, swarm, &mut state);
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(count)) => {
                    warn!(count, "validator overlay cut subscription lagged; refreshing authority");
                    if refresh_authority(&node, swarm, &mut state) {
                        own_vote_reoffer_due = Instant::now();
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return Ok(()),
            },
            changed = hints.changed() => {
                changed.map_err(|_| io::Error::other("validator overlay relay hints closed"))?;
                let current = hints.borrow_and_update().clone();
                reach::hints_changed(swarm, &mut state, current);
            }
            changed = book_changes.changed() => {
                changed.map_err(|_| io::Error::other("validator overlay address book closed"))?;
                book_changes.mark_unchanged();
                reach::book_changed(swarm, &mut state);
            }
            _ = repair_tick.tick() => {
                state.duplicates.close_overdue(swarm, Instant::now());
                consensus_lane::expire_ingress(&mut state, Instant::now());
                availability_lane::expire_ingress(&mut state, Instant::now());
                reach::tick(&node, swarm, &mut state);
                dialing::dial_missing(swarm, &mut state);
                route_lane::flush(swarm, &mut state);
                consensus_lane::flush_outbound(swarm, &mut state);
                availability_lane::flush_outbound(swarm, &mut state);
            }
            held = work.recv() => match held {
                Ok(work) => state.holdings.held(work.header.block_id()),
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => state.holdings.resend_pool(),
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return Ok(()),
            },
            _ = holdings_tick.tick() => {
                holdings_lane::flush(&node, swarm, &mut state);
                abstention_lane::flush(&node, swarm, &mut state);
            }
            _ = consensus_retry_tick.tick() => {
                let now = Instant::now();
                if now >= own_vote_reoffer_due && consensus_lane::reoffer_current_votes(&node, &mut state, now) {
                    own_vote_reoffer_due = now.checked_add(Duration::from_secs(5)).unwrap_or(now);
                }
                consensus_lane::request_certificate(swarm, &mut state);
                route_lane::flush(swarm, &mut state);
                consensus_lane::flush_due_outbound(swarm, &mut state);
                availability_lane::flush_due_outbound(swarm, &mut state);
            }
        }
    }
}

fn certificate_wait_at(rules: RuleSchedule, height: u64) -> Duration {
    certificate_wants::wait_for(
        rules
            .at(height)
            .operating_work()
            .rate()
            .target_cut_interval_millis(),
    )
}

pub(super) struct RunnerState {
    pub(super) sessions: HashMap<PeerId, ValidatorSession>,
    next_generation: u64,
    pub(super) authority: Option<ValidatorOverlayAuthority>,
    pub(super) local_validator: Option<Hash384>,
    local_identity: NodeIdentityId,
    pub(super) gate: Arc<CommitteeGate>,
    pub(super) dial_backoff: HashMap<PeerId, DialBackoff>,
    pub(super) missing_since: HashMap<PeerId, Instant>,
    pub(super) direct_retry: HashMap<PeerId, Instant>,
    pub(super) consensus: ConsensusRelay,
    pub(super) availability: AvailabilityRelay,
    /// When to ask whom for a certificate this node lacks.
    pub(super) certificate_wants: CertificateWants<PeerId>,
    /// The certificates of the last finalized heights, for members that ask.
    pub(super) kept_certificates: KeptCertificates<PeerId>,
    pub(super) certificate_requests: HashSet<OutboundRequestId>,
    pub(super) holdings: HoldingsLane,
    pub(super) abstentions: AbstentionLane,
    rules: RuleSchedule,
    pub(super) routes: RouteLane,
    pub(super) metrics: Arc<crate::p2p::metrics::SwarmMetrics>,
    pub(super) duplicates: links::Duplicates,
    pub(super) book: Arc<AddressBook>,
    pub(super) relays: Relays,
    pub(super) announcer: Option<Announcer>,
    pub(super) relay_hints: Vec<RelayHint>,
    pub(super) public_address: Option<Multiaddr>,
    pub(super) upnp_addresses: Vec<Multiaddr>,
    pub(super) listen_addrs: Vec<Multiaddr>,
    pub(super) allow_private: bool,
}

/// A connection that already proved the member's registered ML-DSA identity in its handshake.
pub(super) struct ValidatorSession {
    generation: u64,
    connection: ConnectionId,
    outbound: bool,
    relayed: bool,
    since: Instant,
}

impl ValidatorSession {
    pub(super) const fn generation(&self) -> u64 {
        self.generation
    }

    pub(super) const fn matches_generation(&self, generation: u64) -> bool {
        self.generation == generation
    }

    pub(super) const fn relayed(&self) -> bool {
        self.relayed
    }
}

/// A request failed on a duplicate connection that is being closed, not on the session's own.
pub(super) fn failed_on_duplicate(
    state: &RunnerState,
    peer: &PeerId,
    connection: ConnectionId,
) -> bool {
    state
        .sessions
        .get(peer)
        .is_some_and(|session| session.connection != connection)
}

impl RunnerState {
    pub(super) fn new(
        node: &NodeHost,
        authority: ValidatorOverlayAuthority,
        local_validator: Option<Hash384>,
        local_identity: NodeIdentityId,
        gate: Arc<CommitteeGate>,
        overlay_reach: OverlayReach,
    ) -> io::Result<Self> {
        let rules = node.rules().map_err(host_error)?;
        let book = node.validator_addresses();
        book.set_committee(authority.committee());
        node.set_abstention_committee(authority.committee());
        gate.set(local_validator.is_some().then(|| authority.clone()));
        let routes = RouteLane::new(Some(&authority), local_validator);
        let finalized = node.try_head().map_or(0, |head| head.height());
        let wait = certificate_wait_at(rules, finalized.saturating_add(1));
        Ok(Self {
            sessions: HashMap::new(),
            next_generation: 1,
            authority: Some(authority),
            local_validator,
            local_identity,
            gate,
            dial_backoff: HashMap::new(),
            missing_since: HashMap::new(),
            direct_retry: HashMap::new(),
            consensus: ConsensusRelay::new(rules),
            availability: AvailabilityRelay::new(rules),
            certificate_wants: CertificateWants::new(finalized, wait),
            kept_certificates: KeptCertificates::new(wait),
            certificate_requests: HashSet::new(),
            holdings: HoldingsLane::default(),
            abstentions: AbstentionLane::default(),
            rules,
            routes,
            metrics: node.metrics(),
            duplicates: links::Duplicates::default(),
            book,
            relays: Relays::default(),
            announcer: overlay_reach.announcer,
            relay_hints: Vec::new(),
            public_address: None,
            upnp_addresses: Vec::new(),
            listen_addrs: overlay_reach.listen_addrs,
            allow_private: overlay_reach.allow_private,
        })
    }

    /// How long a lagging member waits before it asks for the certificate of `height`.
    fn certificate_wait(&self, height: u64) -> Duration {
        certificate_wait_at(self.rules, height)
    }

    fn accepts_peer(&self, peer: &PeerId) -> bool {
        self.local_validator.is_some()
            && self
                .authority
                .as_ref()
                .is_some_and(|authority| authority.endpoint(peer).is_some())
    }

    pub(super) fn is_session(&self, peer: &PeerId, connection: ConnectionId) -> bool {
        self.sessions
            .get(peer)
            .is_some_and(|session| session.connection == connection)
    }
}

pub(super) fn handle_swarm_event(
    node: &NodeHost,
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    event: SwarmEvent<BehaviourEvent>,
) {
    match event {
        SwarmEvent::ConnectionEstablished {
            peer_id,
            connection_id,
            endpoint,
            ..
        } => {
            let outbound = endpoint.is_dialer();
            if !state.accepts_peer(&peer_id) {
                // Only links this validator opened to a relay stay.
                if outbound && !endpoint.is_relayed() && state.relays.is_relay(&peer_id) {
                    state.relays.connected(connection_id, peer_id);
                } else {
                    swarm.close_connection(connection_id);
                }
                return;
            }
            let relayed = endpoint.is_relayed();
            if let Some(session) = state.sessions.get(&peer_id) {
                let local = *swarm.local_peer_id();
                // Both ends see the relay, so both keep the same link.
                let keep_new = match (session.relayed, relayed) {
                    (true, false) => true,
                    (false, true) => false,
                    _ => links::keeps_new(
                        &local,
                        &peer_id,
                        session.outbound,
                        outbound,
                        session.since.elapsed(),
                    ),
                };
                if !keep_new {
                    state.duplicates.close(swarm, connection_id, outbound);
                    return;
                }
                if session.relayed && !relayed {
                    debug!(peer = %peer_id, "validator overlay reached a member directly instead of through a relay");
                }
                let (replaced, replaced_outbound) = (session.connection, session.outbound);
                remove_peer(state, peer_id);
                state.duplicates.close(swarm, replaced, replaced_outbound);
            }
            let Some(generation) = next_session_generation(state) else {
                swarm.close_connection(connection_id);
                return;
            };
            state.sessions.insert(
                peer_id,
                ValidatorSession {
                    generation,
                    connection: connection_id,
                    outbound,
                    relayed,
                    since: Instant::now(),
                },
            );
            state.dial_backoff.remove(&peer_id);
            state.missing_since.remove(&peer_id);
            seed_session(state, peer_id);
            consensus_lane::reoffer_new_session(node, state, peer_id, Instant::now());
        }
        SwarmEvent::ConnectionClosed {
            peer_id,
            connection_id,
            ..
        } => {
            state.duplicates.closed(connection_id);
            if state.relays.disconnected(connection_id) {
                return;
            }
            if state.is_session(&peer_id, connection_id) {
                remove_peer(state, peer_id);
            }
        }
        SwarmEvent::Behaviour(BehaviourEvent::Consensus(event)) => {
            consensus_lane::handle_consensus_event(node, swarm, state, event);
        }
        SwarmEvent::Behaviour(BehaviourEvent::Availability(event)) => {
            availability_lane::handle_availability_event(node, swarm, state, event);
        }
        SwarmEvent::Behaviour(BehaviourEvent::Routes(event)) => {
            route_lane::handle_route_event(swarm, state, event);
        }
        SwarmEvent::Behaviour(BehaviourEvent::Ping(event)) => match event.result {
            Ok(rtt) => state.routes.observe_rtt(&event.peer, rtt),
            Err(libp2p::ping::Failure::Unsupported) => {}
            // A TCP link that died without a goodbye would otherwise block the member's
            // reconnect for as long as the OS keeps retransmitting.
            Err(error) => {
                debug!(peer = %event.peer, %error, "validator overlay closes a silent connection");
                swarm.close_connection(event.connection);
            }
        },
        SwarmEvent::Behaviour(BehaviourEvent::RelayClient(event)) => {
            reach::relay_client_event(event);
        }
        SwarmEvent::Behaviour(BehaviourEvent::Upnp(event)) => reach::upnp_event(state, event),
        SwarmEvent::Behaviour(BehaviourEvent::Limits(event)) => match event {},
        SwarmEvent::Behaviour(BehaviourEvent::Sources(event)) => match event {},
        SwarmEvent::NewListenAddr {
            listener_id,
            address,
        } => reach::listen_addr(state, listener_id, &address),
        SwarmEvent::ExpiredListenAddr {
            listener_id,
            address,
        } => reach::expired_addr(state, listener_id, &address),
        SwarmEvent::ListenerClosed {
            listener_id,
            reason,
            ..
        } => reach::listener_closed(swarm, state, listener_id, reason),
        SwarmEvent::IncomingConnectionError { error, .. } => {
            debug!(
                error = links::reason(&error),
                "validator overlay connection attempt ended"
            );
        }
        SwarmEvent::OutgoingConnectionError { peer_id, error, .. } => {
            let failures = peer_id
                .filter(|peer| state.accepts_peer(peer))
                .map(|peer| dialing::note_dial_failure(state, peer, Instant::now()));
            // A member that is down is retried with growing waits; its first failure says why.
            if failures.is_none_or(|failures| failures == 1) {
                debug!(
                    error = links::reason(&error),
                    "validator overlay connection attempt ended"
                );
            }
        }
        _ => {}
    }
}

fn refresh_authority(
    node: &NodeHost,
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
) -> bool {
    let authority = match authority_for(node) {
        Ok(authority) => Some(authority),
        Err(error) => {
            warn!(%error, "validator overlay has no complete signed authority for the successor committee");
            None
        }
    };
    install_authority(node, swarm, state, authority)
}

fn install_authority(
    node: &NodeHost,
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    authority: Option<ValidatorOverlayAuthority>,
) -> bool {
    let local_peer = *swarm.local_peer_id();
    let local = authority
        .as_ref()
        .and_then(|next| next.local_validator(&local_peer, state.local_identity));
    if let Some(next) = &authority {
        node.set_abstention_committee(next.committee());
    }
    let unchanged = match (&state.authority, &authority) {
        (Some(current), Some(next)) => {
            current.validator_set_id() == next.validator_set_id()
                && current.members_root() == next.members_root()
        }
        (None, None) => true,
        _ => false,
    };
    if unchanged && local == state.local_validator {
        return false;
    }

    state
        .gate
        .set(authority.clone().filter(|_| local.is_some()));
    let previous = state.authority.take();
    let continuing = previous
        .as_ref()
        .zip(authority.as_ref())
        .filter(|(old, next)| {
            local.is_some()
                && local == state.local_validator
                && old.retains_session(next, &local_peer)
        });
    let mut retained = Vec::new();
    for peer in state.sessions.keys().copied().collect::<Vec<_>>() {
        if continuing.is_some_and(|(old, next)| old.retains_session(next, &peer))
            && swarm.is_connected(&peer)
            && let Some(generation) = next_session_generation(state)
        {
            state
                .sessions
                .get_mut(&peer)
                .expect("selected session")
                .generation = generation;
            state.certificate_wants.forget(peer);
            retained.push(peer);
        } else {
            disconnect_peer(swarm, state, peer, false);
        }
    }

    state.consensus.reset_for_authority_change();
    state.availability.reset_for_authority_change();
    state.holdings = HoldingsLane::default();
    state.abstentions = AbstentionLane::default();
    state.certificate_requests.clear();
    state.routes.reset(authority.as_ref(), local, &retained);
    if let Some(next) = &authority {
        state.book.set_committee(next.committee());
    }
    state.authority = authority;
    state.local_validator = local;
    state.dial_backoff.clear();
    state.missing_since.clear();
    state.direct_retry.clear();
    for peer in retained {
        seed_session(state, peer);
    }
    if let Some(validator) = local {
        info!(validator = %validator, "validator overlay authority changed");
        dialing::dial_missing(swarm, state);
        route_lane::flush(swarm, state);
    } else if state.authority.is_some() {
        warn!("local validator identity is not active in the successor committee");
    }
    true
}

fn seed_session(state: &mut RunnerState, peer: PeerId) {
    consensus_lane::authenticated(state, peer);
    availability_lane::authenticated(state, peer);
    route_lane::authenticated(state, peer);
    holdings_lane::authenticated(state, peer);
}

pub(super) fn authority_for(node: &NodeHost) -> io::Result<ValidatorOverlayAuthority> {
    let committee = node.successor_committee().map_err(host_error)?;
    ValidatorOverlayAuthority::from_committee(&committee)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))
}

pub(super) fn protocol_violation(
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    peer: PeerId,
    error: io::Error,
) {
    warn!(peer = %peer, %error, "validator overlay peer violated the protocol");
    disconnect_peer(swarm, state, peer, true);
}

pub(super) fn disconnect_peer(
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    peer: PeerId,
    violation: bool,
) {
    state.metrics.record_disconnect(violation);
    remove_peer(state, peer);
    let _ = swarm.disconnect_peer_id(peer);
}

fn remove_peer(state: &mut RunnerState, peer: PeerId) {
    state.sessions.remove(&peer);
    state.routes.disconnected(&peer);
    consensus_lane::disconnected(state, peer);
    availability_lane::disconnected(state, peer);
    holdings_lane::disconnected(state, peer);
    abstention_lane::disconnected(state, peer);
}

pub(super) fn next_session_generation(state: &mut RunnerState) -> Option<u64> {
    let generation = state.next_generation;
    state.next_generation = generation.checked_add(1)?;
    Some(generation)
}

#[cfg(test)]
#[path = "tests/runner_transport.rs"]
mod transport_tests;

#[cfg(test)]
#[path = "tests/overlay_mesh.rs"]
mod mesh_tests;

#[cfg(test)]
#[path = "tests/overlay_readdress.rs"]
mod readdress_tests;

#[cfg(test)]
#[path = "tests/overlay_relay.rs"]
mod relay_tests;
