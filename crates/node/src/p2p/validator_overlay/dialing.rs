use super::{authority::ValidatorOverlayMember, behaviour::Behaviour, runner::RunnerState};
use crate::p2p::{
    links,
    swarm::is_public_discovery_address,
    transport::DIRECT_CONNECTION_TIMEOUT,
    validator_address::{AddressKind, address_kind},
};
use libp2p::{
    Multiaddr, PeerId, Swarm,
    multiaddr::Protocol,
    swarm::{DialError, dial_opts::DialOpts},
};
use std::time::{Duration, Instant};
use tenrai_primitives::Hash384;
use tracing::debug;

const DIAL_RETRY_BASE: Duration = Duration::from_secs(1);
// Retry unavailable members at this interval so they can rejoin promptly.
const DIAL_RETRY_MAX: Duration = Duration::from_secs(15);
const ANSWER_DIAL_DELAY: Duration = Duration::from_secs(5);
const DIRECT_RETRY: Duration = Duration::from_secs(60);

pub(super) struct DialBackoff {
    pub(super) failures: u8,
    next_attempt: Instant,
}

struct Reach {
    direct: Vec<Multiaddr>,
    circuits: Vec<Multiaddr>,
    registered: bool,
}

impl Reach {
    fn is_empty(&self) -> bool {
        self.direct.is_empty() && self.circuits.is_empty()
    }
}

/// Of two members that both answer, the lower validator ID dials first.
pub(super) fn dial_missing(swarm: &mut Swarm<Behaviour>, state: &mut RunnerState) {
    let (Some(authority), Some(local_validator)) = (&state.authority, state.local_validator) else {
        return;
    };
    let local_peer = *swarm.local_peer_id();
    let reachable = authority
        .endpoint(&local_peer)
        .is_some_and(|member| !member.addresses().is_empty())
        || state
            .book
            .record(&local_validator)
            .is_some_and(|record| !record.addresses().is_empty());
    let targets = authority
        .members()
        .iter()
        .filter(|member| member.validator_id() != local_validator)
        .map(|member| {
            (
                *member.peer_id(),
                member.validator_id(),
                reach(state, member, &local_peer),
            )
        })
        .filter(|(_, _, reach)| !reach.is_empty())
        .collect::<Vec<_>>();
    let now = Instant::now();
    for (peer, validator, reach) in targets {
        if let Some(session) = state.sessions.get(&peer) {
            state.missing_since.remove(&peer);
            if session.relayed() && !reach.direct.is_empty() {
                try_direct(swarm, state, peer, reach.direct, now);
            }
            continue;
        }
        let first = !reachable || local_validator < validator;
        let missing_since = *state.missing_since.entry(peer).or_insert(now);
        if !first && now.saturating_duration_since(missing_since) < ANSWER_DIAL_DELAY {
            continue;
        }
        if !dial_is_due(state, &peer, now) {
            continue;
        }
        // A registered route is dialed alone; an announced address may sit behind a closed
        // port, so the relay runs beside it.
        let direct_failed = state
            .dial_backoff
            .get(&peer)
            .is_some_and(|backoff| backoff.failures > 0);
        note_dial_started(state, peer, now);
        let relayed = !reach.circuits.is_empty() && (!reach.registered || direct_failed);
        if !reach.direct.is_empty() {
            start(
                swarm,
                state,
                peer,
                validator,
                links::dial(peer, reach.direct),
                now,
            );
        }
        if relayed {
            start(
                swarm,
                state,
                peer,
                validator,
                links::dial_relayed(peer, reach.circuits),
                now,
            );
        }
    }
}

fn reach(state: &RunnerState, member: &ValidatorOverlayMember, local_peer: &PeerId) -> Reach {
    let peer = *member.peer_id();
    let mut reach = Reach {
        direct: member.addresses().to_vec(),
        circuits: Vec::new(),
        registered: !member.addresses().is_empty(),
    };
    let Some(record) = state.book.record(&member.validator_id()) else {
        return reach;
    };
    for address in record.addresses() {
        if !state.allow_private && !is_public_discovery_address(address) {
            continue;
        }
        let full = address.clone().with(Protocol::P2p(peer));
        match address_kind(address) {
            Some(AddressKind::Direct) if !reach.direct.contains(&full) => reach.direct.push(full),
            Some(AddressKind::Circuit(relay)) if relay != *local_peer => reach.circuits.push(full),
            _ => {}
        }
    }
    reach
}

fn start(
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    peer: PeerId,
    validator: Hash384,
    dial: DialOpts,
    now: Instant,
) {
    match swarm.dial(dial) {
        Ok(()) | Err(DialError::DialPeerConditionFalse(_)) => {}
        Err(error) => {
            debug!(validator = %validator, error = links::reason(&error), "validator overlay dial was not started");
            let _ = note_dial_failure(state, peer, now);
        }
    }
}

fn try_direct(
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    peer: PeerId,
    direct: Vec<Multiaddr>,
    now: Instant,
) {
    if state
        .direct_retry
        .get(&peer)
        .is_some_and(|retry_at| *retry_at > now)
    {
        return;
    }
    state.direct_retry.insert(peer, now + DIRECT_RETRY);
    let _ = swarm.dial(links::dial_beside_relay(peer, direct));
}

fn dial_is_due(state: &RunnerState, peer: &PeerId, now: Instant) -> bool {
    state
        .dial_backoff
        .get(peer)
        .is_none_or(|entry| entry.next_attempt <= now)
}

/// The failures so far stay: the wait doubles until a connection to the member succeeds.
fn note_dial_started(state: &mut RunnerState, peer: PeerId, now: Instant) {
    let entry = state.dial_backoff.entry(peer).or_insert(DialBackoff {
        failures: 0,
        next_attempt: now,
    });
    entry.next_attempt = now + DIRECT_CONNECTION_TIMEOUT;
}

/// Returns how many dials to the member failed in a row.
pub(super) fn note_dial_failure(state: &mut RunnerState, peer: PeerId, now: Instant) -> u8 {
    let entry = state.dial_backoff.entry(peer).or_insert(DialBackoff {
        failures: 0,
        next_attempt: now,
    });
    entry.failures = entry.failures.saturating_add(1).min(6);
    let delay = DIAL_RETRY_BASE.saturating_mul(1_u32 << entry.failures);
    entry.next_attempt = now + delay.min(DIAL_RETRY_MAX);
    entry.failures
}
