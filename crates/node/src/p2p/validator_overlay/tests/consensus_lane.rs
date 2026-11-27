use super::{
    ConsensusRelay,
    relay::{
        INBOUND_WINDOW, InboundBudget, OutboundQueue, RETAINED_MESSAGE_TTL, RetryClass,
        RetryOutcome, SEEN_MESSAGE_TTL, SeenMessages,
    },
};
use crate::p2p::consensus::{
    ConsensusIngressDisposition, ConsensusIngressResult, ConsensusMessage, ConsensusTrafficLimits,
};
use crate::p2p::{
    codec::{ConsensusCodec, ConsensusRequest, validator_consensus_protocol_for_chain},
    consensus::ConsensusWireLimits,
    metrics::SwarmMetrics,
};
use libp2p::{
    PeerId,
    request_response::{Behaviour, Config, OutboundRequestId, ProtocolSupport},
};
use std::{
    collections::HashSet,
    sync::Arc,
    time::{Duration, Instant},
};
use tenrai_primitives::Hash384;
use tenrai_traidag::{Network, VOTE_BYTES, Vote};

fn peer() -> PeerId {
    PeerId::random()
}

fn message() -> Arc<ConsensusMessage> {
    Arc::new(ConsensusMessage::Vote(
        Vote::from_bytes(&[0; VOTE_BYTES]).expect("zeroed vote is structurally canonical"),
    ))
}

fn queue(
    outbox: &mut OutboundQueue,
    peer: PeerId,
    id: Hash384,
    message: Arc<ConsensusMessage>,
    bytes: usize,
    now: Instant,
) -> bool {
    outbox.push(
        peer,
        id,
        message,
        bytes,
        now.checked_add(RETAINED_MESSAGE_TTL).unwrap_or(now),
        now,
    )
}

fn profile(network: Network) -> tenrai_traidag::ConsensusProfile {
    crate::p2p::load_fixture::profile_for(network)
}

fn authenticate_and_fill(relay: &mut ConsensusRelay, peer: PeerId, now: Instant) {
    relay.authenticated(peer);
    relay.refill_replays(&[peer], now);
}

fn cuts_in(window_millis: u64, profile: tenrai_traidag::ConsensusProfile) -> u64 {
    let cadence = u64::from(profile.operating_work().rate().target_cut_interval_millis());
    window_millis.div_ceil(cadence)
}

fn consensus_id(index: u64) -> Hash384 {
    let mut bytes = [0_u8; 48];
    bytes[..8].copy_from_slice(&index.to_le_bytes());
    Hash384(bytes)
}

fn request_id(message: ConsensusMessage) -> OutboundRequestId {
    let profile = profile(Network::Mainnet);
    let mut behaviour = Behaviour::with_codec(
        ConsensusCodec::new(
            ConsensusWireLimits::for_rules(profile.into()),
            SwarmMetrics::new(),
        ),
        [(
            validator_consensus_protocol_for_chain(Hash384([7; 48])),
            ProtocolSupport::Full,
        )],
        Config::default(),
    );
    behaviour.send_request(&peer(), ConsensusRequest::Message(Arc::new(message)))
}

fn assert_profile_vote_volume(network: Network, expected_rate_limit: u16) {
    let profile = profile(network);
    let limits = ConsensusTrafficLimits::for_rules(profile.into());
    let votes = cuts_in(60_000, profile) * 2;
    let seen_votes = cuts_in(5 * 60_000, profile)
        * u64::from(profile.committee_limits().max_active_validators)
        * 2;

    assert_eq!(limits.inbound_messages_per_window(), expected_rate_limit);
    assert!(u64::from(limits.inbound_messages_per_window()) >= votes);
    assert!(limits.seen_messages() >= usize::try_from(seen_votes).unwrap());

    let started = Instant::now();
    let mut budget = InboundBudget::new(limits.inbound_messages_per_window());
    for _ in 0..votes {
        assert!(budget.take(started));
    }
    while budget.take(started) {}
    assert!(!budget.take(started));

    let mut seen = SeenMessages::new(limits.seen_messages(), SEEN_MESSAGE_TTL);
    for index in 0..seen_votes {
        seen.insert(consensus_id(index), started);
    }
    assert!(seen.contains(consensus_id(0), started + Duration::from_secs(5 * 60 - 1)));
}

#[test]
fn mainnet_admits_one_minute_of_honest_two_phase_votes() {
    assert_profile_vote_volume(Network::Mainnet, 192);
}

#[test]
fn testnet100_admits_one_minute_of_honest_two_phase_votes() {
    assert_profile_vote_volume(Network::Testnet100, 320);
}

#[test]
fn inbound_budget_resets_only_after_its_window() {
    let started = Instant::now();
    let mut budget = InboundBudget {
        started,
        used: 7,
        maximum: 7,
    };

    assert!(!budget.take(started + INBOUND_WINDOW - Duration::from_nanos(1)));
    assert!(budget.take(started + INBOUND_WINDOW));
}

#[test]
fn seen_messages_are_bounded_and_expire() {
    let started = Instant::now();
    let mut seen = SeenMessages::new(2, Duration::from_secs(10));
    let first = Hash384([1; 48]);
    let second = Hash384([2; 48]);
    let third = Hash384([3; 48]);

    seen.insert(first, started);
    seen.insert(second, started);
    assert!(seen.contains(first, started));
    seen.insert(third, started);
    assert!(!seen.contains(first, started));
    assert!(seen.contains(second, started));
    assert!(seen.contains(third, started));
    assert!(!seen.contains(second, started + Duration::from_secs(10)));
}

#[test]
fn outbox_enforces_count_and_byte_limits() {
    let first = peer();
    let second = peer();
    let mut outbox = OutboundQueue::with_limits(1, 2, 4, 6);
    let now = Instant::now();

    assert!(queue(
        &mut outbox,
        first,
        Hash384([1; 48]),
        message(),
        4,
        now
    ));
    assert!(!queue(
        &mut outbox,
        first,
        Hash384([2; 48]),
        message(),
        1,
        now
    ));
    assert!(!queue(
        &mut outbox,
        second,
        Hash384([3; 48]),
        message(),
        4,
        now
    ));
    assert!(queue(
        &mut outbox,
        second,
        Hash384([4; 48]),
        message(),
        2,
        now
    ));
    assert_eq!(outbox.held, 2);
    assert_eq!(outbox.bytes, 6);
}

#[test]
fn outbox_reserves_request_slots_within_its_capacity() {
    let peer = peer();
    let mut outbox = OutboundQueue::with_limits(2, 2, 8, 16);
    let now = Instant::now();
    assert!(queue(
        &mut outbox,
        peer,
        Hash384([1; 48]),
        message(),
        4,
        now
    ));
    assert!(queue(
        &mut outbox,
        peer,
        Hash384([2; 48]),
        message(),
        4,
        now
    ));

    let first = outbox.pop(peer, now).unwrap();
    let second = outbox.pop(peer, now).unwrap();
    assert!(!outbox.can_send(peer, now));
    outbox.acknowledge(peer, first);
    assert!(queue(
        &mut outbox,
        peer,
        Hash384([3; 48]),
        message(),
        4,
        now
    ));
    assert!(outbox.can_send(peer, now));
    let third = outbox.pop(peer, now).unwrap();
    outbox.acknowledge(peer, second);
    outbox.acknowledge(peer, third);
    assert_eq!(outbox.held, 0);
    assert_eq!(outbox.bytes, 0);
}

#[test]
fn busy_retries_respect_monotonic_deadlines() {
    let peer = peer();
    let mut now = Instant::now();
    let mut outbox = OutboundQueue::with_limits(2, 2, 8, 16);
    assert!(queue(
        &mut outbox,
        peer,
        Hash384([0; 48]),
        message(),
        4,
        now
    ));
    let mut queued = outbox.pop(peer, now).unwrap();

    for delay in [
        Duration::from_millis(100),
        Duration::from_millis(250),
        Duration::from_millis(500),
        Duration::from_secs(1),
        Duration::from_secs(2),
    ] {
        assert_eq!(
            outbox.retry(peer, queued, RetryClass::Busy, now),
            RetryOutcome::Scheduled
        );
        assert!(
            outbox
                .pop(peer, now + delay - Duration::from_nanos(1))
                .is_none()
        );
        now += delay + Duration::from_millis(50);
        queued = outbox.pop(peer, now).unwrap();
    }
    outbox.acknowledge(peer, queued);
}

#[test]
fn unavailable_retries_back_off_without_dropping_the_peer_slot() {
    let peer = peer();
    let now = Instant::now();
    let mut outbox = OutboundQueue::with_limits(2, 2, 8, 16);
    assert!(queue(
        &mut outbox,
        peer,
        Hash384([0; 48]),
        message(),
        4,
        now
    ));
    let queued = outbox.pop(peer, now).unwrap();
    assert_eq!(
        outbox.retry(peer, queued, RetryClass::Unavailable, now),
        RetryOutcome::Scheduled
    );
    assert_eq!(outbox.held, 1);
    assert_eq!(outbox.bytes, 0);
    assert!(outbox.pop(peer, now + Duration::from_millis(499)).is_none());
    let queued = outbox.pop(peer, now + Duration::from_millis(550)).unwrap();
    outbox.acknowledge(peer, queued);
}

#[test]
fn delayed_busy_peers_cannot_monopolize_global_slots() {
    let now = Instant::now();
    let peers = (0..64).map(|_| peer()).collect::<Vec<_>>();
    let mut outbox = OutboundQueue::new();

    for (peer_index, peer) in peers.iter().take(16).copied().enumerate() {
        for message_index in 0..2 {
            let id = consensus_id(u64::try_from(peer_index * 2 + message_index).unwrap());
            assert!(queue(&mut outbox, peer, id, message(), 1, now));
            let queued = outbox.pop(peer, now).unwrap();
            assert_eq!(
                outbox.retry(peer, queued, RetryClass::Busy, now),
                RetryOutcome::Scheduled
            );
        }
    }
    assert_eq!(outbox.held, 32);
    assert_eq!(outbox.bytes, 0);

    for (peer_index, peer) in peers.iter().skip(16).copied().enumerate() {
        for message_index in 0..2 {
            let id = consensus_id(u64::try_from(32 + peer_index * 2 + message_index).unwrap());
            assert!(queue(&mut outbox, peer, id, message(), 1, now));
        }
        assert!(outbox.pop(peer, now).is_some());
    }
    assert_eq!(outbox.held, 128);
}

#[test]
fn busy_retry_keeps_its_reserved_slot_when_the_outbox_is_full() {
    let peer = peer();
    let now = Instant::now();
    let mut outbox = OutboundQueue::with_limits(2, 2, 8, 16);
    assert!(queue(
        &mut outbox,
        peer,
        Hash384([0; 48]),
        message(),
        4,
        now
    ));
    assert!(queue(
        &mut outbox,
        peer,
        Hash384([1; 48]),
        message(),
        4,
        now
    ));
    let delayed = outbox.pop(peer, now).unwrap();

    assert!(!queue(
        &mut outbox,
        peer,
        Hash384([2; 48]),
        message(),
        1,
        now
    ));
    assert_eq!(
        outbox.retry(peer, delayed, RetryClass::Busy, now),
        RetryOutcome::Scheduled
    );
    assert_eq!(outbox.held, 2);

    let ready = outbox.pop(peer, now).unwrap();
    outbox.acknowledge(peer, ready);
    let retried = outbox.pop(peer, now + Duration::from_millis(150)).unwrap();
    outbox.acknowledge(peer, retried);
    assert_eq!(outbox.held, 0);
}

#[test]
fn ready_messages_pass_a_delayed_retry() {
    let peer = peer();
    let now = Instant::now();
    let mut outbox = OutboundQueue::with_limits(2, 2, 8, 16);
    let delayed_message = message();
    let ready_message = message();
    assert!(queue(
        &mut outbox,
        peer,
        Hash384([0; 48]),
        Arc::clone(&delayed_message),
        4,
        now,
    ));
    let delayed = outbox.pop(peer, now).unwrap();
    assert_eq!(
        outbox.retry(peer, delayed, RetryClass::Busy, now),
        RetryOutcome::Scheduled
    );
    assert!(queue(
        &mut outbox,
        peer,
        Hash384([1; 48]),
        Arc::clone(&ready_message),
        4,
        now,
    ));

    let ready = outbox.pop(peer, now).unwrap();
    assert!(Arc::ptr_eq(&ready.message, &ready_message));
    outbox.acknowledge(peer, ready);
    let retried = outbox.pop(peer, now + Duration::from_millis(150)).unwrap();
    assert!(Arc::ptr_eq(&retried.message, &delayed_message));
    outbox.acknowledge(peer, retried);
}

#[test]
fn busy_retry_keeps_the_peer_available_without_a_reconnect() {
    let mut relay = ConsensusRelay::new(profile(Network::Mainnet).into());
    let peer = peer();
    let now = Instant::now();
    assert!(relay.retain_local((*message()).clone(), now));
    authenticate_and_fill(&mut relay, peer, now);
    let queued = relay.next_outbound(peer, now).unwrap();

    assert_eq!(
        relay.retry(peer, queued, RetryClass::Busy, now),
        RetryOutcome::Scheduled
    );
    let authenticated = HashSet::from([peer]);
    assert!(relay.outbound_peers(&authenticated, now).is_empty());
    assert_eq!(
        relay
            .outbound_peers(&authenticated, now + Duration::from_secs(1))
            .as_slice(),
        &[peer]
    );
}

#[test]
fn expired_delayed_messages_release_reserved_capacity() {
    let peer = peer();
    let now = Instant::now();
    let mut outbox = OutboundQueue::with_limits(1, 1, 8, 8);
    assert!(queue(
        &mut outbox,
        peer,
        Hash384([0; 48]),
        message(),
        4,
        now
    ));
    let queued = outbox.pop(peer, now).unwrap();
    assert_eq!(
        outbox.retry(peer, queued, RetryClass::Busy, now),
        RetryOutcome::Scheduled
    );

    let expired = now + RETAINED_MESSAGE_TTL;
    outbox.expire(expired);

    assert_eq!(outbox.held, 0);
    assert_eq!(outbox.bytes, 0);
    assert!(queue(
        &mut outbox,
        peer,
        Hash384([1; 48]),
        message(),
        4,
        expired,
    ));
}

#[test]
fn late_busy_response_releases_its_reservation() {
    let peer = peer();
    let now = Instant::now();
    let mut outbox = OutboundQueue::with_limits(1, 1, 8, 8);
    assert!(queue(
        &mut outbox,
        peer,
        Hash384([0; 48]),
        message(),
        4,
        now
    ));
    let queued = outbox.pop(peer, now).unwrap();

    assert_eq!(
        outbox.retry(peer, queued, RetryClass::Busy, now + RETAINED_MESSAGE_TTL),
        RetryOutcome::Expired
    );
    assert_eq!(outbox.held, 0);
    assert_eq!(outbox.bytes, 0);
}

#[test]
fn retry_without_a_session_does_not_recreate_outbound_state() {
    let mut relay = ConsensusRelay::new(profile(Network::Mainnet).into());
    let peer = peer();
    let now = Instant::now();
    assert!(relay.retain_local((*message()).clone(), now));
    authenticate_and_fill(&mut relay, peer, now);
    let queued = relay.next_outbound(peer, now).unwrap();

    relay.remove_peer(peer);

    assert_eq!(
        relay.retry(peer, queued, RetryClass::Busy, now),
        RetryOutcome::ReplayRequired
    );
    assert!(relay.next_outbound(peer, now).is_none());
}

#[test]
fn pending_ingress_is_bounded_and_released_with_the_session() {
    let mut relay = ConsensusRelay::new(profile(Network::Mainnet).into());
    let peer = peer();
    let now = Instant::now();

    let first = relay.reserve_ingress(peer, 1, now).unwrap();
    for _ in 1..relay.limits.inbox_items() {
        assert!(relay.reserve_ingress(peer, 1, now).is_some());
    }
    assert!(relay.reserve_ingress(peer, 1, now).is_none());

    relay.remove_peer(peer);
    assert!(relay.pending_ingress.is_empty());
    assert!(relay.complete_ingress(first).is_none());
    assert!(relay.reserve_ingress(peer, 2, now).is_some());
}

#[test]
fn pending_ingress_result_is_removed_once_and_expires() {
    let mut relay = ConsensusRelay::new(profile(Network::Mainnet).into());
    let peer = peer();
    let now = Instant::now();
    let ticket = relay.reserve_ingress(peer, 9, now).unwrap();

    let result = ConsensusIngressResult::new(ticket, ConsensusIngressDisposition::Rejected);
    let pending = relay.complete_ingress(result.ticket()).unwrap();
    assert_eq!(pending.peer, peer);
    assert_eq!(pending.session_generation, 9);
    assert!(relay.complete_ingress(result.ticket()).is_none());

    assert!(relay.reserve_ingress(peer, 9, now).is_some());
    relay.expire_ingress(now + relay.ingress_result_ttl);
    assert!(relay.pending_ingress.is_empty());
}

#[test]
fn cancelled_ingress_releases_its_slot() {
    let mut relay = ConsensusRelay::new(profile(Network::Mainnet).into());
    let peer = peer();
    let now = Instant::now();
    let ticket = relay.reserve_ingress(peer, 3, now).unwrap();

    relay.cancel_ingress(ticket);

    assert!(relay.pending_ingress.is_empty());
    assert!(relay.reserve_ingress(peer, 3, now).is_some());
}

#[test]
fn locally_emitted_messages_replay_after_an_authenticated_reconnect() {
    let mut relay = ConsensusRelay::new(profile(Network::Mainnet).into());
    let peer = peer();
    let now = Instant::now();
    assert!(relay.retain_local((*message()).clone(), now));

    authenticate_and_fill(&mut relay, peer, now);
    assert!(relay.next_outbound(peer, now).is_some());

    relay.remove_peer(peer);
    authenticate_and_fill(&mut relay, peer, now + Duration::from_secs(1));
    assert!(
        relay
            .next_outbound(peer, now + Duration::from_secs(1))
            .is_some()
    );
}

#[test]
fn retained_messages_are_deduplicated_before_replay() {
    let mut relay = ConsensusRelay::new(profile(Network::Mainnet).into());
    let peer = peer();
    let now = Instant::now();
    assert!(relay.retain_local((*message()).clone(), now));
    assert!(relay.retain_local((*message()).clone(), now));

    authenticate_and_fill(&mut relay, peer, now);
    assert!(relay.next_outbound(peer, now).is_some());
    assert!(relay.next_outbound(peer, now).is_none());
}

#[test]
fn authority_change_discards_relay_state() {
    let mut relay = ConsensusRelay::new(profile(Network::Mainnet).into());
    let peer = peer();
    let now = Instant::now();
    let message = (*message()).clone();
    let id = message.id().unwrap();

    assert!(relay.retain_local(message.clone(), now));
    authenticate_and_fill(&mut relay, peer, now);
    let queued = relay.next_outbound(peer, now).unwrap();
    let request_id = request_id(message.clone());
    relay.sent(peer, request_id, queued);
    let ingress = relay.reserve_ingress(peer, 3, now).unwrap();
    assert!(matches!(
        relay.admit_inbound(peer, id, 1, now),
        super::relay::InboundAdmission::Known
    ));

    relay.reset_for_authority_change();

    assert!(matches!(
        relay.complete(peer, request_id),
        super::relay::ConsensusResponseLookup::Missing
    ));
    assert!(relay.complete_ingress(ingress).is_none());
    assert!(relay.next_outbound(peer, now).is_none());
    assert!(matches!(
        relay.admit_inbound(peer, id, 1, now),
        super::relay::InboundAdmission::New
    ));

    assert!(relay.retain_local(message, now));
    authenticate_and_fill(&mut relay, peer, now);
    relay.refill_replays(&[peer], now);
    assert!(relay.next_outbound(peer, now).is_some());
}
