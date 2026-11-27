use super::*;
use crate::p2p::host::OwnVoteRound;
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_traidag::{
    ActiveCommittee, ActiveValidator, CommitteeLimits, Network, ProposerPriorityState, RoundAction,
    RoundContext, RoundLimits, RoundState, Vote, VoteBody, VotePhase, nil_value,
};

fn seed(index: u32) -> MlDsa65KeygenSeed {
    MlDsa65KeygenSeed::from_bytes([31 + index as u8; 32])
}

fn committee() -> ActiveCommittee {
    ActiveCommittee::new(
        Hash384([1; 48]),
        2,
        100,
        [40_u128, 30, 30]
            .into_iter()
            .enumerate()
            .map(|(index, weight)| ActiveValidator {
                validator_id: Hash384([index as u8 + 1; 48]),
                consensus_public_key: seed(index as u32).public_key().to_bytes(),
                endpoint: crate::chain::engine::tests::validator_endpoint(index as u8 + 1),
                weight,
            })
            .collect(),
        CommitteeLimits {
            max_active_validators: 3,
            required_coverage_bps: 10_000,
        },
    )
    .unwrap()
}

fn item(body: VoteBody, signer: u32) -> OwnReplayItem {
    let vote = Vote::sign(
        body,
        signer,
        &seed(signer),
        [41; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();
    let message = ConsensusMessage::Vote(vote);
    OwnReplayItem {
        id: message.id().unwrap(),
        bytes: message.encoded_len().unwrap(),
        message: Arc::new(message),
    }
}

fn snapshot() -> OwnVoteSnapshot {
    let context = RoundContext::new(Hash384([1; 48]), 2, 1);
    let set = Hash384([2; 48]);
    let body = |phase| VoteBody::new(context.chain_id(), 2, set, 1, 0, phase, nil_value());
    OwnVoteSnapshot {
        round: OwnVoteRound {
            context,
            validator_set: set,
            view: 0,
            signer: 0,
        },
        needs_handoff: false,
        votes: [
            Some(item(body(VotePhase::Prevote), 0)),
            Some(item(body(VotePhase::Precommit), 0)),
            None,
        ],
        handoff: None,
    }
}

fn relay() -> ConsensusRelay {
    ConsensusRelay::new(crate::p2p::load_fixture::profile_for(Network::Mainnet).into())
}

#[test]
fn ten_thousand_reoffers_coalesce_ready_delayed_and_inflight_without_replay_sequences() {
    let mut relay = relay();
    let peer = PeerId::random();
    let now = Instant::now();
    let snapshot = snapshot();
    let sequence = relay.retained.next_from(0, now).map(|entry| entry.sequence);
    for _ in 0..10_000 {
        relay.reoffer_own_votes(&[peer], &snapshot, now);
    }
    assert_eq!(relay.outbound.held, 2);
    assert_eq!(
        relay.outbound.bytes,
        snapshot
            .votes
            .iter()
            .flatten()
            .map(|item| item.bytes)
            .sum::<usize>()
    );
    assert_eq!(
        relay.retained.next_from(0, now).map(|entry| entry.sequence),
        sequence
    );
    let first = relay.next_outbound(peer, now).unwrap();
    assert_eq!(
        first.message.encode().unwrap(),
        snapshot.votes[0]
            .as_ref()
            .unwrap()
            .message
            .encode()
            .unwrap()
    );
    // An outstanding libp2p request owns the first reservation; no second copy may queue.
    let id = request_id(Arc::unwrap_or_clone(first.message.clone()));
    relay.sent(peer, id, first);
    for _ in 0..10_000 {
        relay.reoffer_own_votes(&[peer], &snapshot, now);
    }
    assert_eq!(relay.outbound.held, 2);
    assert_eq!(relay.requests.len(), 1);
    let super::super::ConsensusResponseLookup::Matched(first) = relay.complete(peer, id) else {
        panic!("missing request");
    };
    assert_eq!(
        relay.retry(peer, first, RetryClass::Busy, now),
        RetryOutcome::Scheduled
    );
    for _ in 0..10_000 {
        relay.reoffer_own_votes(&[peer], &snapshot, now);
    }
    assert_eq!(relay.outbound.held, 2);
    assert!(relay.requests.is_empty());
}

fn request_id(message: ConsensusMessage) -> OutboundRequestId {
    use crate::p2p::codec::{
        ConsensusCodec, ConsensusRequest, validator_consensus_protocol_for_chain,
    };
    use crate::p2p::consensus::ConsensusWireLimits;
    use crate::p2p::metrics::SwarmMetrics;
    use libp2p::request_response::{Behaviour, Config, ProtocolSupport};
    let rules = crate::p2p::load_fixture::profile_for(Network::Mainnet).into();
    let mut behaviour = Behaviour::with_codec(
        ConsensusCodec::new(ConsensusWireLimits::for_rules(rules), SwarmMetrics::new()),
        [(
            validator_consensus_protocol_for_chain(Hash384([1; 48])),
            ProtocolSupport::Full,
        )],
        Config::default(),
    );
    behaviour.send_request(
        &PeerId::random(),
        ConsensusRequest::Message(Arc::new(message)),
    )
}

#[test]
fn exact_current_votes_return_after_301_seconds_and_ack_does_not_suppress_future_reoffer() {
    let mut relay = relay();
    let peer = PeerId::random();
    let now = Instant::now();
    let snapshot = snapshot();
    let original = snapshot.votes[0].as_ref().unwrap();
    assert!(relay.retain_local(Arc::unwrap_or_clone(original.message.clone()), now));
    relay.authenticated(peer);
    relay.refill_replays(&[peer], now);
    let initial = relay.next_outbound(peer, now).unwrap();
    relay.acknowledge(peer, initial);
    let later = now + Duration::from_secs(301);
    relay.expire_ingress(later);
    relay.remove_peer(peer);
    relay.authenticated(peer);
    relay.refill_replays(&[peer], later);
    assert!(relay.next_outbound(peer, later).is_none());
    relay.reoffer_own_votes(&[peer], &snapshot, later);
    for _ in 0..2 {
        let queued = relay.next_outbound(peer, later).unwrap();
        relay.acknowledge(peer, queued);
    }
    assert_eq!(relay.outbound.held, 0);
    relay.reoffer_own_votes(&[peer], &snapshot, later + OWN_VOTE_REOFFER);
    let retry = relay.next_outbound(peer, later + OWN_VOTE_REOFFER).unwrap();
    assert_eq!(
        retry.message.encode().unwrap(),
        original.message.encode().unwrap()
    );
    assert_eq!(relay.outbound.held, 2);
}

#[test]
fn handoff_reply_without_own_handoff_vote_is_coalesced_and_full_does_not_consume_cooldown() {
    let mut relay = ConsensusRelay::with_outbound_limits(
        crate::p2p::load_fixture::profile_for(Network::Mainnet).into(),
        1,
        1,
        100_000,
        100_000,
    );
    let peer = PeerId::random();
    let now = Instant::now();
    let snapshot = snapshot();
    let first = snapshot.votes[0].as_ref().unwrap();
    let second = snapshot.votes[1].as_ref().unwrap();
    assert_eq!(relay.reoffer_one(peer, first, now), Offer::Queued);
    relay.answer_handoff(peer, second, now);
    assert!(!relay.handoff_replies.contains_key(&peer));
    let queued = relay.next_outbound(peer, now).unwrap();
    relay.acknowledge(peer, queued);
    relay.answer_handoff(peer, second, now);
    assert_eq!(relay.handoff_replies.get(&peer), Some(&now));
    for _ in 0..10_000 {
        relay.answer_handoff(peer, second, now + OWN_VOTE_REOFFER);
    }
    assert_eq!(relay.outbound.held, 1);
    assert_eq!(relay.handoff_replies.len(), 1);
    assert_eq!(relay.handoff_replies.get(&peer), Some(&now));
    let queued = relay.next_outbound(peer, now + OWN_VOTE_REOFFER).unwrap();
    assert_eq!(
        queued.message.encode().unwrap(),
        second.message.encode().unwrap()
    );
}

#[test]
fn mixed_prevote_replay_gives_returning_anchor_quorum_without_manufacturing_a_value_qc() {
    let committee = committee();
    let context = RoundContext::new(Hash384([1; 48]), 2, 1);
    let mut round = RoundState::new(
        context,
        committee.clone(),
        ProposerPriorityState::for_activated_committee(&committee).unwrap(),
        0,
        RoundLimits::new(32, 2).unwrap(),
    )
    .unwrap();
    let body = |phase, value| {
        VoteBody::new(
            context.chain_id(),
            2,
            committee.validator_set_id(),
            1,
            0,
            phase,
            value,
        )
    };
    let own = body(VotePhase::Prevote, Hash384([99; 48]));
    // A legitimate saved own vote can refer to data not reconstructed in this isolated fixture.
    round
        .admit_vote(match item(own, 0).message.as_ref() {
            ConsensusMessage::Vote(v) => v.clone(),
            _ => unreachable!(),
        })
        .unwrap();
    assert!(!round.has_quorum_any(VotePhase::Prevote).unwrap());
    for signer in [1, 2] {
        let ConsensusMessage::Vote(vote) =
            Arc::unwrap_or_clone(item(body(VotePhase::Prevote, nil_value()), signer).message)
        else {
            unreachable!()
        };
        round.admit_vote(vote).unwrap();
    }
    assert!(round.has_quorum_any(VotePhase::Prevote).unwrap());
    assert!(round.next_action().unwrap().is_none());
    round.on_prevote_timeout().unwrap();
    let Some(RoundAction::SignVote { body, .. }) = round.next_action().unwrap() else {
        panic!("no nil precommit");
    };
    assert_eq!(body.phase(), VotePhase::Precommit);
    assert_eq!(body.value_digest(), nil_value());
}

#[test]
fn context_changes_release_seen_future_packets_and_pending_results_do_not_restore_them() {
    let mut relay = relay();
    let peer = PeerId::random();
    let now = Instant::now();
    let mut snapshot = snapshot();
    let id = snapshot.votes[0].as_ref().unwrap().id;
    relay.observe_own_round(snapshot.round);
    let ticket = relay.reserve_ingress(peer, 1, now).unwrap();
    relay.remember_ingress(ticket, id, now);
    assert!(relay.seen.contains(id, now));
    snapshot.round.view += 1;
    relay.observe_own_round(snapshot.round);
    assert!(!relay.seen.contains(id, now));
    assert!(relay.complete_ingress(ticket).is_some());
    assert!(!relay.seen.contains(id, now));
    relay.remember(id, now);
    relay.observe_own_round(snapshot.round);
    assert!(
        relay.seen.contains(id, now),
        "unchanged current round keeps semantic deduplication"
    );
    let ticket = relay.reserve_ingress(peer, 1, now).unwrap();
    relay.remember_ingress(ticket, id, now);
    relay.expire_ingress(now + relay.ingress_result_ttl);
    assert!(!relay.seen.contains(id, now));
    let ticket = relay.reserve_ingress(peer, 1, now).unwrap();
    relay.remember_ingress(ticket, id, now);
    let pending = relay.complete_ingress(ticket).unwrap();
    relay.forget_ingress(&pending);
    assert!(!relay.seen.contains(id, now));
}

#[test]
fn two_hop_current_vote_replays_after_downstream_ack_drop_and_while_inflight_stays_bounded() {
    let committee = committee();
    let context = RoundContext::new(Hash384([1; 48]), 2, 1);
    let body = VoteBody::new(
        context.chain_id(),
        2,
        committee.validator_set_id(),
        1,
        0,
        VotePhase::Prevote,
        nil_value(),
    );
    let original = item(body, 0);
    let source = PeerId::random();
    let middle_peer = PeerId::random();
    let destination_peer = PeerId::random();
    let mut middle = relay();
    let mut destination = relay();
    let now = Instant::now();
    middle.attach_forwarding(destination_peer);
    middle.keep_for_forwarding(
        original.id,
        original.message.clone(),
        original.bytes,
        Some(0),
        Some(0),
        now,
    );
    middle.remember(original.id, now);
    let refill = |middle: &mut ConsensusRelay, at| {
        middle.refill_forwarded(
            &[destination_peer],
            at,
            |peer, origin, from| *peer == destination_peer && origin == Some(0) && from == Some(0),
            |message| super::super::super::super::forwarding::consensus_signed(message, &committee),
        )
    };
    refill(&mut middle, now);
    let initial = middle.next_outbound(destination_peer, now).unwrap();
    let ticket = destination.reserve_ingress(middle_peer, 1, now).unwrap();
    destination.remember_ingress(ticket, original.id, now);
    middle.acknowledge(destination_peer, initial);
    let dropped = destination.complete_ingress(ticket).unwrap();
    destination.forget_ingress(&dropped);
    assert!(matches!(
        middle.admit_inbound(source, original.id, 1, now + OWN_VOTE_REOFFER),
        super::super::InboundAdmission::Known
    ));
    assert!(middle.reoffer_forwarded_vote(
        original.id,
        Some(0),
        &committee,
        now + OWN_VOTE_REOFFER
    ));
    refill(&mut middle, now + OWN_VOTE_REOFFER);
    let retried = middle
        .next_outbound(destination_peer, now + OWN_VOTE_REOFFER)
        .unwrap();
    assert!(Arc::ptr_eq(&retried.message, &original.message));
    assert!(matches!(
        destination.admit_inbound(middle_peer, original.id, 1, now + OWN_VOTE_REOFFER),
        super::super::InboundAdmission::New
    ));
    // Leave the request in flight while repeating the forwards.
    // Each new sequence must reuse the existing reservation.
    for step in 2..10_002_u64 {
        let at = now + OWN_VOTE_REOFFER * step as u32;
        assert!(middle.reoffer_forwarded_vote(original.id, Some(0), &committee, at));
        refill(&mut middle, at);
        assert_eq!(middle.outbound.held, 1);
        assert_eq!(middle.outbound.bytes, original.bytes);
        assert!(middle.next_outbound(destination_peer, at).is_none());
    }
    middle.acknowledge(destination_peer, retried);
    assert_eq!(middle.outbound.held, 0);
    let expired = now + OWN_VOTE_REOFFER * 10_002 + Duration::from_secs(301);
    assert!(!middle.reoffer_forwarded_vote(original.id, Some(0), &committee, expired));
    assert!(matches!(
        middle.admit_inbound(source, original.id, 1, expired),
        super::super::InboundAdmission::New
    ));
}

#[test]
fn routed_vote_renewal_updates_previous_ingress_after_route_migration() {
    let committee = committee();
    let body = VoteBody::new(
        Hash384([1; 48]),
        2,
        committee.validator_set_id(),
        1,
        0,
        VotePhase::Prevote,
        nil_value(),
    );
    let original = item(body, 0);
    let destination = PeerId::random();
    let now = Instant::now();
    let mut relay = relay();
    relay.attach_forwarding(destination);
    relay.keep_for_forwarding(
        original.id,
        original.message.clone(),
        original.bytes,
        Some(0),
        Some(2),
        now,
    );
    let refill = |relay: &mut ConsensusRelay, at| {
        relay.refill_forwarded(
            &[destination],
            at,
            |_, origin, from| origin == Some(0) && from != Some(2),
            |message| super::super::super::super::forwarding::consensus_signed(message, &committee),
        )
    };
    refill(&mut relay, now);
    assert!(relay.next_outbound(destination, now).is_none());
    // The exact packet now arrives via member X(index1), and former ingress Y(index2)
    // requests that origin through us. Renewing must stop excluding Y permanently.
    let later = now + OWN_VOTE_REOFFER;
    assert!(relay.reoffer_forwarded_vote(original.id, Some(1), &committee, later));
    refill(&mut relay, later);
    let queued = relay.next_outbound(destination, later).unwrap();
    assert!(Arc::ptr_eq(&queued.message, &original.message));
}
