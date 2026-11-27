use super::ConsensusRelay;
use crate::p2p::consensus::ConsensusMessage;
use libp2p::PeerId;
use std::time::Instant;
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_primitives::Hash384;
use tenrai_traidag::{Network, Vote, VoteBody, VotePhase};

fn profile() -> tenrai_traidag::ConsensusProfile {
    crate::p2p::load_fixture::profile_for(Network::Mainnet)
}

fn vote(height: u64) -> ConsensusMessage {
    let body = VoteBody::new(
        Hash384([0x19; 48]),
        1,
        Hash384([0x2a; 48]),
        height,
        0,
        VotePhase::Prevote,
        Hash384([height as u8; 48]),
    );
    ConsensusMessage::Vote(
        Vote::sign(
            body,
            0,
            &MlDsa65KeygenSeed::from_bytes([0x4b; 32]),
            [height as u8; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
        )
        .expect("test vote signs"),
    )
}

fn heights_sent(relay: &mut ConsensusRelay, peer: PeerId, now: Instant) -> Vec<u64> {
    relay.refill_replays(&[peer], now);
    let mut heights = Vec::new();
    while let Some(queued) = relay.next_outbound(peer, now) {
        heights.push(queued.message.position().1);
    }
    heights
}

#[test]
fn a_peer_that_reconnects_gets_only_the_heights_still_open() {
    let mut relay = ConsensusRelay::new(profile().into());
    let now = Instant::now();
    for height in 1..=40 {
        assert!(relay.retain_local(vote(height), now));
    }

    relay.forget_heights_before(39);
    let peer = PeerId::random();
    relay.authenticated(peer);

    assert_eq!(heights_sent(&mut relay, peer, now), vec![39, 40]);
}

#[test]
fn queued_messages_of_finalized_heights_are_not_sent() {
    let mut relay = ConsensusRelay::new(profile().into());
    let now = Instant::now();
    let peer = PeerId::random();
    relay.authenticated(peer);
    for height in 1..=8 {
        assert!(relay.retain_local(vote(height), now));
    }
    relay.refill_replays(&[peer], now);

    relay.forget_heights_before(8);

    let mut heights = Vec::new();
    while let Some(queued) = relay.next_outbound(peer, now) {
        heights.push(queued.message.position().1);
    }
    assert_eq!(heights, vec![8]);
}
