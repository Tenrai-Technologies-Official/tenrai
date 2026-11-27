use super::{
    ConsensusRelay,
    relay::{QueuedConsensus, RetryClass, RetryOutcome},
};
use crate::p2p::consensus::ConsensusMessage;
use libp2p::PeerId;
use std::{
    collections::HashSet,
    time::{Duration, Instant},
};
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_primitives::Hash384;
use tenrai_traidag::{Network, Vote, VoteBody, VotePhase};

fn peer() -> PeerId {
    PeerId::random()
}

fn profile() -> tenrai_traidag::ConsensusProfile {
    crate::p2p::load_fixture::profile_for(Network::Mainnet)
}

fn replay_message(index: u64) -> ConsensusMessage {
    let signer = MlDsa65KeygenSeed::from_bytes([0x4b; 32]);
    let body = VoteBody::new(
        Hash384([0x19; 48]),
        1,
        Hash384([0x2a; 48]),
        index,
        0,
        VotePhase::Prevote,
        Hash384([index as u8; 48]),
    );
    ConsensusMessage::Vote(
        Vote::sign(
            body,
            0,
            &signer,
            [index as u8; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
        )
        .expect("test vote signs"),
    )
}

fn peers() -> Vec<PeerId> {
    let mut peers = (0..64).map(|_| peer()).collect::<Vec<_>>();
    peers.sort_unstable();
    peers
}

fn active(peers: &[PeerId]) -> HashSet<PeerId> {
    peers.iter().copied().collect()
}

fn pop_wave(
    relay: &mut ConsensusRelay,
    authenticated: &HashSet<PeerId>,
    now: Instant,
) -> Vec<(PeerId, QueuedConsensus)> {
    relay
        .outbound_peers(authenticated, now)
        .into_iter()
        .filter_map(|peer| relay.next_outbound(peer, now).map(|queued| (peer, queued)))
        .collect()
}

fn acknowledge(relay: &mut ConsensusRelay, wave: Vec<(PeerId, QueuedConsensus)>) {
    for (peer, queued) in wave {
        relay.acknowledge(peer, queued);
    }
}

#[test]
fn replay_allocation_rotates_before_assigning_a_second_byte_slot() {
    let first = replay_message(1);
    let bytes = first.encoded_len().expect("fixed vote encoding");
    let mut relay = ConsensusRelay::with_outbound_limits(
        profile().into(),
        2,
        128,
        bytes.checked_mul(2).expect("test byte limit fits"),
        bytes.checked_mul(8).expect("test byte limit fits"),
    );
    let now = Instant::now();
    assert!(relay.retain_local(first, now));
    assert!(relay.retain_local(replay_message(2), now));
    let peers = peers();
    let authenticated = active(&peers);
    for peer in &peers {
        relay.authenticated(*peer);
    }

    relay.refill_replays(&peers, now);
    let first_wave = pop_wave(&mut relay, &authenticated, now);
    assert_eq!(
        first_wave.iter().map(|(peer, _)| *peer).collect::<Vec<_>>(),
        peers[..8]
    );

    acknowledge(&mut relay, first_wave);
    relay.refill_replays(&peers, now);
    let second_wave = pop_wave(&mut relay, &authenticated, now);
    assert_eq!(
        second_wave
            .iter()
            .map(|(peer, _)| *peer)
            .collect::<Vec<_>>(),
        peers[8..16]
    );
}

#[test]
fn due_retries_rotate_before_reusing_global_byte_capacity() {
    let message = replay_message(1);
    let bytes = message.encoded_len().expect("fixed vote encoding");
    // Retain all 64 retries while only eight requests dispatch at once.
    let mut relay = ConsensusRelay::with_outbound_and_delayed_limits(
        profile().into(),
        1,
        64,
        bytes,
        bytes.checked_mul(8).expect("test byte limit fits"),
        bytes,
        bytes.checked_mul(64).expect("test byte limit fits"),
    );
    let now = Instant::now();
    assert!(relay.retain_local(message, now));
    let peers = peers();
    let authenticated = active(&peers);
    for peer in &peers {
        relay.authenticated(*peer);
    }

    for _ in 0..8 {
        relay.refill_replays(&peers, now);
        let wave = pop_wave(&mut relay, &authenticated, now);
        assert_eq!(wave.len(), 8);
        for (peer, queued) in wave {
            assert_eq!(
                relay.retry(peer, queued, RetryClass::Busy, now),
                RetryOutcome::Scheduled
            );
        }
    }

    let due = now + Duration::from_millis(150);
    let first_wave = pop_wave(&mut relay, &authenticated, due);
    assert_eq!(
        first_wave.iter().map(|(peer, _)| *peer).collect::<Vec<_>>(),
        peers[..8]
    );

    acknowledge(&mut relay, first_wave);
    let second_wave = pop_wave(&mut relay, &authenticated, due);
    assert_eq!(
        second_wave
            .iter()
            .map(|(peer, _)| *peer)
            .collect::<Vec<_>>(),
        peers[8..16]
    );
}
