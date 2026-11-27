//! A peer may send anything. Each decoder on the wire answers every frame with a message or an
//! error and never panics, and a frame it accepts is the one encoding of that message: were
//! there two, the same object would travel under two names.

use super::availability::{AvailabilityMessage, AvailabilityWireLimits};
use super::compact_work::{
    CompactWork,
    tests::{block, transaction},
};
use super::consensus::{ConsensusMessage, ConsensusWireLimits};
use super::node_auth::{NODE_AUTH_NONCE_BYTES, NodeIdentityId};
use super::wire::{
    BlockTransactions, Hello, NodeAuthMessage, PeerAdvertisement, PeerMessage, WorkPositions,
    snapshot_bridge_tests, test_wire_limits,
};
use crate::chain::engine::tests::{advance_with_receipt, directory, engine, mine_to, seats};
use crate::chain::follow::{CutAnnouncement, RawWorkPayload};
use crate::{StorageCapability, StorageMode};
use tenrai_auth::{ML_DSA65_PUBLIC_KEY_BYTES, ML_DSA65_SIGNATURE_BYTES};
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    AvailabilityVote, AvailabilityVoteBody, AvailabilityVotePhase, Proposal, ProposalBody,
    ProposalEnvelope, ProposalEnvelopeLimits, ProposalEnvelopeParts, RuleSchedule,
    RulesAnnouncement, Vote,
};

/// Frames per decoder.
const ROUNDS: usize = 20_000;

/// A fixed generator, so a failing round replays from its number.
struct Garbage(u64);

impl Garbage {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound.max(1) as u64) as usize
    }

    fn bytes(&mut self, length: usize) -> Vec<u8> {
        (0..length).map(|_| self.next() as u8).collect()
    }

    /// A copy of `frame` with one to three faults: a flipped bit, a replaced byte, a cut, bytes
    /// added at the end, a length or count field set to a boundary value, or a piece repeated.
    fn damage(&mut self, frame: &[u8]) -> Vec<u8> {
        let mut bytes = frame.to_vec();
        for _ in 0..=self.below(3) {
            if bytes.is_empty() {
                bytes.push(self.next() as u8);
                continue;
            }
            let at = self.below(bytes.len());
            match self.below(6) {
                0 => bytes[at] ^= 1 << self.below(8),
                1 => bytes[at] = self.next() as u8,
                2 => bytes.truncate(at),
                3 => {
                    let length = 1 + self.below(32);
                    let extra = self.bytes(length);
                    bytes.extend(extra);
                }
                4 => {
                    let value = [0x00, 0x01, 0x7f, 0x80, 0xff][self.below(5)];
                    for byte in bytes.iter_mut().skip(at).take(4) {
                        *byte = value;
                    }
                }
                _ => {
                    let length = self.below(bytes.len() - at).min(64);
                    let piece = bytes[at..at + length].to_vec();
                    let into = self.below(bytes.len());
                    bytes.splice(into..into, piece);
                }
            }
        }
        bytes
    }

    /// Every tenth round random bytes, otherwise a damaged seed.
    fn frame(&mut self, round: usize, seeds: &[Vec<u8>]) -> Vec<u8> {
        if round.is_multiple_of(10) {
            let length = self.below(4_096);
            return self.bytes(length);
        }
        let seed = &seeds[round % seeds.len()];
        self.damage(seed)
    }
}

/// A cut that registered work, the bodies of that work, and the chain's rules.
fn chain(label: &str) -> (CutAnnouncement, Vec<RawWorkPayload>, RuleSchedule) {
    let path = directory(label);
    let mut node = engine(&path);
    advance_with_receipt(&mut node);
    mine_to(&mut node, 2, [7; 40], 0);
    let produced = advance_with_receipt(&mut node);
    let rules = node.chain().rules();
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
    let payload = produced.payload;
    (payload.announcement(), payload.registrations, rules)
}

fn peer_seeds(announcement: &CutAnnouncement, works: &[RawWorkPayload]) -> Vec<Vec<u8>> {
    let ids = (1..=4)
        .map(|marker| Hash384([marker; 48]))
        .collect::<Vec<_>>();
    let peer = libp2p::identity::Keypair::generate_ed25519()
        .public()
        .to_peer_id();
    [
        PeerMessage::Hello(Hello {
            version: 1,
            chain_id: announcement.candidate.commitment().chain_id(),
            height: 9,
            tip: Hash384([4; 48]),
            history_floor: 0,
            storage: StorageCapability {
                mode: StorageMode::Archive,
                prune_days: None,
                archive_capable: true,
            },
            catching_up: false,
            rules: RulesAnnouncement {
                digest: Hash384([6; 48]),
                last_height: 40,
                last_version: 1,
            },
        }),
        PeerMessage::GetCuts {
            from_height: 1,
            from_cut_id: Hash384([2; 48]),
            maximum: 4,
        },
        PeerMessage::Cut(Box::new(announcement.clone())),
        PeerMessage::Cuts {
            cuts: vec![announcement.clone()],
        },
        PeerMessage::GetWork { ids: ids.clone() },
        PeerMessage::Work(works.to_vec()),
        PeerMessage::Ping(7),
        PeerMessage::Pong(7),
        PeerMessage::Ack,
        PeerMessage::Reject(3),
        PeerMessage::GetPeers,
        PeerMessage::Peers(vec![PeerAdvertisement {
            peer_id: peer,
            node_identity: NodeIdentityId::from_bytes([5; 32]),
            addresses: vec!["/ip4/1.2.3.4/udp/28710/quic-v1".parse().unwrap()],
        }]),
        PeerMessage::CutInventory(ids.clone()),
        PeerMessage::WorkInventory(ids.clone()),
        PeerMessage::TransactionInventory(ids.clone()),
        PeerMessage::GetTransactions { ids: ids.clone() },
        PeerMessage::Transactions(vec![vec![9; 300], vec![8; 40]]),
        PeerMessage::GetCompactWork { ids: ids.clone() },
        PeerMessage::CompactWork(vec![CompactWork::of(&block(vec![
            transaction(1, 4),
            transaction(2, 5),
        ]))]),
        PeerMessage::GetWorkTransactions(vec![WorkPositions {
            block_id: ids[0],
            indexes: vec![0, 2],
        }]),
        PeerMessage::WorkTransactions(vec![BlockTransactions {
            block_id: ids[0],
            transactions: vec![vec![7; 200]],
        }]),
        PeerMessage::SnapshotBridgeVotes(Box::new(snapshot_bridge_tests::votes(2))),
        PeerMessage::GetSnapshotBridge {
            source: snapshot_bridge_tests::head(4, 511),
        },
        PeerMessage::SnapshotBridge(None),
        PeerMessage::SnapshotBridge(Some(vec![5; 600])),
    ]
    .iter()
    .map(PeerMessage::encode)
    .collect()
}

#[test]
fn damaged_public_frames_are_refused_or_canonical() {
    let (announcement, works, _) = chain("garbage-public");
    let seeds = peer_seeds(&announcement, &works);
    let limits = test_wire_limits();
    for seed in &seeds {
        let decoded = PeerMessage::decode(seed, limits).expect("every seed decodes");
        assert_eq!(&decoded.encode(), seed);
    }
    let mut garbage = Garbage(0x5eed_0001);
    let mut accepted = 0;
    for round in 0..ROUNDS {
        let frame = garbage.frame(round, &seeds);
        if let Ok(message) = PeerMessage::decode(&frame, limits) {
            accepted += 1;
            assert_eq!(message.encode(), frame, "round {round}");
        }
    }
    assert!(
        accepted > 0,
        "no damaged frame decoded, so the canonical check never ran"
    );
}

#[test]
fn damaged_node_auth_frames_are_refused_or_canonical() {
    let mut garbage = Garbage(0x5eed_0002);
    let shapes = [
        (
            1,
            ML_DSA65_PUBLIC_KEY_BYTES + NODE_AUTH_NONCE_BYTES + ML_DSA65_SIGNATURE_BYTES,
        ),
        (
            2,
            ML_DSA65_PUBLIC_KEY_BYTES + 2 * NODE_AUTH_NONCE_BYTES + ML_DSA65_SIGNATURE_BYTES,
        ),
        (3, 2 * NODE_AUTH_NONCE_BYTES + ML_DSA65_SIGNATURE_BYTES),
        (4, 2 * NODE_AUTH_NONCE_BYTES + ML_DSA65_SIGNATURE_BYTES),
    ];
    let seeds = shapes
        .iter()
        .map(|&(tag, length)| {
            let mut frame = vec![tag];
            frame.extend(garbage.bytes(length));
            frame
        })
        .collect::<Vec<_>>();
    for seed in &seeds {
        let decoded = NodeAuthMessage::decode(seed).expect("every seed decodes");
        assert_eq!(&decoded.encode(), seed);
    }
    for round in 0..ROUNDS {
        let frame = garbage.frame(round, &seeds);
        if let Ok(message) = NodeAuthMessage::decode(&frame) {
            assert_eq!(message.encode(), frame, "round {round}");
        }
    }
}

#[test]
fn damaged_consensus_frames_are_refused_or_canonical() {
    let (announcement, _, rules) = chain("garbage-consensus");
    let limits = ConsensusWireLimits::for_rules(rules);
    let commitment = announcement.candidate.commitment();
    let seed = &seats()[0].seed;
    let proposal = Proposal::sign(
        ProposalBody::new(
            commitment.chain_id(),
            commitment.protocol_version(),
            commitment.validator_set_id(),
            commitment.height(),
            0,
            announcement.candidate.id(),
            None,
            Hash384::ZERO,
        )
        .unwrap(),
        0,
        seed,
        [4; 32],
    )
    .unwrap();
    let envelope = ProposalEnvelope::new(
        ProposalEnvelopeParts {
            proposal,
            candidate: announcement.candidate,
            parent_precommit_receipt: announcement.parent_precommit_receipt.clone(),
            transition: announcement.transition_proof.clone(),
            registration_ids: announcement.registrations.clone(),
            availability_receipt: announcement.availability_receipt.clone(),
            polc: None,
        },
        ProposalEnvelopeLimits::for_rules(rules).unwrap(),
    )
    .unwrap();
    let vote = Vote::sign(announcement.certificate.body(), 0, seed, [3; 32]).unwrap();
    let seeds = [
        ConsensusMessage::Proposal(Box::new(envelope)),
        ConsensusMessage::Vote(vote),
        ConsensusMessage::Certificate(announcement.certificate.clone()),
    ]
    .iter()
    .map(|message| message.encode().unwrap())
    .collect::<Vec<_>>();
    for seed in &seeds {
        let decoded = ConsensusMessage::from_bytes(seed, limits).expect("every seed decodes");
        assert_eq!(&decoded.encode().unwrap(), seed);
    }
    let mut garbage = Garbage(0x5eed_0003);
    let mut accepted = 0;
    for round in 0..ROUNDS {
        let frame = garbage.frame(round, &seeds);
        if let Ok(message) = ConsensusMessage::from_bytes(&frame, limits) {
            accepted += 1;
            assert_eq!(message.encode().unwrap(), frame, "round {round}");
        }
    }
    assert!(
        accepted > 0,
        "no damaged frame decoded, so the canonical check never ran"
    );
}

#[test]
fn damaged_availability_frames_are_refused_or_canonical() {
    let (announcement, _, rules) = chain("garbage-availability");
    let limits = AvailabilityWireLimits::for_rules(rules);
    let receipt = announcement.availability_receipt.clone();
    let context = receipt.outcome().context();
    let body = AvailabilityVoteBody::new(
        context.chain_id(),
        context.protocol_version(),
        context.params_hash(),
        context.validator_set_id(),
        context.predecessor_height(),
        context.predecessor_cut_id(),
        context.predecessor_state_root(),
        context.target_height(),
        0,
        AvailabilityVotePhase::Prevote,
        receipt.outcome().id(),
    );
    let vote = AvailabilityVote::sign(body, 0, &seats()[0].seed, [5; 32]).unwrap();
    let seeds = [
        AvailabilityMessage::Proposal(receipt.proposal().clone()),
        AvailabilityMessage::Vote(vote),
        AvailabilityMessage::Receipt(Box::new(receipt)),
    ]
    .iter()
    .map(AvailabilityMessage::encode)
    .collect::<Vec<_>>();
    for seed in &seeds {
        let decoded = AvailabilityMessage::from_bytes(seed, limits).expect("every seed decodes");
        assert_eq!(&decoded.encode(), seed);
    }
    let mut garbage = Garbage(0x5eed_0004);
    let mut accepted = 0;
    for round in 0..ROUNDS {
        let frame = garbage.frame(round, &seeds);
        if let Ok(message) = AvailabilityMessage::from_bytes(&frame, limits) {
            accepted += 1;
            assert_eq!(message.encode(), frame, "round {round}");
        }
    }
    assert!(
        accepted > 0,
        "no damaged frame decoded, so the canonical check never ran"
    );
}
