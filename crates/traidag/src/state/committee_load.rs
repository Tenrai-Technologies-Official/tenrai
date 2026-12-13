//! One receiver under a cut's payment and vote load. No node, disk, mining or WAN.
use super::*;
use crate::{
    AVAILABILITY_VOTE_BYTES, AvailabilityCertificate, AvailabilityVote, AvailabilityVoteBody,
    AvailabilityVotePhase, Proposal, ProposalBody, ProposerPriorityState, RoundAction,
    RoundContext, RoundLimits, RoundState, VOTE_BYTES,
};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use tenrai_primitives::sha384_domain_hash;

const CHAIN: Hash384 = Hash384([17; 48]);
const BLOCKS: usize = 125;
const TX_PER_BLOCK: usize = 5;
const PAYMENTS: usize = BLOCKS * TX_PER_BLOCK;

struct Channel {
    tx: TcpStream,
    rx: TcpStream,
    bytes: usize,
}

impl Channel {
    fn new() -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let tx = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let rx = listener.accept().unwrap().0;
        tx.set_nodelay(true).unwrap();
        rx.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        tx.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
        Self { tx, rx, bytes: 0 }
    }

    fn send(&mut self, data: &[u8]) -> Vec<u8> {
        self.bytes += data.len();
        let mut output = vec![0; data.len()];
        std::thread::scope(|scope| {
            let tx = &mut self.tx;
            scope.spawn(move || tx.write_all(data).unwrap());
            self.rx.read_exact(&mut output).unwrap();
        });
        output
    }
}

fn committee(keys: &[MlDsa65KeygenSeed]) -> ActiveCommittee {
    let members = keys
        .iter()
        .enumerate()
        .map(|(i, key)| {
            let mut id = Hash384([1; 48]);
            id.0[..2].copy_from_slice(&(i as u16).to_be_bytes());
            ActiveValidator {
                validator_id: id,
                weight: 1,
                consensus_public_key: key.public_key().to_bytes(),
                endpoint: crate::test_support::validator_endpoint(i as u8),
            }
        })
        .collect();
    ActiveCommittee::new(
        CHAIN,
        1,
        keys.len() as u128,
        members,
        CommitteeLimits {
            max_active_validators: 256,
            required_coverage_bps: 8000,
        },
    )
    .unwrap()
}

fn run_round(
    channel: &mut Channel,
    members: &ActiveCommittee,
    keys: &[MlDsa65KeygenSeed],
    height: u64,
    value: Hash384,
) {
    let set = members.validator_set_id();
    let q = members.quorum_weight() as usize;
    let mut round = RoundState::new(
        RoundContext::new(CHAIN, 1, height),
        members.clone(),
        ProposerPriorityState::for_activated_committee(members).unwrap(),
        0,
        RoundLimits::new(6, 1).unwrap(),
    )
    .unwrap();
    let body = AvailabilityVoteBody::new(
        CHAIN,
        1,
        Hash384([2; 48]),
        set,
        height - 1,
        Hash384([3; 48]),
        Hash384([4; 48]),
        height,
        0,
        AvailabilityVotePhase::Precommit,
        value,
    );
    let mut data = Vec::new();
    for (i, key) in keys.iter().enumerate() {
        data.extend_from_slice(
            &AvailabilityVote::sign(body, i as u32, key, [11; ML_DSA65_SIGNING_RANDOMNESS_BYTES])
                .unwrap()
                .encode(),
        );
    }
    let votes = channel
        .send(&data)
        .as_chunks::<AVAILABILITY_VOTE_BYTES>()
        .0
        .iter()
        .map(|bytes| {
            let v = AvailabilityVote::from_bytes(bytes).unwrap();
            v.verify(members).unwrap();
            v
        })
        .collect::<Vec<_>>();
    let ac = AvailabilityCertificate::from_votes(votes[..q].to_vec()).unwrap();
    AvailabilityCertificate::from_bytes(&channel.send(&ac.encode()), 256)
        .unwrap()
        .verify(members)
        .unwrap();
    let elected = round.expected_proposer(0).unwrap();
    let leader = members
        .active()
        .iter()
        .position(|v| v.validator_id == elected)
        .unwrap();
    let proposal = Proposal::sign(
        ProposalBody::new(CHAIN, 1, set, height, 0, value, None, Hash384::ZERO).unwrap(),
        leader as u32,
        &keys[leader],
        [12; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();
    let received = Proposal::from_bytes(&channel.send(&proposal.encode())).unwrap();
    received.verify(members, elected).unwrap();
    round.admit_validated_proposal(received, None).unwrap();
    for phase in [VotePhase::Prevote, VotePhase::Precommit] {
        let Some(RoundAction::SignVote { body, .. }) = round.next_action().unwrap() else {
            panic!("missing vote")
        };
        assert_eq!(body.phase(), phase);
        assert_eq!(body.value_digest(), value);
        round.confirm_local_vote(body).unwrap();
        data.clear();
        for (i, key) in keys.iter().enumerate() {
            data.extend_from_slice(
                &Vote::sign(body, i as u32, key, [13; ML_DSA65_SIGNING_RANDOMNESS_BYTES])
                    .unwrap()
                    .encode(),
            );
        }
        for bytes in channel.send(&data).as_chunks::<VOTE_BYTES>().0 {
            round.admit_vote(Vote::from_bytes(bytes).unwrap()).unwrap();
        }
    }
    let Some(RoundAction::Finalize(qc)) = round.next_action().unwrap() else {
        panic!("no finality")
    };
    assert_eq!(qc.body().value_digest(), value);
    let bytes = channel.send(&qc.encode());
    Certificate::from_bytes(&bytes, 256)
        .unwrap()
        .verify(members)
        .unwrap();
    assert!(round.next_action().unwrap().is_none());
}

#[test]
#[ignore = "local loopback payment and committee benchmark"]
fn committee_loopback_load() {
    const RUNS: usize = 5;
    let keys = (0..256).map(|i| spender(10_000 + i)).collect::<Vec<_>>();
    let recipient = spender(20_000);
    let (map, store, owners) = funded_map((PAYMENTS * RUNS) as u32);
    let (registry, keys_store) = empty_key_registry();
    let anchor = anchor_for(&map, &registry, 40);
    let stake_store = PosMemoryNodeStore::default();
    let txs = owners
        .iter()
        .enumerate()
        .map(|(i, (key, record))| {
            signed_payment(
                rules(1),
                &[(key, *record)],
                output(900_000, &recipient),
                7,
                7,
                i as u8,
            )
            .canonical_bytes()
        })
        .collect::<Vec<_>>();
    for n in [64, 128, 256] {
        let keys = &keys[..n];
        let members = committee(keys);
        let mut channel = Channel::new();
        for (run, chunk) in txs.as_chunks::<PAYMENTS>().0.iter().enumerate() {
            let start = Instant::now();
            let before = channel.bytes;
            let mut batch = payment_batch(
                rules(1),
                7,
                map.clone(),
                registry.clone(),
                &store,
                &keys_store,
                &stake_store,
            );
            let mut bytes = Vec::new();
            for block in chunk.as_chunks::<TX_PER_BLOCK>().0 {
                let wire = channel.send(&block.concat());
                let mut offset = 0;
                for item in block {
                    let end = offset + item.len();
                    let tx = WireTransaction::from_bytes(&wire[offset..end], limits()).unwrap();
                    let registered = register_payment(
                        tx,
                        rules(1),
                        anchor,
                        &map,
                        &store,
                        &registry,
                        &keys_store,
                    )
                    .unwrap();
                    batch
                        .execute_payment(&registered, anchor.resolved())
                        .unwrap();
                    offset = end;
                }
                bytes.extend_from_slice(&wire);
            }
            let update = batch.finish().unwrap();
            let prepared = update
                .prepare(&map, &registry, &PosState::empty(), &store)
                .unwrap();
            assert!(prepared.state_nodes().count() > 0);
            let value = sha384_domain_hash(b"COMMITTEE_LOAD", &[&bytes]);
            let tx_time = start.elapsed();
            run_round(&mut channel, &members, keys, run as u64 + 1, value);
            let elapsed = start.elapsed();
            eprintln!(
                "committee_load,{n},{run},{},{},{},{}",
                channel.bytes - before,
                tx_time.as_micros(),
                (elapsed - tx_time).as_micros(),
                elapsed.as_micros()
            );
            std::thread::sleep(Duration::from_millis(2500).saturating_sub(elapsed));
        }
    }
}

#[test]
fn wide_committee_checks_weight_and_signers_at_the_quorum_boundary() {
    let keys = (0..256).map(|i| spender(10_000 + i)).collect::<Vec<_>>();
    let limits = CommitteeLimits {
        max_active_validators: 256,
        required_coverage_bps: 8_000,
    };
    let uniform = committee(&keys);
    assert_eq!(uniform.quorum_weight(), 171);
    let mut validators = uniform.active().to_vec();
    assert!(ActiveCommittee::new(CHAIN, 1, 321, validators.clone(), limits).is_err());
    ActiveCommittee::new(CHAIN, 1, 320, validators.clone(), limits).unwrap();
    validators[0].weight = 255;
    let weighted = ActiveCommittee::new(CHAIN, 1, 510, validators, limits).unwrap();
    assert_eq!(weighted.quorum_weight(), 341);
    for (members, count) in [(&uniform, 171), (&weighted, 87)] {
        let body = crate::VoteBody::new(
            CHAIN,
            1,
            members.validator_set_id(),
            1,
            0,
            VotePhase::Precommit,
            Hash384([9; 48]),
        );
        let votes = keys
            .iter()
            .enumerate()
            .map(|(index, key)| {
                Vote::sign(
                    body,
                    index as u32,
                    key,
                    [9; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
                )
                .unwrap()
            })
            .collect::<Vec<_>>();
        let certificate = |votes: &[Vote]| Certificate::from_votes(votes.to_vec()).unwrap();
        assert!(certificate(&votes[..count - 1]).verify(members).is_err());
        certificate(&votes[..count]).verify(members).unwrap();
        if count == 87 {
            assert!(certificate(&votes[1..]).verify(members).is_err());
        }
        let mut bytes = certificate(&votes).encode();
        Certificate::from_bytes(&bytes, 256)
            .unwrap()
            .verify(members)
            .unwrap();
        assert!(Certificate::from_bytes(&bytes, 255).is_err());
        *bytes.last_mut().unwrap() ^= 1;
        assert!(
            Certificate::from_bytes(&bytes, 256)
                .and_then(|qc| qc.verify(members))
                .is_err()
        );
        bytes[crate::VOTE_BODY_BYTES..crate::VOTE_BODY_BYTES + 4]
            .copy_from_slice(&257u32.to_be_bytes());
        assert!(Certificate::from_bytes(&bytes, 256).is_err());
    }
}
