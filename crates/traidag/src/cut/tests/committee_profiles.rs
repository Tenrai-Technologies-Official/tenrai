use crate::{
    ActiveCommittee, ActiveValidator, Certificate, CommitteeLimits, Vote, VoteBody, VotePhase,
    WORK_HEADER_VERSION, quorum_weight,
};
use std::time::Instant;
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_primitives::Hash384;

const SEATS: u32 = 64;
const CHAIN: Hash384 = Hash384([20; 48]);

struct Seat {
    seed: MlDsa65KeygenSeed,
    validator: ActiveValidator,
}

fn seats() -> Vec<Seat> {
    (0..SEATS)
        .map(|index| {
            let mut bytes = [0_u8; 32];
            bytes[..4].copy_from_slice(&index.to_be_bytes());
            let seed = MlDsa65KeygenSeed::from_bytes(bytes);
            let mut validator_id = [0_u8; 48];
            validator_id[..4].copy_from_slice(&index.to_be_bytes());
            Seat {
                validator: ActiveValidator {
                    validator_id: Hash384(validator_id),
                    consensus_public_key: seed.public_key().to_bytes(),
                    endpoint: crate::test_support::validator_endpoint(index as u8),
                    weight: 1,
                },
                seed,
            }
        })
        .collect()
}

fn committee(seats: &[Seat]) -> ActiveCommittee {
    ActiveCommittee::new(
        CHAIN,
        WORK_HEADER_VERSION,
        u128::from(SEATS),
        seats.iter().map(|seat| seat.validator.clone()).collect(),
        CommitteeLimits {
            max_active_validators: SEATS,
            required_coverage_bps: 10_000,
        },
    )
    .expect("a full committee")
}

fn body(committee: &ActiveCommittee) -> VoteBody {
    VoteBody::new(
        CHAIN,
        WORK_HEADER_VERSION,
        committee.validator_set_id(),
        1,
        1,
        VotePhase::Precommit,
        Hash384([7; 48]),
    )
}

fn certificate(seats: &[Seat], body: VoteBody, signers: usize) -> Certificate {
    let votes: Vec<Vote> = seats
        .iter()
        .take(signers)
        .enumerate()
        .map(|(index, seat)| {
            let mut randomness = [0_u8; ML_DSA65_SIGNING_RANDOMNESS_BYTES];
            randomness[..8].copy_from_slice(&(index as u64).to_be_bytes());
            Vote::sign(body, index as u32, &seat.seed, randomness).expect("a signed vote")
        })
        .collect();
    Certificate::from_votes(votes).expect("a certificate")
}

/// Signers needed to cross quorum when every seat carries one unit of weight.
fn quorum_signers() -> usize {
    quorum_weight(u128::from(SEATS)).expect("a quorum") as usize
}

#[test]
fn a_full_committee_needs_two_thirds_plus_one_to_certify() {
    assert_eq!(quorum_signers(), 43, "64 equal seats cross quorum at 43");
}

#[test]
fn a_quorum_certificate_verifies_and_a_short_one_does_not() {
    let seats = seats();
    let committee = committee(&seats);
    let body = body(&committee);

    let quorum = certificate(&seats, body, quorum_signers());
    quorum
        .verify_expected(&committee, body)
        .expect("a quorum certificate is accepted");

    let short = certificate(&seats, body, quorum_signers() - 1);
    assert!(
        short.verify_expected(&committee, body).is_err(),
        "one signer below quorum is refused"
    );
}

#[test]
#[ignore = "measurement; run with --ignored --test-threads=1"]
fn certificate_profiles() {
    let seats = seats();
    let committee = committee(&seats);
    let body = body(&committee);
    let max_signers = committee.members().expect("members").len() as u32;

    println!(
        "\n{:<12} {:>8} {:>10} {:>12} {:>12} {:>12}",
        "profile", "signers", "weight", "bytes", "decode us", "verify us"
    );
    for (name, signers) in [("quorum", quorum_signers()), ("maximum", SEATS as usize)] {
        let certificate = certificate(&seats, body, signers);
        let encoded = certificate.encode();

        let started = Instant::now();
        let decoded = Certificate::from_bytes(&encoded, max_signers).expect("it decodes");
        let decode = started.elapsed();

        let started = Instant::now();
        decoded
            .verify_expected(&committee, body)
            .expect("it verifies");
        let verify = started.elapsed();

        println!(
            "{:<12} {:>8} {:>10} {:>12} {:>12} {:>12}",
            name,
            signers,
            signers,
            encoded.len(),
            decode.as_micros(),
            verify.as_micros(),
        );
    }
}

#[test]
#[ignore = "measurement; run with --ignored --test-threads=1"]
fn signing_cost_is_separate_from_the_network_path() {
    let seats = seats();
    let committee = committee(&seats);
    let body = body(&committee);

    let started = Instant::now();
    let _ = certificate(&seats, body, SEATS as usize);
    let elapsed = started.elapsed();
    println!(
        "\n64 signatures produced serially in {} ms, {} us each",
        elapsed.as_millis(),
        elapsed.as_micros() / u128::from(SEATS),
    );
}
