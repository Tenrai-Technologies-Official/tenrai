use super::*;

#[test]
fn lost_messages_delay_but_never_split_the_committee() {
    let faults = Faults {
        loss_per_mille: 20,
        ..Faults::default()
    };
    for seed in [21, 22, 23] {
        let reports = run(4, 6, faults, seed);
        print("loss", 4, 6, &reports);
    }
}

/// One run with the quorum release and one without, alike otherwise.
pub(super) fn compare(heights: u64, faults: Faults, seed: u64) -> (Report, Report) {
    let released = Sim::new(4, heights, Flow::Targeted, faults, seed).run();
    let waiting = Sim::new(4, heights, Flow::Targeted, faults, seed)
        .without_release()
        .run();
    assert_eq!(released.finalized_heights, heights);
    assert_eq!(waiting.finalized_heights, heights);
    (released, waiting)
}

fn print_pace(name: &str, released: &Report, waiting: &Report) {
    println!(
        "{name}: with the release {:.2} cuts/min and {} early finalizations, without {:.2} cuts/min",
        released.cuts_per_minute(),
        released.releases,
        waiting.cuts_per_minute(),
    );
}

/// Installs and proposal builds that take most of a cut interval, as at 50 blocks per second.
const PACE: Faults = Faults {
    loss_per_mille: 0,
    down: None,
    outage: None,
    stakes: &[],
    outside_stake: 0,
    deaf: None,
    unvoted: None,
    install: Duration::from_millis(500),
    stall: None,
    slow: None,
    late_certificate: None,
    build: Duration::from_millis(1_200),
    build_spread: Duration::ZERO,
    fails_after_availability: None,
    liar: None,
    lan: false,
};

/// Validator 2 gets the precommits of height 4 late and finalizes it late, so its own interval
/// runs late from then on, and so do the heights it proposes. With the release it waits for
/// the others' installs only, and the committee keeps closer to one cut per interval.
#[test]
fn a_validator_that_fell_behind_keeps_the_cut_pace_once_a_quorum_installed_the_height() {
    let faults = Faults {
        late_certificate: Some((2, 4, Duration::from_millis(1_500))),
        ..PACE
    };
    let (released, waiting) = compare(16, faults, 41);
    print_pace("behind", &released, &waiting);
    assert!(released.releases > 0);
    assert_eq!(waiting.releases, 0);
    assert!(released.cuts_per_minute() > waiting.cuts_per_minute() + 0.5);
}

/// A restarted validator starts its interval over; the reports it hears again end it as soon
/// as the others installed the height it is at.
#[test]
fn a_restarted_validator_keeps_the_cut_pace_with_the_reports_it_hears_again() {
    let faults = Faults {
        down: Some((1, Duration::from_secs(6), Duration::from_secs(13))),
        ..PACE
    };
    let (released, waiting) = compare(16, faults, 61);
    print_pace("restart", &released, &waiting);
    assert!(released.releases > 0);
    assert!(released.cuts_per_minute() > waiting.cuts_per_minute());
}

/// The cut interval holds between the first finalizations of every two heights however the
/// validators fall behind: over the world's delays and within one data center, with a slow
/// region, a stalled install, late certificates, lost messages, a restart and a member whose
/// height reports run ahead of its store. Safety and the interval are checked in every run.
#[test]
fn no_height_finalizes_sooner_than_a_cut_interval_after_the_one_before() {
    let late = Some((2, 3, Duration::from_millis(1_800)));
    let scenarios = [
        ("world", PACE),
        ("data center", Faults { lan: true, ..PACE }),
        (
            "slow region",
            Faults {
                slow: Some((1, Duration::from_millis(250))),
                ..PACE
            },
        ),
        (
            "stalled install",
            Faults {
                stall: Some((3, 3, Duration::from_millis(2_000))),
                ..PACE
            },
        ),
        (
            "late certificate",
            Faults {
                late_certificate: late,
                ..PACE
            },
        ),
        (
            "loss",
            Faults {
                loss_per_mille: 20,
                ..PACE
            },
        ),
        (
            "restart",
            Faults {
                down: Some((0, Duration::from_secs(5), Duration::from_secs(11))),
                ..PACE
            },
        ),
        (
            "lying reports",
            Faults {
                liar: Some(3),
                late_certificate: late,
                ..PACE
            },
        ),
        ("no install or build time", Faults::default()),
    ];
    for (name, faults) in scenarios {
        let report = Sim::new(4, 10, Flow::Targeted, faults, 51).run();
        assert_eq!(report.finalized_heights, 10, "{name}");
        let pace = report.cuts_per_minute();
        println!(
            "{name}: {pace:.2} cuts/min, {} early finalizations",
            report.releases
        );
        assert!(pace <= 24.0, "{name}: {pace} cuts per minute");
    }
}

/// The large committees take the most signatures; run with `--ignored` to see their traffic.
#[test]
#[ignore = "signs and checks thousands of ML-DSA votes"]
fn committees_of_16_32_and_64_agree_and_the_targeted_flow_saves_the_aggregates() {
    for members in [16, 32, 64] {
        let reports = run(members, 3, Faults::default(), 31);
        print("clean", members, 3, &reports);
        let lossy = run(
            members,
            3,
            Faults {
                loss_per_mille: 10,
                ..Faults::default()
            },
            32,
        );
        print("loss", members, 3, &lossy);
    }
}

/// What one validator sends in one cut, with real encodings: a receipt and a precommit
/// certificate carry a quorum of ML-DSA signatures each, signed here once per size.
struct CutTraffic {
    pub(super) vote: usize,
    pub(super) availability_vote: usize,
    pub(super) availability_proposal: usize,
    pub(super) receipt: usize,
    pub(super) certificate: usize,
    pub(super) envelope: usize,
}

const BLOCKS_PER_CUT: usize = 125;

fn cut_traffic(members: u32) -> CutTraffic {
    use super::super::availability::vote_body;
    use tenrai_traidag::{
        AVAILABILITY_DESCRIPTOR_BYTES, AvailabilityCertificate, AvailabilityDescriptor,
        AvailabilityOutcome, AvailabilityOutcomeContext, AvailabilityProposal, AvailabilityReceipt,
        AvailabilityVote, CUT_COMMITMENT_BYTES, VoteBody,
    };

    let (committee, seeds) = committee(members);
    let quorum = u32::try_from(committee.quorum_weight()).unwrap();
    let (rules, _) = crate::chain::engine::tests::manifest().build().unwrap();
    let limits = rules.at(1).availability_batch_limits();
    let context = AvailabilityOutcomeContext::new(
        CHAIN,
        VERSION,
        Hash384([0x61; 48]),
        1,
        Hash384([0x62; 48]),
        Hash384([0x63; 48]),
        Hash384([0x64; 48]),
        committee.validator_set_id(),
        2,
    );
    let descriptors = (0..BLOCKS_PER_CUT)
        .map(|index| {
            let id = sha384_domain_hash(b"TRAI_SIMULATION_BLOCK", &[&index.to_be_bytes()]);
            let mut bytes = [0_u8; AVAILABILITY_DESCRIPTOR_BYTES];
            bytes[0..48].copy_from_slice(id.as_bytes());
            bytes[48..96].copy_from_slice(&[0x65; 48]);
            bytes[96..104].copy_from_slice(&1_u64.to_be_bytes());
            bytes[104..152].copy_from_slice(&[0x66; 48]);
            bytes[152..160].copy_from_slice(&1_u64.to_be_bytes());
            bytes[160..168].copy_from_slice(&100_u64.to_be_bytes());
            bytes[168..176].copy_from_slice(&200_u64.to_be_bytes());
            bytes[176..180].copy_from_slice(&1_u32.to_be_bytes());
            AvailabilityDescriptor::from_bytes(&bytes).unwrap()
        })
        .collect();
    let outcome = AvailabilityOutcome::new(context, descriptors, limits).unwrap();
    let proposal = AvailabilityProposal::sign(
        outcome.clone(),
        0,
        0,
        &seeds[0],
        [1; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();
    let availability_votes = (0..quorum)
        .map(|signer| {
            AvailabilityVote::sign(
                vote_body(&outcome, 0),
                signer,
                &seeds[signer as usize],
                [2; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    let receipt = AvailabilityReceipt::new(
        proposal.clone(),
        AvailabilityCertificate::from_votes(availability_votes.clone()).unwrap(),
        limits,
        members,
    )
    .unwrap();
    let body = VoteBody::new(
        CHAIN,
        VERSION,
        committee.validator_set_id(),
        2,
        0,
        VotePhase::Precommit,
        Hash384([0x67; 48]),
    );
    let precommits = (0..quorum)
        .map(|signer| {
            Vote::sign(
                body,
                signer,
                &seeds[signer as usize],
                [3; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    let certificate = Certificate::from_votes(precommits.clone()).unwrap();
    let receipt_bytes = receipt.encode().len();
    CutTraffic {
        vote: precommits[0].encode().len(),
        availability_vote: availability_votes[0].encode().len(),
        availability_proposal: proposal.encode().len(),
        receipt: receipt_bytes,
        certificate: certificate.encode().len(),
        // The envelope carries the proposal, the receipt, the candidate and the registered
        // block IDs; the change leaves it as it is.
        envelope: tenrai_traidag::PROPOSAL_BYTES
            + receipt_bytes
            + CUT_COMMITMENT_BYTES
            + 48 * BLOCKS_PER_CUT,
    }
}

/// Per validator and cut, what the targeted flow sends against sending to everyone, with the
/// recipients the node's own rule picks for every member.
#[test]
#[ignore = "signs a quorum of ML-DSA votes for each committee size"]
fn traffic_per_cut_with_16_32_and_64_validators() {
    let cut = Duration::from_millis(u64::from(CUT_MILLIS)).as_secs_f64();
    let mut savings = Vec::new();
    for members in [16_u32, 32, 64] {
        let sizes = cut_traffic(members);
        let others = u64::from(members - 1);
        let sim = Sim::new(members, 1, Flow::Targeted, Faults::default(), 1);
        let recipients = (0..members)
            .map(|local| {
                receipt_recipients(&sim.nodes[local as usize].round, local)
                    .unwrap()
                    .len()
            })
            .sum::<usize>() as f64
            / f64::from(members);
        let votes = others * u64::try_from(2 * sizes.vote + sizes.availability_vote).unwrap();
        let proposing = others
            * u64::try_from(sizes.availability_proposal + sizes.envelope).unwrap()
            / u64::from(members);
        let receipt = u64::try_from(sizes.receipt).unwrap();
        let certificate = u64::try_from(sizes.certificate).unwrap();
        let before = votes + proposing + others * (receipt + certificate);
        let after = votes + proposing + (recipients * receipt as f64) as u64;
        let proposer = sim.proposer(0, 0);
        let senders = (0..members)
            .filter(|&local| {
                receipt_recipients(&sim.nodes[local as usize].round, local)
                    .unwrap()
                    .contains(&proposer)
            })
            .count();
        assert!(u32::try_from(senders).unwrap() <= RECEIPT_HELPERS);
        let peak = u64::try_from(senders).unwrap() * receipt;
        let megabits = |bytes: u64| bytes as f64 * 8.0 / cut / 1e6;
        println!(
            "{members} validators: receipt {} B, certificate {} B, vote {} B; per validator and cut \
             before {:.2} MB ({:.1} Mbit/s), after {:.2} MB ({:.1} Mbit/s), receipt recipients \
             {recipients:.2}, receipts into the proposer {:.2} MB from {senders} members (from all \
             {others}: {:.2} MB)",
            sizes.receipt,
            sizes.certificate,
            sizes.vote,
            before as f64 / 1e6,
            megabits(before),
            after as f64 / 1e6,
            megabits(after),
            peak as f64 / 1e6,
            (others * receipt) as f64 / 1e6,
        );
        savings.push(before as f64 / after as f64);
    }
    assert!(savings[0] > 4.0);
    assert!(savings.windows(2).all(|pair| pair[0] < pair[1]));
}
