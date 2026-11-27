use super::*;
use crate::chain::engine::tests::validator_endpoint;
use tenrai_auth::MlDsa65KeygenSeed;
use tenrai_primitives::Hash384;
use tenrai_traidag::{ActiveValidator, CommitteeLimits};

fn committee(members: u8) -> ActiveCommittee {
    ActiveCommittee::new(
        Hash384([0x5e; 48]),
        1,
        u128::from(members),
        (1..=members)
            .map(|marker| ActiveValidator {
                validator_id: Hash384([marker; 48]),
                consensus_public_key: MlDsa65KeygenSeed::from_bytes([marker; 32])
                    .public_key()
                    .to_bytes(),
                endpoint: validator_endpoint(marker),
                weight: 1,
            })
            .collect(),
        CommitteeLimits {
            max_active_validators: 64,
            required_coverage_bps: 10_000,
        },
    )
    .unwrap()
}

#[test]
fn one_member_alone_cannot_make_this_node_think_it_fell_behind() {
    let committee = committee(4);
    let mut lane = AbstentionLane::default();
    lane.saw_member_height(0, 1_000_000);
    assert_eq!(lane.network_height(&committee), 0, "one member is no proof");
    lane.saw_member_height(1, 50);
    lane.saw_member_height(2, 49);
    assert_eq!(
        lane.network_height(&committee),
        50,
        "two of four reached 50, so an honest one did"
    );
    lane.saw_member_height(1, 40);
    assert_eq!(lane.network_height(&committee), 50, "heights only rise");
}

#[test]
fn a_node_abstains_only_where_it_needs_three_more_cuts() {
    let lane = AbstentionLane::default();
    assert_eq!(
        lane.heights(48, 50),
        None,
        "a cut or two behind may still make it"
    );
    assert_eq!(lane.heights(47, 50), Some(51..=51));
    assert_eq!(lane.heights(10, 50), Some(14..=45));
    assert_eq!(lane.heights(u64::MAX, 50), None);
}

#[test]
fn a_member_sends_abstentions_at_a_bounded_rate() {
    let peer = PeerId::random();
    let now = Instant::now();
    let mut lane = AbstentionLane::default();
    for _ in 0..MAX_ABSTENTIONS_PER_SECOND {
        assert!(lane.admit(peer, now));
    }
    assert!(!lane.admit(peer, now));
    assert!(lane.admit(peer, now + Duration::from_secs(1)));
}
