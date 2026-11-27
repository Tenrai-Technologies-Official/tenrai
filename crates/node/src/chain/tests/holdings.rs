use super::*;
use crate::chain::engine::tests::validator_endpoint;
use tenrai_auth::MlDsa65KeygenSeed;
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

/// Members with these weights, in this order.
fn weighted(weights: &[u128]) -> ActiveCommittee {
    ActiveCommittee::new(
        Hash384([0x5e; 48]),
        1,
        weights.iter().sum(),
        (1..)
            .zip(weights)
            .map(|(marker, weight)| ActiveValidator {
                validator_id: Hash384([marker; 48]),
                consensus_public_key: MlDsa65KeygenSeed::from_bytes([marker; 32])
                    .public_key()
                    .to_bytes(),
                endpoint: validator_endpoint(marker),
                weight: *weight,
            })
            .collect(),
        CommitteeLimits {
            max_active_validators: 64,
            required_coverage_bps: 10_000,
        },
    )
    .unwrap()
}

fn member(index: u8) -> Hash384 {
    Hash384([index + 1; 48])
}

fn block(marker: u8) -> Hash384 {
    Hash384([0xb0 | marker; 48])
}

impl HoldingsBook {
    fn note_at(&mut self, member: Hash384, ids: &[Hash384], now: Instant) {
        self.note(member, 9, None, ids, now);
    }

    fn held(
        &self,
        committee: &ActiveCommittee,
        candidates: &[Hash384],
        can_vote: impl Fn(u32, u64) -> bool,
        now: Instant,
    ) -> Option<BTreeSet<Hash384>> {
        self.quorum_held(
            committee,
            0,
            candidates,
            can_vote,
            &SilentMembers::default(),
            now,
        )
        .map(|held| held.blocks)
    }
}

#[test]
fn a_proposal_names_what_every_member_of_the_best_holding_quorum_holds() {
    let committee = committee(4);
    let now = Instant::now();
    let candidates = [block(1), block(2), block(3), block(4)];
    let mut book = HoldingsBook::default();
    book.note_at(member(1), &[block(1), block(2), block(3)], now);
    book.note_at(member(2), &[block(1), block(2), block(4)], now);
    book.note_at(member(3), &[block(1)], now);

    let held = book
        .held(&committee, &candidates, |_, _| true, now)
        .expect("three of four members report");
    assert_eq!(held, BTreeSet::from([block(1), block(2)]));

    // Without the member that holds most, the quorum takes the laggard and only shares one block.
    let held = book
        .held(&committee, &candidates, |index, _| index != 1, now)
        .unwrap();
    assert_eq!(held, BTreeSet::from([block(1)]));
}

#[test]
fn too_few_reporting_members_that_can_vote_leave_the_proposal_to_settled_blocks() {
    let committee = committee(4);
    let now = Instant::now();
    let candidates = [block(1)];
    let mut book = HoldingsBook::default();
    book.note_at(member(1), &[block(1)], now);
    assert_eq!(book.held(&committee, &candidates, |_, _| true, now), None);

    book.note_at(member(2), &[block(1)], now);
    assert!(
        book.held(&committee, &candidates, |_, _| true, now)
            .is_some()
    );
    assert_eq!(
        book.held(&committee, &candidates, |index, _| index != 2, now),
        None,
        "a member that cannot vote is no part of a quorum"
    );
    assert_eq!(
        book.held(&committee, &candidates, |_, _| true, now + REPORT_FRESHNESS),
        None,
        "a member that went silent no longer counts"
    );
    assert_eq!(
        book.held(&committee, &candidates, |_, finalized| finalized >= 10, now),
        None,
        "a member still below the predecessor cannot vote on top of it"
    );
    assert!(
        book.held(
            &committee,
            &candidates,
            |index, finalized| finalized >= 10 || index == 1 || index == 2,
            now
        )
        .is_some(),
        "members that precommitted the predecessor count before their report of it arrives"
    );
    book.note(member(2), 10, None, &[], now);
    book.note(member(1), 10, None, &[], now);
    assert_eq!(
        book.held(&committee, &candidates, |_, finalized| finalized >= 10, now),
        Some(BTreeSet::from([block(1)])),
        "a report without blocks keeps a member current and its blocks counted"
    );
}

#[test]
fn a_member_names_its_swarm_peer_once_and_keeps_it() {
    let now = Instant::now();
    let peer = PeerId::random();
    let mut book = HoldingsBook::default();
    book.note(member(1), 9, Some(peer), &[], now);
    book.note(member(1), 10, None, &[], now);
    assert_eq!(
        book.swarm_peers([member(1), member(2)]),
        vec![peer],
        "a member that never reported names nobody"
    );
}

#[test]
fn a_committee_of_one_names_every_candidate() {
    let committee = committee(1);
    let candidates = [block(1), block(2)];
    let held = HoldingsBook::default()
        .held(&committee, &candidates, |_, _| true, Instant::now())
        .unwrap();
    assert_eq!(held, BTreeSet::from(candidates));
}

#[test]
fn old_holdings_expire_and_a_full_member_gives_up_its_oldest() {
    let now = Instant::now();
    let mut holdings = MemberHoldings::default();
    holdings.note(9, None, &[block(1)], now);
    holdings.note(9, None, &[block(2)], now + HELD_LIFETIME);
    assert!(!holdings.holds(&block(1)));
    assert!(holdings.holds(&block(2)));

    let mut full = MemberHoldings::default();
    let ids = (0..=MAX_HELD_PER_MEMBER as u32)
        .map(|index| {
            let mut id = [0_u8; 48];
            id[..4].copy_from_slice(&index.to_be_bytes());
            Hash384(id)
        })
        .collect::<Vec<_>>();
    full.note(9, None, &ids, now);
    assert!(!full.holds(&ids[0]));
    assert!(full.holds(&ids[MAX_HELD_PER_MEMBER]));
    assert_eq!(full.held.len(), MAX_HELD_PER_MEMBER);

    // A block reported again keeps its newer time.
    let mut again = MemberHoldings::default();
    again.note(9, None, &[block(3)], now);
    again.note(9, None, &[block(3)], now + HELD_LIFETIME / 2);
    again.note(9, None, &[block(4)], now + HELD_LIFETIME);
    assert!(again.holds(&block(3)));
}

#[test]
fn retired_committees_do_not_accumulate_holdings_over_many_eras() {
    let started = Instant::now();
    let mut book = HoldingsBook::default();
    let ids = (0..128_u64)
        .map(|index| {
            let mut bytes = [0; 48];
            bytes[..8].copy_from_slice(&index.to_be_bytes());
            Hash384(bytes)
        })
        .collect::<Vec<_>>();
    for era in 0..512_u32 {
        let now = started + HELD_LIFETIME * era;
        for index in 0..4_u32 {
            let mut member = [0; 48];
            member[..4].copy_from_slice(&era.to_be_bytes());
            member[4..8].copy_from_slice(&index.to_be_bytes());
            book.note(Hash384(member), u64::from(era), None, &ids, now);
        }
        assert_eq!(book.members.len(), 4, "retired members of era {era}");
        assert_eq!(
            book.members
                .values()
                .map(|member| member.held.len())
                .sum::<usize>(),
            4 * ids.len(),
            "only the current era's bounded holdings remain"
        );
    }
}

#[test]
fn stale_heartbeats_keep_live_holdings_but_an_expired_member_rejoins_empty() {
    let now = Instant::now();
    let peer = PeerId::random();
    let mut book = HoldingsBook::default();
    book.note(member(1), 10, Some(peer), &[block(1)], now);
    book.note(member(2), 10, None, &[block(2)], now);

    // A late empty/lower-height heartbeat must preserve the still-live block report.
    let late = now + REPORT_FRESHNESS;
    assert!(!book.note(member(1), 9, None, &[], late));
    assert!(book.fresh(&member(1), late).unwrap().holds(&block(1)));
    assert_eq!(book.swarm_peers([member(1)]), vec![peer]);

    // Only member 1 stays active; member 2 ages out exactly at the holdings boundary.
    let expired = now + HELD_LIFETIME;
    book.note(member(1), 11, None, &[], expired);
    assert!(book.members.contains_key(&member(1)));
    assert!(!book.members.contains_key(&member(2)));
    assert!(!book.members[&member(1)].holds(&block(1)));
    assert_eq!(book.swarm_peers([member(1)]), vec![peer]);

    book.note(member(2), 11, None, &[], expired);
    assert!(book.fresh(&member(2), expired).is_some());
    assert!(!book.members[&member(2)].holds(&block(2)));
    assert!(book.swarm_peers([member(2)]).is_empty());
}

#[test]
fn a_member_a_proposal_waited_for_in_vain_comes_last_and_longer_each_time() {
    let now = Instant::now();
    let second = Duration::from_secs(1);
    let mut silent = SilentMembers::default();
    assert!(!silent.chosen_last(1, now));
    silent.failed([1], now);
    assert!(silent.chosen_last(1, now + CHOSEN_LAST_FIRST - second));
    assert!(!silent.chosen_last(1, now + CHOSEN_LAST_FIRST));
    assert!(!silent.chosen_last(2, now));

    let again = now + CHOSEN_LAST_FIRST + 10 * second;
    silent.failed([1], again);
    assert!(
        silent.chosen_last(1, again + CHOSEN_LAST_FIRST),
        "failing again soon after doubles the time"
    );
    assert!(!silent.chosen_last(1, again + CHOSEN_LAST_FIRST * 2));

    let much_later = again + CHOSEN_LAST_FIRST * 8;
    silent.failed([1], much_later);
    assert!(
        !silent.chosen_last(1, much_later + CHOSEN_LAST_FIRST),
        "a failure long after starts over"
    );

    let mut repeated = SilentMembers::default();
    let mut at = now;
    for _ in 0..20 {
        repeated.failed([3], at);
        at += second;
    }
    assert!(repeated.chosen_last(3, at + CHOSEN_LAST_LONGEST - 30 * second));
    assert!(!repeated.chosen_last(3, at + CHOSEN_LAST_LONGEST));
}

#[test]
fn a_member_that_let_a_proposal_fail_is_taken_only_when_the_quorum_needs_it() {
    let committee = committee(4);
    let now = Instant::now();
    let candidates = [block(1), block(2)];
    let mut book = HoldingsBook::default();
    book.note_at(member(1), &[block(1), block(2)], now);
    book.note_at(member(2), &[block(1)], now);
    book.note_at(member(3), &[block(1)], now);
    let mut silent = SilentMembers::default();
    silent.failed([1], now);

    let held = book
        .quorum_held(&committee, 0, &candidates, |_, _| true, &silent, now)
        .unwrap();
    assert_eq!(
        held.members,
        BTreeSet::from([2, 3]),
        "members that did not let a proposal fail go first though they hold less"
    );
    assert_eq!(held.blocks, BTreeSet::from([block(1)]));

    let held = book
        .quorum_held(
            &committee,
            0,
            &candidates,
            |index, _| index != 3,
            &silent,
            now,
        )
        .unwrap();
    assert_eq!(
        held.members,
        BTreeSet::from([1, 2]),
        "without another it still counts"
    );
}

impl HoldingsBook {
    fn finalized_at(&mut self, member: Hash384, height: u64, now: Instant) -> bool {
        self.note(member, height, None, &[], now)
    }
}

#[test]
fn a_height_counts_as_installed_once_the_other_members_of_a_quorum_report_it() {
    let committee = committee(4);
    let now = Instant::now();
    let mut book = HoldingsBook::default();
    book.finalized_at(member(1), 7, now);
    book.finalized_at(member(2), 9, now);
    assert!(!book.quorum_finalized(&committee, 0, 7, now), "two of four");

    book.finalized_at(member(3), 6, now);
    assert!(
        !book.quorum_finalized(&committee, 0, 7, now),
        "a member that installed only the height before does not count"
    );
    book.finalized_at(member(3), 7, now);
    assert!(book.quorum_finalized(&committee, 0, 7, now));
    assert!(book.quorum_finalized(&committee, 0, 5, now));
    assert!(
        !book.quorum_finalized(&committee, 0, 8, now),
        "only member 2 installed 8"
    );
}

#[test]
fn this_node_strangers_and_repeated_reports_do_not_make_a_quorum() {
    let committee = committee(4);
    let now = Instant::now();
    let mut book = HoldingsBook::default();
    book.finalized_at(member(0), 7, now);
    book.finalized_at(Hash384([0x77; 48]), 7, now);
    book.finalized_at(Hash384([0x78; 48]), 7, now);
    book.finalized_at(member(1), 7, now);
    book.finalized_at(member(1), 7, now);
    book.finalized_at(member(1), 8, now);
    book.finalized_at(member(2), 7, now);

    assert!(
        !book.quorum_finalized(&committee, 0, 7, now),
        "its own report, two strangers and three reports of one member are two members"
    );
    assert!(
        book.quorum_finalized(&committee, 3, 7, now),
        "for member 3 the reports of 0, 1 and 2 are a quorum"
    );
}

#[test]
fn a_member_that_names_a_far_height_cannot_end_the_wait_alone() {
    let committee = committee(4);
    let now = Instant::now();
    let mut book = HoldingsBook::default();
    book.finalized_at(member(1), u64::MAX, now);
    book.finalized_at(member(2), 3, now);
    for height in [4, 100, u64::MAX] {
        assert!(!book.quorum_finalized(&committee, 0, height, now));
    }
}

#[test]
fn only_fresh_reports_count_for_an_installed_height() {
    let committee = committee(4);
    let now = Instant::now();
    let mut book = HoldingsBook::default();
    for index in 1..=3 {
        book.finalized_at(member(index), 7, now);
    }
    assert!(book.quorum_finalized(&committee, 0, 7, now));

    let later = now + REPORT_FRESHNESS;
    assert!(!book.quorum_finalized(&committee, 0, 7, later));
    book.finalized_at(member(1), 7, later);
    book.finalized_at(member(2), 7, later);
    assert!(
        !book.quorum_finalized(&committee, 0, 7, later),
        "the third member went quiet"
    );
    book.finalized_at(member(3), 8, later);
    assert!(book.quorum_finalized(&committee, 0, 7, later));
}

/// Five members: f is one, so three of them, and more than two thirds of the weight.
#[test]
fn both_the_quorum_weight_and_2f_plus_1_members_have_to_report_the_height() {
    let committee = weighted(&[40, 30, 20, 10, 5]);
    assert_eq!(committee.quorum_weight(), 71);
    let now = Instant::now();

    let mut book = HoldingsBook::default();
    book.finalized_at(member(0), 7, now);
    book.finalized_at(member(1), 7, now);
    assert!(
        !book.quorum_finalized(&committee, 4, 7, now),
        "70 of 105 by two members"
    );

    let mut book = HoldingsBook::default();
    for index in [1, 2, 3] {
        book.finalized_at(member(index), 7, now);
    }
    assert!(
        !book.quorum_finalized(&committee, 4, 7, now),
        "three members with 60"
    );

    let committee = weighted(&[70, 10, 10, 10]);
    let mut book = HoldingsBook::default();
    book.finalized_at(member(0), 7, now);
    book.finalized_at(member(1), 7, now);
    assert!(
        !book.quorum_finalized(&committee, 3, 7, now),
        "80 of 100 by two of four members"
    );
    book.finalized_at(member(2), 7, now);
    assert!(book.quorum_finalized(&committee, 3, 7, now));
}

#[test]
fn a_committee_of_one_never_counts_another_members_height() {
    let committee = committee(1);
    let now = Instant::now();
    let mut book = HoldingsBook::default();
    book.finalized_at(member(0), 9, now);
    book.finalized_at(member(1), 9, now);
    assert!(!book.quorum_finalized(&committee, 0, 9, now));
}

#[test]
fn a_report_tells_whether_the_members_height_rose() {
    let now = Instant::now();
    let mut book = HoldingsBook::default();
    assert!(book.finalized_at(member(1), 4, now));
    assert!(!book.finalized_at(member(1), 4, now));
    assert!(book.finalized_at(member(1), 5, now));
    assert!(
        !book.finalized_at(member(1), 2, now),
        "a member that lost its store reports less"
    );
    assert!(!book.finalized_at(member(2), 0, now));
}
