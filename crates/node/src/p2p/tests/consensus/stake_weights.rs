//! Votes weigh by stake on the real chain: what counts is the stake that signs, not how many sign,
//! the quorum is taken of all eligible stake including what sits outside the committee, and the
//! rules set no upper bound on the stake one validator may gather.

use super::load_fixture::{
    FundedGenesis, committee_manifest, genesis_outpoints, seats_of, staked_committee_manifest,
};
use super::many_stakers_tests::{positions, signed};
use super::prefill::directory;
use super::saturated::mine_body;
use crate::chain::bootstrap::ChainStore;
use crate::chain::engine::tests::validator_endpoint;
use crate::chain::engine::{CommitteeSeat, CutEngine};
use crate::chain::snapshot_bridge_tests::DAY_CUTS;
use std::path::PathBuf;
use tenrai_auth::MlDsa65KeygenSeed;
use tenrai_primitives::params::consensus::MAX_TRANSACTION_VALIDITY_CUTS;
use tenrai_primitives::params::staking::{
    MIN_DELEGATION_ATOMS, MIN_VALIDATOR_SELF_BOND_ATOMS as BOND,
};
use tenrai_primitives::{Hash384, SpendLock};
use tenrai_traidag::transaction::SPEND_CONTEXT;
use tenrai_traidag::{
    ActiveCommittee, ConsensusProfile, NativeOperation, Network, OPERATION_CONTEXT, OutPoint,
    POSSESSION_CONTEXT, TransactionBody, TransactionType, TxOutput, VALIDATOR_HEARTBEAT_CONTEXT,
    WireTransaction, Witness, validator_id,
};

#[path = "stake_weights/joined.rs"]
mod joined;
use joined::*;
#[path = "stake_weights/exits.rs"]
mod exits;
#[path = "stake_weights/restarts.rs"]
mod restarts;
#[path = "stake_weights/slashing.rs"]
mod slashing;

const SPENDER_ATOMS: u128 = 1_000_000_000_000;
const FEE_MARGIN: u128 = 100_000_000;
const SEATS: u32 = 64;

/// Whether these seats of a fresh chain with `bonds` finalize its first cut by themselves.
fn certifies(bonds: &[u128], seats: impl FnOnce(Vec<CommitteeSeat>) -> Vec<CommitteeSeat>) -> bool {
    let (fixture, members) =
        staked_committee_manifest(Network::Development, 1, SPENDER_ATOMS, bonds);
    let path = directory("stake-weights");
    let chain = ChainStore::open(&path, &fixture.manifest).unwrap();
    let chosen = seats(seats_of(&chain, &members));
    let mut node = CutEngine::new(chain, chosen).unwrap();
    let certified = node.advance().is_ok();
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
    certified
}

fn without_the_largest(seats: Vec<CommitteeSeat>) -> Vec<CommitteeSeat> {
    seats
        .into_iter()
        .filter(|seat| seat.signer_index != 0)
        .collect()
}

/// The largest and the `others` next to it.
fn the_largest_and(others: u32) -> impl FnOnce(Vec<CommitteeSeat>) -> Vec<CommitteeSeat> {
    move |seats| {
        seats
            .into_iter()
            .filter(|seat| seat.signer_index <= others)
            .collect()
    }
}

/// 34 of 97 stakes on one validator: without it 63 of 64 validators finalize nothing, with it a
/// minority does as soon as 65 stakes sign.
#[test]
fn a_validator_with_over_a_third_of_the_stake_cannot_be_left_out() {
    let mut bonds = vec![BOND; SEATS as usize];
    bonds[0] = 34 * BOND;
    assert!(!certifies(&bonds, without_the_largest));
    assert!(!certifies(&bonds, the_largest_and(30)));
    assert!(certifies(&bonds, the_largest_and(31)));
}

/// 7 of 10 stakes on one of four validators: it finalizes alone, the other three cannot.
#[test]
fn a_validator_with_over_two_thirds_of_the_stake_finalizes_alone() {
    let bonds = [7 * BOND, BOND, BOND, BOND];
    assert!(certifies(&bonds, the_largest_and(0)));
    assert!(!certifies(&bonds, without_the_largest));
}

/// Stakes of 8, 4, 2 and 1: the largest alone holds over a half and no quorum, and with the second
/// it has one; the three smaller ones are 3 validators of 4 and no quorum.
#[test]
fn stakes_decide_and_not_the_number_of_validators() {
    let bonds = [8 * BOND, 4 * BOND, 2 * BOND, BOND];
    assert!(!certifies(&bonds, the_largest_and(0)));
    assert!(certifies(&bonds, the_largest_and(1)));
    assert!(!certifies(&bonds, without_the_largest));
}

/// A genesis names at most the validators a committee holds; the others have to join later.
#[test]
fn a_genesis_holds_no_more_validators_than_a_committee() {
    let (fixture, _) = staked_committee_manifest(
        Network::Development,
        1,
        SPENDER_ATOMS,
        &vec![BOND; SEATS as usize + 1],
    );
    let path = directory("stake-genesis-capacity");
    let opened = ChainStore::open(&path, &fixture.manifest);
    let _ = std::fs::remove_dir_all(&path);
    assert!(opened.is_err(), "a genesis of 65 validators opens");
}

/// The members of `committee` from the first on, as far as `count` goes, in the order a
/// certificate lists them.
fn seats_in(
    committee: &ActiveCommittee,
    keys: &[MlDsa65KeygenSeed],
    count: u32,
) -> Vec<CommitteeSeat> {
    committee
        .active()
        .iter()
        .zip(0..count)
        .map(|(member, signer_index)| {
            let seed = keys
                .iter()
                .find(|seed| *seed.public_key().as_bytes() == member.consensus_public_key)
                .expect("the key of a member");
            CommitteeSeat {
                signer_index,
                seed: MlDsa65KeygenSeed::from_bytes(*seed.as_bytes()),
            }
        })
        .collect()
}

/// 16 equal validators join 64: 64 sit with exactly the four fifths a committee has to hold, and
/// the quorum is taken of all 80, so 54 of the 64 have to sign and not 43.
#[test]
#[ignore = "acceptance: two short days with 64 signers; minutes"]
fn stake_outside_the_committee_counts_in_the_quorum() {
    let Joined {
        path,
        fixture,
        keys,
        mut node,
        ..
    } = with_validators_joining("stake-outside", 16);
    let committee = loop {
        let next = node.successor_committee().unwrap();
        if next.total_eligible_weight() != u128::from(SEATS) * BOND {
            break next;
        }
        let height = node.chain().finalized_head().unwrap().height();
        assert!(height < 3 * DAY_CUTS, "the validators never joined");
        node.advance_seated_for_test().unwrap();
    };
    let height = node.chain().finalized_head().unwrap().height();
    println!(
        "from cut {height}: {} members with {} of {}, quorum {}",
        committee.active().len(),
        committee
            .active()
            .iter()
            .map(|member| member.weight)
            .sum::<u128>(),
        committee.total_eligible_weight(),
        committee.quorum_weight()
    );
    assert_eq!(committee.total_eligible_weight(), 80 * BOND);
    assert_eq!(committee.active().len(), SEATS as usize);
    assert_eq!(committee.quorum_weight().div_ceil(BOND), 54);
    drop(node);

    let finalizes = |signers: u32| {
        let chain = ChainStore::open(&path, &fixture.manifest).unwrap();
        CutEngine::new(chain, seats_in(&committee, &keys, signers))
            .unwrap()
            .advance()
            .is_ok()
    };
    assert!(!finalizes(53), "53 of 64 hold no quorum of the 80");
    assert!(finalizes(54), "54 of 64 do");
    let _ = std::fs::remove_dir_all(&path);
}

/// 17 equal validators join 64: the 64 would hold less than four fifths, so no new committee can
/// form, the one in office goes on, and the chain with it.
#[test]
#[ignore = "acceptance: two short days with 64 signers; minutes"]
fn the_committee_stays_in_office_when_a_new_one_would_hold_too_little_stake() {
    let Joined { path, mut node, .. } = with_validators_joining("stake-undercovered", 17);
    let before = node.successor_committee().unwrap().validator_set_id();
    let end = 2 * DAY_CUTS + 16;
    while node.chain().finalized_head().unwrap().height() < end {
        node.advance_seated_for_test().unwrap();
    }
    let committee = node.successor_committee().unwrap();
    println!(
        "at cut {end}: {} members, {} eligible, quorum {}",
        committee.active().len(),
        committee.total_eligible_weight(),
        committee.quorum_weight()
    );
    assert_eq!(committee.total_eligible_weight(), u128::from(SEATS) * BOND);
    assert_eq!(
        committee.validator_set_id(),
        before,
        "the committee in office stays"
    );
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

/// 81 live validators of equal stake, one newcomer with a smallest delegation more than the rest: no
/// new committee can form, so it stays out however long that lasts, though it holds more than the last
/// seat. Once one validator stops its heartbeats 80 are left, the 64 hold their four fifths again and
/// rotation goes on: the newcomer sits, and among equal stakes the lowest IDs keep the other seats.
#[test]
#[ignore = "acceptance: four short days with 64 signers; a quarter of an hour"]
fn rotation_waits_while_too_little_stake_sits_in_the_committee() {
    let mut joined = with_validators_joining("stake-rotation", 17);
    let in_office = joined.node.successor_committee().unwrap();
    let last_joined = joined.ids.len() - 1;
    let newcomer = joined.ids[SEATS as usize];

    joined.advance_to(DAY_CUTS + 8);
    joined.heartbeats(None, 1_000);
    joined.delegate(last_joined, newcomer);
    for epoch in [2, 3] {
        joined.advance_to(epoch * DAY_CUTS + 16);
        let next = joined.node.successor_committee().unwrap();
        println!(
            "epoch {epoch}: {} members, {} eligible, the same committee: {}",
            next.active().len(),
            next.total_eligible_weight(),
            next.validator_set_id() == in_office.validator_set_id()
        );
        assert_eq!(
            next.validator_set_id(),
            in_office.validator_set_id(),
            "nobody rotates in epoch {epoch}"
        );
    }

    // Keep all members online except the latest arrival.
    joined.heartbeats(Some(last_joined), 2_000);
    let committee = loop {
        let next = joined.node.successor_committee().unwrap();
        if next.validator_set_id() != in_office.validator_set_id() {
            break next;
        }
        let height = joined.node.chain().finalized_head().unwrap().height();
        assert!(height < 5 * DAY_CUTS, "rotation never went on");
        joined.node.advance_seated_for_test().unwrap();
    };
    let height = joined.node.chain().finalized_head().unwrap().height();
    let newcomers = committee
        .active()
        .iter()
        .filter(|member| joined.ids[SEATS as usize..].contains(&member.validator_id))
        .count();
    println!(
        "from cut {height}: {} members, {newcomers} new, {} eligible, quorum {}, first {}",
        committee.active().len(),
        committee.total_eligible_weight(),
        committee.quorum_weight(),
        committee.active()[0].weight
    );
    assert_eq!(
        newcomers, 1,
        "the one with more stake sits, equal stakes go by ID"
    );
    assert_eq!(committee.active()[0].validator_id, newcomer);
    assert_eq!(committee.active().len(), SEATS as usize);
    assert_eq!(
        committee.total_eligible_weight(),
        80 * BOND + MIN_DELEGATION_ATOMS
    );

    // The incoming committee reaches quorum with the new member's vote.
    let Joined {
        path,
        fixture,
        keys,
        node,
        ..
    } = joined;
    drop(node);
    let chain = ChainStore::open(&path, &fixture.manifest).unwrap();
    let seats = seats_in(&committee, &keys, SEATS);
    let mut node = CutEngine::new(chain, seats).unwrap();
    for _ in 0..8 {
        node.advance_seated_for_test().unwrap();
    }
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

/// What a validator's owner signs, paid by another key: `role` says which authority the rules ask
/// for, and what the operation releases comes back with the rest of the coin.
fn by_owner(
    profile: ConsensusProfile,
    from: u64,
    payer: &MlDsa65KeygenSeed,
    (input, amount): (OutPoint, u128),
    released: u128,
    (owner, role): (&MlDsa65KeygenSeed, u8),
    operation: NativeOperation,
) -> WireTransaction {
    let rules = profile.execution_rules();
    let limits = rules.ledger().transaction_limits();
    let lock = SpendLock::for_mldsa65(payer.public_key().as_bytes());
    let body = TransactionBody::new(
        rules.protocol_version(),
        rules.chain_id(),
        rules.ledger().hash(),
        operation.transaction_type(),
        from,
        from + MAX_TRANSACTION_VALIDITY_CUTS,
        vec![input],
        vec![TxOutput {
            amount: amount + released - FEE_MARGIN / 8,
            lock,
        }],
        Some(operation),
        limits,
    )
    .unwrap();
    let spend = body.spend_message(0, amount, lock).unwrap();
    let spend = payer
        .sign(spend.as_bytes(), SPEND_CONTEXT, [0x51; 32])
        .unwrap();
    let authority = body.operation_authorization_message(role);
    let authority = owner
        .sign(authority.as_bytes(), OPERATION_CONTEXT, [0x52; 32])
        .unwrap();
    WireTransaction::new(
        body,
        vec![
            Witness::inline(payer.public_key().to_bytes(), spend.to_bytes()),
            Witness::inline(owner.public_key().to_bytes(), authority.to_bytes()),
        ],
        limits,
    )
    .unwrap()
}

/// One delegator with ten times the stake of each of four validators bonds it all to one of them.
/// From the committee after that its validator holds 11 of 14 stakes and finalizes alone, while
/// the other three together no longer can: nothing in the rules bounds the stake of a validator.
#[test]
#[ignore = "acceptance: up to four short days; a minute"]
fn a_large_delegator_can_give_one_validator_a_quorum_of_its_own() {
    let delegated = 10 * BOND;
    let funded = delegated + FEE_MARGIN;
    let (mut fixture, members) = committee_manifest(Network::Development, 1, funded, 4, BOND);
    fixture.manifest.cuts_per_day = Some(DAY_CUTS);
    let path = directory("stake-concentration");
    let chain = ChainStore::open(&path, &fixture.manifest).unwrap();
    let seats = seats_of(&chain, &members);
    let mut node = CutEngine::new(chain, seats).unwrap();
    node.advance_seated_for_test().unwrap();

    let target = members[3].validator_id;
    let (owner, outpoint, amount) = genesis_outpoints(&fixture)[0];
    let seed = &fixture.spenders[owner].seed;
    let lock = SpendLock::for_mldsa65(seed.public_key().as_bytes());
    let from = node.chain().finalized_head().unwrap().height() + 1;
    let bond = signed(
        node.chain().rules().genesis(),
        from,
        seed,
        (outpoint, amount),
        amount - delegated - FEE_MARGIN / 2,
        NativeOperation::Bond {
            validator_id: target,
            owner_lock: lock,
            reward_lock: lock,
            amount: delegated,
        },
    );
    mine_body(&mut node, from, vec![bond], 0);
    for _ in 0..3 {
        node.advance_seated_for_test().unwrap();
    }

    let committee = loop {
        let next = node.successor_committee().unwrap();
        if next.active()[0].validator_id == target {
            break next;
        }
        let height = node.chain().finalized_head().unwrap().height();
        assert!(
            height < 4 * DAY_CUTS,
            "the stake never reached the committee"
        );
        node.advance_seated_for_test().unwrap();
    };
    let height = node.chain().finalized_head().unwrap().height();
    println!(
        "from cut {height} on: weight {} of {}, quorum {}",
        committee.active()[0].weight,
        committee.total_eligible_weight(),
        committee.quorum_weight()
    );
    assert_eq!(committee.active()[0].weight, BOND + delegated);
    assert!(committee.active()[0].weight >= committee.quorum_weight());
    drop(node);

    let keys = members
        .iter()
        .map(|member| MlDsa65KeygenSeed::from_bytes(*member.seed.as_bytes()))
        .collect::<Vec<_>>();
    let finalizes = |seats: Vec<CommitteeSeat>| {
        let chain = ChainStore::open(&path, &fixture.manifest).unwrap();
        CutEngine::new(chain, seats).unwrap().advance().is_ok()
    };
    let others = seats_in(&committee, &keys, 4)
        .into_iter()
        .filter(|seat| seat.signer_index != 0)
        .collect();
    assert!(!finalizes(others), "the three others hold no quorum");
    assert!(
        finalizes(seats_in(&committee, &keys, 1)),
        "the one finalizes alone"
    );
    let _ = std::fs::remove_dir_all(&path);
}
