//! Exercise stake and work payouts at committee scale through exits, slashing and
//! restart. Compare full and pruned state after each cut.
//!
//! `TENRAI_STAKERS_FULL` and `TENRAI_STAKERS_OTHERS` set the delegation load.
//! `TENRAI_STAKERS_EXITS` and `TENRAI_STAKERS_LOAD` set the exit and work load.

use super::load_fixture::{
    FundedGenesis, Spender, Validator, committee_manifest, genesis_funds, profile_for, seats_of,
};
use super::payments::{Funded, KeyProfile, lock_of, payment};
use super::prefill::{Round, build_dataset, directory, round_from, seed_inputs, share_dataset};
use super::process_stats;
use super::saturated::{SPENDERS, mine_body_paying};
use super::work_rewards::{Mined, check_work_rewards, payout_of};
use crate::chain::bootstrap::ChainStore;
use crate::chain::engine::{CutEngine, CutOutcome, CutTiming};
use crate::chain::snapshot_bridge_tests::DAY_CUTS;
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};
use tenrai_auth::MlDsa65KeygenSeed;
use tenrai_primitives::params::consensus::MAX_TRANSACTION_VALIDITY_CUTS;
use tenrai_primitives::{Hash384, SpendLock};
use tenrai_traidag::transaction::{EquivocationEvidence, SPEND_CONTEXT};
use tenrai_traidag::{
    ConsensusProfile, NativeOperation, Network, OPERATION_CONTEXT, OutPoint, ParentSet, PosState,
    StakePositionKind, StakePositionRecord, TransactionBody, TransactionType, TxOutput, Vote,
    VoteBody, VotePhase, WORK_HEADER_BYTES, WireTransaction, Witness, WorkBody,
    patricia::WalkLimits, stake_position_id,
};

#[path = "many_stakers/chain.rs"]
mod chain;
#[path = "many_stakers/layout.rs"]
mod layout;
#[path = "many_stakers/pair.rs"]
mod pair;
#[path = "many_stakers/payouts.rs"]
mod payouts;
#[path = "many_stakers/phases.rs"]
mod phases;
use chain::*;
pub(super) use chain::{evidence_report, positions, signed};
use layout::*;
use pair::*;
use payouts::{earned_phase, fund_phase, stake_phase};
use phases::*;

const SEATS: usize = 64;
/// Delegations carry two signatures and two copies of the key.
const PER_BODY: usize = 4;
/// Fee reserve for bonding and exiting a delegation.
const MARGIN: u128 = 100_000_000;
const FAN_OUT_FEE: u128 = 10_000;
const FAN_OUT_BLOCKS: usize = 64;
const PAYMENTS_PER_BODY: usize = 10;
const PAID_IN_LOAD: u128 = 1_000_000;
const LOAD_FEE: u128 = 10_000;
/// Give a payer's change time to finalize before its next turn.
const LOAD_GAP: usize = 4;

/// Fans out inputs on both nodes, using the current cut height for each round.
fn fund(
    pair: &mut Pair,
    fixture: &FundedGenesis,
    mut inputs: Vec<Funded>,
    (plan, first): (&[usize], KeyProfile),
    wanted: usize,
) -> Vec<Funded> {
    let profile = pair.full.chain().rules().genesis();
    for (index, fanout) in plan.iter().enumerate() {
        let from = pair.height().max(1);
        let round_of = |node: &mut CutEngine, inputs: &[Funded]| {
            let keys = if index == 0 {
                first
            } else {
                KeyProfile::Registered
            };
            let plan = Round {
                fanout: *fanout,
                fee: FAN_OUT_FEE,
                keys,
                blocks_per_cut: FAN_OUT_BLOCKS,
            };
            let done = round_from(node, profile, fixture, inputs, plan, from).unwrap();
            assert_eq!(
                done.fees_paid,
                FAN_OUT_FEE * done.transactions as u128,
                "every payment of the round from cut {from} took effect"
            );
            done.inputs
        };
        let next = round_of(&mut pair.full, &inputs);
        round_of(&mut pair.pruned, &inputs);
        inputs = next;
    }
    pair.compare(pair.height());
    assert!(inputs.len() >= wanted, "{} outputs", inputs.len());
    inputs
}

#[test]
#[ignore = "acceptance: thousands of stake positions on 64 validators over three short days; minutes"]
fn many_stakers_are_paid_once_a_day_alike_on_a_full_and_a_pruned_node() {
    in_phases("many-stakers", |phase| match phase.stage().as_str() {
        "start" => fund_phase(phase),
        "earned" => earned_phase(phase),
        "stake" => stake_phase(phase),
        stage => panic!("the many stakers have no stage {stage}"),
    });
}

/// Cuts at the registration cap under payments, before and after a restart of both nodes.
const CAP_CUTS: usize = 12;

#[test]
fn one_certified_availability_gives_a_full_and_a_pruned_node_the_same_cut_at_the_cap() {
    let profile = profile_for(Network::Development);
    let registration_cap = profile.admission().registration_limits().blocks as usize;
    let load_blocks = registration_cap / 2;
    let load_payers = load_blocks * PAYMENTS_PER_BODY * LOAD_GAP;
    let plan = widths(load_payers.div_ceil(SPENDERS));
    let (mut fixture, members) = committee_manifest(
        Network::Development,
        SPENDERS,
        funding(
            &plan,
            profile.rule_set_parameters().minimum_delegation_atoms() + MARGIN,
        ),
        SEATS,
        profile.rule_set_parameters().minimum_self_bond_atoms(),
    );
    fixture.manifest.cuts_per_day = Some(DAY_CUTS);
    let (full_path, pruned_path) = (directory("cap-full"), directory("cap-pruned"));
    let full = ChainStore::open(&full_path, &fixture.manifest).unwrap();
    let pruned = ChainStore::open_with_storage_mode(
        &pruned_path,
        &fixture.manifest,
        crate::StorageConfig::pruned(1).unwrap(),
    )
    .unwrap();
    let (full_seats, pruned_seats) = (seats_of(&full, &members), seats_of(&pruned, &members));
    let mut pair = Pair {
        full: CutEngine::new(full, full_seats).unwrap(),
        pruned: CutEngine::new(pruned, pruned_seats).unwrap(),
        salt: 0,
        costs: Costs::default(),
        spenders: &fixture.spenders,
        load: None,
        blocks: BTreeMap::new(),
        wide: 0,
        proposals: Proposals::default(),
    };
    pair.pruned.keep_state_history_cuts(0);
    pair.advance();
    let threads = std::thread::available_parallelism().map_or(4, std::num::NonZeroUsize::get);
    let (_, dataset) = build_dataset(&mut pair.full, threads);
    share_dataset(&mut pair.pruned, std::sync::Arc::clone(&dataset));
    let seeds = seed_inputs(&fixture);
    let payers = fund(
        &mut pair,
        &fixture,
        seeds,
        (&plan, KeyProfile::FirstUse),
        load_payers,
    );
    pair.load = Some(Load {
        payers: payers.into_iter().take(load_payers).collect(),
        next: 0,
        per_cut: load_blocks * PAYMENTS_PER_BODY,
    });
    pair.wide = registration_cap - load_blocks;

    // A pace change during a retry must preserve the availability reserved for the slot.
    let cap_cuts = |pair: &mut Pair| {
        for cut in 0..CAP_CUTS {
            pair.mine_next();
            pair.pruned.set_cut_pace_late_for_test(cut % 2 == 1);
            pair.full.set_cut_pace_late_for_test(false);
            let first = pair.full.seated_receipt_for_test().unwrap();
            pair.full.set_cut_pace_late_for_test(true);
            let again = pair.full.seated_receipt_for_test().unwrap();
            assert_eq!(
                first.outcome(),
                again.outcome(),
                "a leader names one availability for its slot"
            );
            pair.install_next();
        }
    };
    cap_cuts(&mut pair);
    let reopen = Reopen {
        full_path: full_path.clone(),
        pruned_path: pruned_path.clone(),
        manifest: &fixture.manifest,
        members: &members,
        dataset: std::sync::Arc::clone(&dataset),
    };
    pair = pair.restart(&reopen);
    cap_cuts(&mut pair);
    pair.costs
        .print("cuts at the registration cap, with a restart");
    let (paced, unexplained) = pair.proposals.print();
    assert_eq!(
        paced, CAP_CUTS,
        "a late pace narrows the pruned node's own proposal on every other cut"
    );
    assert_eq!(
        unexplained, 0,
        "on time, both would propose the same blocks"
    );
    assert!(
        pair.proposals
            .differing
            .iter()
            .all(|(_, named, own, _)| own < named),
        "a late pace names fewer blocks"
    );
    assert_eq!(
        pair.proposals.most_registered, registration_cap,
        "cuts registered as many blocks as a cut takes"
    );

    drop(pair);
    let _ = std::fs::remove_dir_all(&full_path);
    let _ = std::fs::remove_dir_all(&pruned_path);
}
