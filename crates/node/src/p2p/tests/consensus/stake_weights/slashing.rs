use super::super::load_fixture::Validator;
use super::super::many_stakers_tests::evidence_report;
use super::super::payments::Funded;
use super::*;
use tenrai_traidag::transaction::EquivocationEvidence;
use tenrai_traidag::{
    StakePositionKind, StakePositionLifecycle, StakePositionRecord, Vote, VoteBody, VotePhase,
    stake_position_id,
};

const DELEGATED: u128 = 5 * MIN_DELEGATION_ATOMS;

/// Four validators of equal stake, a delegation to the last one that then signs two precommits for
/// one height and asks to leave, its delegation unbonding as well.
struct Leaving {
    path: PathBuf,
    node: CutEngine,
    fixture: FundedGenesis,
    keys: Vec<MlDsa65KeygenSeed>,
    member: Validator,
    delegation: Hash384,
    self_bond: Hash384,
    evidence: EquivocationEvidence,
}

fn position(node: &CutEngine, id: Hash384) -> Option<StakePositionRecord> {
    positions(node.chain())
        .into_iter()
        .find(|position| position.position_id() == id)
}

/// Each member signs while it sits, so the keys follow the committee across its change.
fn advance(node: &mut CutEngine, keys: &[MlDsa65KeygenSeed], cuts: u64) {
    for _ in 0..cuts {
        node.advance_seated_for_test().unwrap();
        let next = node.successor_committee().unwrap();
        node.replace_seats_for_test(seats_in(&next, keys, 4));
    }
}

fn height(node: &CutEngine) -> u64 {
    node.chain().finalized_head().unwrap().height()
}

/// Two precommits of `member` for different cuts at the head's height, as the committee in office.
fn equivocation(node: &CutEngine, member: &Validator) -> EquivocationEvidence {
    let chain = node.chain();
    let committee = chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())
        .unwrap()
        .active_committee()
        .unwrap();
    let signer = committee
        .active()
        .iter()
        .position(|seat| seat.validator_id == member.validator_id)
        .expect("the member sits");
    let at = height(node);
    let rules = chain.rules().at(at).execution_rules();
    let vote = |value: u8| {
        Vote::sign(
            VoteBody::new(
                rules.chain_id(),
                rules.protocol_version(),
                committee.validator_set_id(),
                at,
                0,
                VotePhase::Precommit,
                Hash384([value; 48]),
            ),
            u32::try_from(signer).unwrap(),
            &member.seed,
            [value; 32],
        )
        .unwrap()
        .encode()
    };
    let (first, second) = (vote(0x61), vote(0x62));
    if first < second {
        EquivocationEvidence::vote(first, second)
    } else {
        EquivocationEvidence::vote(second, first)
    }
}

fn leaving(label: &str) -> Leaving {
    let (mut fixture, members) =
        committee_manifest(Network::Development, 3, SPENDER_ATOMS, 4, BOND);
    fixture.manifest.cuts_per_day = Some(DAY_CUTS);
    let path = directory(label);
    let chain = ChainStore::open(&path, &fixture.manifest).unwrap();
    let seats = seats_of(&chain, &members);
    let mut node = CutEngine::new(chain, seats).unwrap();
    let keys = members
        .iter()
        .map(|member| MlDsa65KeygenSeed::from_bytes(*member.seed.as_bytes()))
        .collect::<Vec<_>>();
    advance(&mut node, &keys, 1);
    let member = members.into_iter().nth(3).unwrap();
    let coins = genesis_outpoints(&fixture);
    let payer = &fixture.spenders[coins[0].0].seed;
    let lock = SpendLock::for_mldsa65(payer.public_key().as_bytes());
    let profile = node.chain().rules().genesis();

    let from = height(&node) + 1;
    let change = coins[0].2 - DELEGATED - FEE_MARGIN / 4;
    let bond = signed(
        profile,
        from,
        payer,
        (coins[0].1, coins[0].2),
        change,
        NativeOperation::Bond {
            validator_id: member.validator_id,
            owner_lock: lock,
            reward_lock: lock,
            amount: DELEGATED,
        },
    );
    let delegation = stake_position_id(
        profile.execution_rules().chain_id(),
        bond.transaction_id(),
        0,
    );
    let paid = (
        OutPoint {
            transaction_id: bond.transaction_id(),
            output_index: 0,
        },
        change,
    );
    mine_body(&mut node, from, vec![bond], 0);
    advance(&mut node, &keys, 3);

    let evidence = equivocation(&node, &member);
    let nonce = node
        .chain()
        .validator_heartbeat_snapshot(
            member.validator_id,
            &member.seed.public_key().to_bytes(),
            &[],
        )
        .unwrap()
        .validator()
        .owner_nonce();
    let from = height(&node) + 1;
    let exit = by_owner(
        profile,
        from,
        &fixture.spenders[coins[1].0].seed,
        (coins[1].1, coins[1].2),
        0,
        (&member.seed, 0),
        NativeOperation::Exit {
            validator_id: member.validator_id,
            expected_owner_nonce: nonce,
        },
    );
    let unbond = signed(
        profile,
        from,
        payer,
        paid,
        paid.1 - FEE_MARGIN / 8,
        NativeOperation::Unbond {
            position_id: delegation,
            expected_position_nonce: position(&node, delegation).unwrap().position_nonce(),
        },
    );
    mine_body(&mut node, from, vec![exit, unbond], 1);
    advance(&mut node, &keys, 3);
    let self_bond = positions(node.chain())
        .into_iter()
        .find(|position| {
            position.validator_id() == member.validator_id
                && position.kind() == StakePositionKind::SelfBond
        })
        .expect("the self-bond")
        .position_id();
    Leaving {
        path,
        node,
        fixture,
        keys,
        member,
        delegation,
        self_bond,
        evidence,
    }
}

impl Leaving {
    fn report(&mut self) {
        let coins = genesis_outpoints(&self.fixture);
        let reporter = Funded {
            outpoint: coins[2].1,
            amount: coins[2].2,
            owner: coins[2].0,
        };
        let profile = self.node.chain().rules().genesis();
        let from = height(&self.node) + 1;
        let report = evidence_report(
            profile,
            from,
            &self.fixture.spenders,
            &reporter,
            self.evidence.clone(),
        );
        mine_body(&mut self.node, from, vec![report], 2);
        advance(&mut self.node, &self.keys, 3);
    }

    /// The self-bond is burned and the delegation keeps nine tenths, detached from the validator,
    /// to be withdrawn on its own schedule.
    fn slashed(&self) {
        assert!(
            position(&self.node, self.self_bond).is_none(),
            "the self-bond is burned"
        );
        let delegation = position(&self.node, self.delegation).expect("the delegation stays");
        println!(
            "the delegation after the slash: {:?}",
            delegation.lifecycle()
        );
        assert_eq!(delegation.principal_atoms(), DELEGATED - DELEGATED / 10);
        assert!(matches!(
            delegation.lifecycle(),
            StakePositionLifecycle::DetachedUnbonding { .. }
        ));
    }

    fn finish(self) {
        drop(self.node);
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Evidence against a member that asked to leave and whose delegation unbonds, reported while both
/// still wait in the exit queue: the slash reaches them all the same.
#[test]
#[ignore = "acceptance: a short day; a minute"]
fn evidence_reaches_the_stake_of_a_member_that_asked_to_leave() {
    let mut leaving = leaving("stake-slash-requested");
    for id in [leaving.self_bond, leaving.delegation] {
        assert!(matches!(
            position(&leaving.node, id).unwrap().lifecycle(),
            StakePositionLifecycle::ExitRequested { .. }
        ));
    }
    leaving.report();
    leaving.slashed();
    leaving.finish();
}

/// Evidence of two precommits the member signed late in its last epoch, reported in the next epoch once
/// the exit took effect and the stake unbonds: still within the evidence window, so it reaches the
/// unbonding self-bond and the delegation as it would have before.
#[test]
#[ignore = "acceptance: two short days; a minute"]
fn evidence_from_the_last_epoch_reaches_stake_that_unbonds_after_the_change() {
    let mut leaving = leaving("stake-slash-unbonding");
    while height(&leaving.node) < DAY_CUTS - 8 {
        advance(&mut leaving.node, &leaving.keys, 1);
    }
    leaving.evidence = equivocation(&leaving.node, &leaving.member);
    while height(&leaving.node) < DAY_CUTS + 16 {
        advance(&mut leaving.node, &leaving.keys, 1);
    }
    assert!(
        leaving
            .node
            .successor_committee()
            .unwrap()
            .active()
            .iter()
            .all(|seat| seat.validator_id != leaving.member.validator_id),
        "the exit took effect"
    );
    for id in [leaving.self_bond, leaving.delegation] {
        let lifecycle = position(&leaving.node, id).unwrap().lifecycle();
        println!("before the report: {lifecycle:?}");
        assert!(matches!(lifecycle, StakePositionLifecycle::Unbonding(_)));
    }
    leaving.report();
    leaving.slashed();
    leaving.finish();
}
