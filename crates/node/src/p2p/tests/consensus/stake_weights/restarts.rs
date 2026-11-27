use super::*;
use crate::genesis::manifest::GenesisManifest;

const RESTARTS_AROUND_THE_CHANGE: u64 = 8;

/// One node that never stops and one that restarts, fed the same blocks.
struct Two<'a> {
    steady: CutEngine,
    again: Option<CutEngine>,
    again_path: PathBuf,
    manifest: &'a GenesisManifest,
    keys: Vec<MlDsa65KeygenSeed>,
    seats: u32,
    salt: u32,
}

impl Two<'_> {
    fn height(&self) -> u64 {
        self.steady.chain().finalized_head().unwrap().height()
    }

    fn mine(&mut self, transaction: WireTransaction) {
        let registration = self.height() + 1;
        let (header, body) =
            mine_body(&mut self.steady, registration, vec![transaction], self.salt);
        self.salt += 1;
        self.again
            .as_mut()
            .unwrap()
            .pool_mut()
            .admit_raw_at(registration, header, body)
            .expect("the other node takes the same block");
    }

    fn advance(&mut self) {
        self.steady.advance_seated_for_test().unwrap();
        let again = self.again.as_mut().unwrap();
        again.advance_seated_for_test().unwrap();
        // Each member signs while it sits, so the keys follow the committee across its change.
        let next = self.steady.successor_committee().unwrap();
        self.steady
            .replace_seats_for_test(seats_in(&next, &self.keys, self.seats));
        self.again
            .as_mut()
            .unwrap()
            .replace_seats_for_test(seats_in(&next, &self.keys, self.seats));
        let height = self.height();
        let again = self.again.as_ref().unwrap();
        assert_eq!(
            self.steady.chain().finalized_head().unwrap().cut_id(),
            again.chain().finalized_head().unwrap().cut_id(),
            "other cuts at {height}"
        );
        let (first, second) = (
            self.steady.successor_committee().unwrap(),
            again.successor_committee().unwrap(),
        );
        assert_eq!(
            first.validator_set_id(),
            second.validator_set_id(),
            "other committees after {height}"
        );
        assert_eq!(first.quorum_weight(), second.quorum_weight());
        assert_eq!(
            first.total_eligible_weight(),
            second.total_eligible_weight()
        );
    }

    fn restart(&mut self) {
        let committee = self.steady.successor_committee().unwrap();
        self.again = None;
        let chain = ChainStore::open(&self.again_path, self.manifest).unwrap();
        self.again =
            Some(CutEngine::new(chain, seats_in(&committee, &self.keys, self.seats)).unwrap());
    }
}

/// Stake moves early in an epoch and the next committee differs in its members and weights. Until
/// the epoch ends the committee in office stays with the weights it had, and a node that restarts
/// at every cut around the change holds what a node that never stopped holds: the same cuts, the
/// same state and the same next committee. Every member signs while it sits.
#[test]
#[ignore = "acceptance: a short day; a minute"]
fn a_restart_around_a_committee_change_changes_nothing() {
    let delegated = BOND / 2;
    let (mut fixture, members) = staked_committee_manifest(
        Network::Development,
        1,
        delegated + FEE_MARGIN,
        &[4 * BOND, 3 * BOND, 2 * BOND, BOND],
    );
    fixture.manifest.cuts_per_day = Some(DAY_CUTS);
    let keys = members
        .iter()
        .map(|member| MlDsa65KeygenSeed::from_bytes(*member.seed.as_bytes()))
        .collect::<Vec<_>>();
    let steady_path = directory("stake-restart-steady");
    let again_path = directory("stake-restart-again");
    let open = |path: &PathBuf, seats| {
        CutEngine::new(ChainStore::open(path, &fixture.manifest).unwrap(), seats).unwrap()
    };
    let in_office = open(&steady_path, Vec::new())
        .successor_committee()
        .unwrap();
    let seats = 4;
    let steady = open(&steady_path, seats_in(&in_office, &keys, seats));
    let again = open(&again_path, seats_in(&in_office, &keys, seats));
    let mut two = Two {
        steady,
        again: Some(again),
        again_path: again_path.clone(),
        manifest: &fixture.manifest,
        keys,
        seats,
        salt: 0,
    };
    two.advance();

    let leaving = &members[3];
    let target = members[2].validator_id;
    let (owner, coin, amount) = genesis_outpoints(&fixture)[0];
    let payer = &fixture.spenders[owner].seed;
    let lock = SpendLock::for_mldsa65(payer.public_key().as_bytes());
    let profile = two.steady.chain().rules().genesis();
    let from = two.height() + 1;
    let change = amount - delegated - FEE_MARGIN / 2;
    let bond = signed(
        profile,
        from,
        payer,
        (coin, amount),
        change,
        NativeOperation::Bond {
            validator_id: target,
            owner_lock: lock,
            reward_lock: lock,
            amount: delegated,
        },
    );
    let left = OutPoint {
        transaction_id: bond.transaction_id(),
        output_index: 0,
    };
    two.mine(bond);
    for _ in 0..3 {
        two.advance();
    }

    let nonce = two
        .steady
        .chain()
        .validator_heartbeat_snapshot(
            leaving.validator_id,
            &leaving.seed.public_key().to_bytes(),
            &[],
        )
        .unwrap()
        .validator()
        .owner_nonce();
    let from = two.height() + 1;
    let exit = by_owner(
        profile,
        from,
        payer,
        (left, change),
        0,
        (&leaving.seed, 0),
        NativeOperation::Exit {
            validator_id: leaving.validator_id,
            expected_owner_nonce: nonce,
        },
    );
    two.mine(exit);
    for _ in 0..3 {
        two.advance();
    }

    while two.height() < DAY_CUTS - RESTARTS_AROUND_THE_CHANGE {
        two.advance();
        assert_eq!(
            two.steady.successor_committee().unwrap().validator_set_id(),
            in_office.validator_set_id(),
            "the stake counts as it was until the epoch ends"
        );
    }
    let mut changed_at = None;
    while two.height() < DAY_CUTS + RESTARTS_AROUND_THE_CHANGE {
        two.restart();
        two.advance();
        let next = two.steady.successor_committee().unwrap();
        if changed_at.is_none() && next.validator_set_id() != in_office.validator_set_id() {
            changed_at = Some(two.height());
        }
    }

    let committee = two.steady.successor_committee().unwrap();
    println!(
        "the next committee from cut {changed_at:?}: {} members, {} eligible, quorum {}",
        committee.active().len(),
        committee.total_eligible_weight(),
        committee.quorum_weight()
    );
    assert!(changed_at.is_some(), "the committee changed");
    assert_eq!(committee.active().len(), 3);
    assert_eq!(committee.total_eligible_weight(), 9 * BOND + delegated);
    assert_eq!(committee.active()[2].validator_id, target);
    assert_eq!(committee.active()[2].weight, 2 * BOND + delegated);
    assert!(
        committee
            .active()
            .iter()
            .all(|member| member.validator_id != leaving.validator_id),
        "the one that left has no seat"
    );
    drop(two);
    let _ = std::fs::remove_dir_all(&steady_path);
    let _ = std::fs::remove_dir_all(&again_path);
}
