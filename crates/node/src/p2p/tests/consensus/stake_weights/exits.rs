use super::*;
use tenrai_traidag::{StakePositionLifecycle, stake_position_id};

/// A committee extension pins stake to the current snapshot. Pending exits stay
/// slashable and cannot withdraw until an eligible successor accounts for them.
#[test]
#[ignore = "acceptance: fourteen short days of unbonding; minutes"]
fn a_committee_that_stays_holds_every_exit_from_it() {
    let delegated = MIN_DELEGATION_ATOMS;
    let (mut fixture, members) =
        committee_manifest(Network::Development, 3, SPENDER_ATOMS, 4, BOND);
    fixture.manifest.cuts_per_day = Some(DAY_CUTS);
    let path = directory("stake-exits-held");
    let chain = ChainStore::open(&path, &fixture.manifest).unwrap();
    let seats = seats_of(&chain, &members);
    let mut node = CutEngine::new(chain, seats).unwrap();
    let keys = members
        .iter()
        .map(|member| MlDsa65KeygenSeed::from_bytes(*member.seed.as_bytes()))
        .collect::<Vec<_>>();
    let height = |node: &CutEngine| node.chain().finalized_head().unwrap().height();
    // Each member signs while it sits, so the keys follow the committee across its change.
    let advance = |node: &mut CutEngine, cuts: u64| {
        for _ in 0..cuts {
            node.advance_seated_for_test().unwrap();
            let next = node.successor_committee().unwrap();
            node.replace_seats_for_test(seats_in(&next, &keys, 4));
        }
    };
    advance(&mut node, 1);

    let leaving = &members[3];
    let coins = genesis_outpoints(&fixture);
    let payer = &fixture.spenders[coins[0].0].seed;
    let lock = SpendLock::for_mldsa65(payer.public_key().as_bytes());
    let profile = node.chain().rules().genesis();
    let position = |node: &CutEngine, id: Hash384| {
        positions(node.chain())
            .into_iter()
            .find(|position| position.position_id() == id)
    };

    let from = height(&node) + 1;
    let change = coins[0].2 - delegated - FEE_MARGIN / 4;
    let bond = signed(
        profile,
        from,
        payer,
        (coins[0].1, coins[0].2),
        change,
        NativeOperation::Bond {
            validator_id: leaving.validator_id,
            owner_lock: lock,
            reward_lock: lock,
            amount: delegated,
        },
    );
    let delegation = stake_position_id(
        profile.execution_rules().chain_id(),
        bond.transaction_id(),
        0,
    );
    let mut paid = (
        OutPoint {
            transaction_id: bond.transaction_id(),
            output_index: 0,
        },
        change,
    );
    mine_body(&mut node, from, vec![bond], 0);
    advance(&mut node, 3);
    assert!(
        position(&node, delegation).is_some(),
        "the delegation is bonded"
    );

    // Nobody is alive for the next epochs any more: the committee takes the delegation in at the first
    // epoch end and from then on stays.
    while height(&node) < 2 * DAY_CUTS + 16 {
        advance(&mut node, 1);
    }
    let in_office = node.successor_committee().unwrap();
    while height(&node) < 3 * DAY_CUTS + 16 {
        advance(&mut node, 1);
    }
    assert_eq!(
        node.successor_committee().unwrap().validator_set_id(),
        in_office.validator_set_id(),
        "the committee in office stays"
    );

    let nonce = node
        .chain()
        .validator_heartbeat_snapshot(
            leaving.validator_id,
            &leaving.seed.public_key().to_bytes(),
            &[],
        )
        .unwrap()
        .validator()
        .owner_nonce();
    let from = height(&node) + 1;
    let exit = by_owner(
        profile,
        from,
        payer,
        paid,
        0,
        (&leaving.seed, 0),
        NativeOperation::Exit {
            validator_id: leaving.validator_id,
            expected_owner_nonce: nonce,
        },
    );
    paid = (
        OutPoint {
            transaction_id: exit.transaction_id(),
            output_index: 0,
        },
        paid.1 - FEE_MARGIN / 8,
    );
    mine_body(&mut node, from, vec![exit], 1);
    advance(&mut node, 3);

    let from = height(&node) + 1;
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
    mine_body(&mut node, from, vec![unbond], 2);
    advance(&mut node, 3);

    let self_bond = positions(node.chain())
        .into_iter()
        .find(|position| {
            position.validator_id() == leaving.validator_id && position.position_id() != delegation
        })
        .expect("the self-bond")
        .position_id();
    let withdrawable = 14 * DAY_CUTS;
    while height(&node) < withdrawable {
        advance(&mut node, 1);
    }
    for (name, id) in [("self-bond", self_bond), ("delegation", delegation)] {
        let held = position(&node, id).unwrap();
        println!(
            "the {name} at cut {}: {:?}",
            height(&node),
            held.lifecycle()
        );
        assert!(
            matches!(
                held.lifecycle(),
                StakePositionLifecycle::ExitRequested { .. }
            ),
            "the {name} stays requested while the committee that counts it is in office"
        );
    }

    // Withdrawals after the unbonding delay, each paid from a coin of its own, change nothing.
    let from = height(&node) + 1;
    let withdrawals = [(1, &leaving.seed, self_bond), (2, payer, delegation)]
        .into_iter()
        .map(|(coin, owner, id)| {
            let held = position(&node, id).unwrap();
            by_owner(
                profile,
                from,
                &fixture.spenders[coins[coin].0].seed,
                (coins[coin].1, coins[coin].2),
                held.principal_atoms(),
                (owner, 1),
                NativeOperation::Withdraw {
                    position_id: id,
                    expected_position_nonce: held.position_nonce(),
                },
            )
        })
        .collect();
    mine_body(&mut node, from, withdrawals, 3);
    advance(&mut node, 3);
    assert!(
        position(&node, self_bond).is_some(),
        "the self-bond is still bound"
    );
    assert!(
        position(&node, delegation).is_some(),
        "the delegation is still bound"
    );

    let committee = node.successor_committee().unwrap();
    let seat = committee
        .active()
        .iter()
        .find(|member| member.validator_id == leaving.validator_id)
        .expect("it still sits");
    let before = in_office
        .active()
        .iter()
        .find(|member| member.validator_id == leaving.validator_id)
        .unwrap();
    assert_eq!(
        seat.weight, before.weight,
        "with the weight of the stake still bound"
    );
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}
