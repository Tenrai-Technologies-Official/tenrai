use super::{
    merge::modeled_outpoint,
    tests::{balance, coin_at, fixture, lock, request, rules},
    *,
};
use crate::AddressBranch;

/// `count` outputs of `amount` on receiving address `index`, with markers from `first`.
fn outputs(wallet: &Wallet, index: u32, first: u8, count: u8, amount: u128) -> Vec<Coin> {
    (0..count)
        .map(|offset| {
            coin_at(
                wallet,
                first + offset,
                amount,
                AddressBranch::Receive,
                index,
            )
        })
        .collect()
}

/// The coins after the steps: their inputs gone, their outputs added.
fn after(coins: &[Coin], steps: &[(SpendLock, Plan)]) -> Vec<Coin> {
    let spent = steps
        .iter()
        .flat_map(|(_, plan)| plan.inputs.iter().map(|coin| coin.outpoint))
        .collect::<BTreeSet<_>>();
    let mut left = coins
        .iter()
        .filter(|coin| !spent.contains(&coin.outpoint))
        .copied()
        .collect::<Vec<_>>();
    for (destination, plan) in steps {
        left.push(Coin {
            outpoint: modeled_outpoint(plan).unwrap(),
            amount: plan.body.outputs()[0].amount,
            lock: *destination,
            path: plan.inputs[0].path,
        });
    }
    left
}

fn payment<'a>(wallet: &Wallet, coins: &'a [Coin], amount: u128) -> Request<'a> {
    let mut payment = request(coins, lock(wallet, AddressBranch::Change, 0));
    payment.payments = vec![TxOutput {
        amount,
        lock: lock(wallet, AddressBranch::Receive, 9),
    }];
    payment
}

#[test]
fn outputs_too_many_for_one_payment_are_merged_each_address_into_itself() {
    let fixture = fixture();
    let wallet = &fixture.wallet;
    let rules = rules();
    let mut coins = outputs(wallet, 0, 0x10, 40, 100_000);
    coins.extend(outputs(wallet, 1, 0x60, 30, 90_000));
    let sending = 3_000_000;
    assert!(matches!(
        plan(&rules, &payment(wallet, &coins, sending)),
        Err(SpendError::CompoundNeeded)
    ));

    let merge = plan_merge(
        &rules,
        &coins,
        sending,
        FeePolicy::PerMass(2),
        40,
        &BTreeSet::new(),
        |lock| lock,
    )
    .unwrap();
    assert!(!merge.steps.is_empty());
    assert_eq!(merge.transactions, merge.steps.len());
    assert_eq!(
        merge.outputs,
        merge
            .steps
            .iter()
            .map(|(_, plan)| plan.inputs.len())
            .sum::<usize>()
    );
    for (destination, plan) in &merge.steps {
        assert!(plan.inputs.iter().all(|coin| coin.lock == *destination));
        assert_eq!(plan.body.outputs().len(), 1);
        assert_eq!(plan.body.outputs()[0].lock, *destination);
    }
    assert_eq!(
        merge.fee,
        merge.steps.iter().map(|(_, plan)| plan.fee).sum::<u128>()
    );
    let merged = after(&coins, &merge.steps);
    let paid = plan(&rules, &payment(wallet, &merged, sending)).unwrap();
    assert!(paid.inputs.len() <= rules.input_limit(0));
}

#[test]
fn compound_steps_do_not_reuse_an_outpoint() {
    let fixture = fixture();
    let wallet = &fixture.wallet;
    let rules = rules();
    let coins = outputs(wallet, 0, 0x10, 40, 100_000);
    let destination = lock(wallet, AddressBranch::Receive, 0);
    let (plans, skipped) =
        compound(&rules, &coins, destination, FeePolicy::PerMass(2), 40).unwrap();

    assert!(plans.len() > 1);
    assert_eq!(skipped, 0);
    let mut spent = BTreeSet::new();
    for plan in &plans {
        assert!(plan.inputs.iter().all(|coin| spent.insert(coin.outpoint)));
        assert!(plan.inputs.len() <= rules.input_limit(0));
        assert_eq!(plan.body.outputs().len(), 1);
        assert!(plan.mass <= rules.max_transaction_mass());
        assert_eq!(balance(plan), plan.fee);
        sign(&rules, plan, wallet, None).unwrap();
    }
}

#[test]
fn a_bounded_compound_stops_before_building_the_next_batch() {
    let fixture = fixture();
    let wallet = &fixture.wallet;
    let rules = rules();
    let coins = outputs(wallet, 0, 0x10, 40, 100_000);
    let destination = lock(wallet, AddressBranch::Receive, 0);
    let batch = compound_with_registered_locks_limited(
        &rules,
        &coins,
        destination,
        FeePolicy::PerMass(2),
        40,
        &BTreeSet::new(),
        2,
        2,
    )
    .unwrap();

    assert_eq!(batch.plans.len(), 2);
    assert_eq!(batch.skipped, 0);
    assert!(batch.deferred);
    let spent = batch
        .plans
        .iter()
        .flat_map(|plan| plan.inputs.iter().map(|coin| coin.outpoint))
        .collect::<BTreeSet<_>>();
    assert_eq!(
        spent.len(),
        batch
            .plans
            .iter()
            .map(|plan| plan.inputs.len())
            .sum::<usize>()
    );
}

#[test]
fn compounding_orders_the_same_plans_by_output_value() {
    let fixture = fixture();
    let wallet = &fixture.wallet;
    let mut rules = rules();
    rules.limits.max_inputs = 8;
    let raw = coin_at(wallet, 0x10, 5_400_000, AddressBranch::Receive, 0);
    let coins = (0..512)
        .map(|output_index| Coin {
            outpoint: OutPoint {
                output_index,
                ..raw.outpoint
            },
            amount: match output_index {
                511 => 31_475_000_000,
                504..=510 => 493_000_000,
                _ => raw.amount,
            },
            ..raw
        })
        .collect::<Vec<_>>();
    let registered = BTreeSet::from([raw.lock]);
    let build = |minimum| {
        compound_with_registered_locks_limited(
            &rules,
            &coins,
            raw.lock,
            FeePolicy::PerMass(2),
            40,
            &registered,
            64,
            minimum,
        )
        .unwrap()
    };
    let swept = build(1);
    let compounded = build(2);
    let mut seen = BTreeSet::new();
    for plan in &compounded.plans {
        assert_eq!(plan.inputs.len(), 8);
        assert!(plan.inputs.iter().all(|coin| seen.insert(coin.outpoint)));
        assert_eq!(balance(plan), plan.fee);
    }
    assert_eq!(seen.len(), coins.len());
    assert_eq!(compounded.skipped, 0);
    assert!(!compounded.deferred);

    let early_value = |batch: &CompoundBatch| {
        batch
            .plans
            .iter()
            .take(8)
            .map(|plan| plan.body.outputs()[0].amount)
            .sum::<u128>()
    };
    assert!(early_value(&swept) < 350_000_000);
    assert!(early_value(&compounded) > 35_000_000_000);
    let transactions = |batch: &CompoundBatch| {
        batch
            .plans
            .iter()
            .map(|plan| (plan.body.transaction_id(), plan.fee))
            .collect::<BTreeSet<_>>()
    };
    assert_eq!(transactions(&swept), transactions(&compounded));
    assert!(
        compounded.plans.windows(2).all(|plans| {
            plans[0].body.outputs()[0].amount >= plans[1].body.outputs()[0].amount
        })
    );
}

#[test]
fn more_outputs_than_one_round_merges_count_every_round() {
    let fixture = fixture();
    let wallet = &fixture.wallet;
    let rules = rules();
    let one = coin_at(wallet, 0xff, 100_000, AddressBranch::Receive, 0);
    let coins = (0..300)
        .map(|output_index| Coin {
            outpoint: OutPoint {
                transaction_id: one.outpoint.transaction_id,
                output_index,
            },
            ..one
        })
        .collect::<Vec<_>>();
    let merge = plan_merge(
        &rules,
        &coins,
        25_000_000,
        FeePolicy::PerMass(2),
        40,
        &BTreeSet::new(),
        |lock| lock,
    )
    .unwrap();
    assert!(merge.transactions > merge.steps.len());
    assert!(!merge.deferred);
    assert!(merge.fee > merge.steps.iter().map(|(_, plan)| plan.fee).sum::<u128>());
    let modeled = merge
        .steps
        .iter()
        .map(|(_, plan)| modeled_outpoint(plan).unwrap())
        .collect::<BTreeSet<_>>();
    assert_eq!(modeled.len(), merge.steps.len());
    assert!(
        modeled
            .iter()
            .all(|outpoint| outpoint.transaction_id != one.outpoint.transaction_id)
    );
    let after_first_round = after(&coins, &merge.steps);
    let unique = after_first_round
        .iter()
        .map(|coin| coin.outpoint)
        .collect::<BTreeSet<_>>();
    assert_eq!(unique.len(), after_first_round.len());
}

#[test]
fn a_bounded_merge_keeps_real_outpoints_and_reports_more_work() {
    let fixture = fixture();
    let wallet = &fixture.wallet;
    let rules = rules();
    let one = coin_at(wallet, 0xff, 100_000, AddressBranch::Receive, 0);
    let coins = (0..300)
        .map(|output_index| Coin {
            outpoint: OutPoint {
                transaction_id: one.outpoint.transaction_id,
                output_index,
            },
            ..one
        })
        .collect::<Vec<_>>();
    let merge = plan_merge_limited(
        &rules,
        &coins,
        25_000_000,
        FeePolicy::PerMass(2),
        40,
        &BTreeSet::new(),
        2,
        |lock| lock,
    )
    .unwrap();

    assert_eq!(merge.steps.len(), 2);
    assert_eq!(merge.transactions, 2);
    assert!(merge.deferred);
    assert!(merge.steps.len() < tenrai_primitives::params::wallet::MAX_COMPOUND_TRANSFERS_PER_RUN);
    let outpoints = merge
        .steps
        .iter()
        .map(|(_, plan)| modeled_outpoint(plan).unwrap())
        .collect::<BTreeSet<_>>();
    assert_eq!(outpoints.len(), merge.steps.len());
}

#[test]
fn nothing_is_merged_when_the_payment_fits_and_dust_cannot_be() {
    let fixture = fixture();
    let wallet = &fixture.wallet;
    let rules = rules();
    let coins = outputs(wallet, 0, 0x10, 3, 1_000_000);
    let merge = plan_merge(
        &rules,
        &coins,
        1_500_000,
        FeePolicy::PerMass(2),
        40,
        &BTreeSet::new(),
        |lock| lock,
    )
    .unwrap();
    assert!(merge.steps.is_empty());
    assert_eq!((merge.transactions, merge.fee), (0, 0));

    let dust = outputs(wallet, 0, 0x10, 60, 12_000);
    assert!(matches!(
        plan_merge(
            &rules,
            &dust,
            100_000,
            FeePolicy::PerMass(2),
            40,
            &BTreeSet::new(),
            |lock| lock,
        ),
        Err(SpendError::Insufficient { .. })
    ));
}

#[test]
fn a_destination_can_take_the_merges_of_an_address() {
    let fixture = fixture();
    let wallet = &fixture.wallet;
    let rules = rules();
    let coins = outputs(wallet, 0, 0x10, 40, 100_000);
    let change = lock(wallet, AddressBranch::Change, 3);
    let merge = plan_merge(
        &rules,
        &coins,
        2_500_000,
        FeePolicy::PerMass(2),
        40,
        &BTreeSet::new(),
        |_| change,
    )
    .unwrap();
    assert!(!merge.steps.is_empty());
    assert!(
        merge
            .steps
            .iter()
            .all(|(destination, plan)| *destination == change
                && plan.body.outputs()[0].lock == change)
    );
}

#[test]
fn merge_refuses_an_unrepresentable_fee_estimate() {
    let fixture = fixture();
    let wallet = &fixture.wallet;
    let rules = rules();
    let coins = outputs(wallet, 0, 0x10, 2, 100_000);

    assert!(matches!(
        plan_merge(
            &rules,
            &coins,
            u128::MAX,
            FeePolicy::PerMass(2),
            40,
            &BTreeSet::new(),
            |lock| lock,
        ),
        Err(SpendError::Arithmetic)
    ));
}
