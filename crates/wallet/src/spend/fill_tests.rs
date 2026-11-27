use super::{
    tests::{balance, coin, fixture, lock, request, rules},
    *,
};
use crate::AddressBranch;

const LARGE: u128 = 500_000_000;

/// One large output and `small.len()` others on the same address.
fn crowded(wallet: &Wallet, small: &[u128]) -> Vec<Coin> {
    let mut coins = vec![coin(wallet, 0x10, LARGE)];
    coins.extend(
        small
            .iter()
            .enumerate()
            .map(|(index, amount)| coin(wallet, 0x20 + index as u8, *amount)),
    );
    coins
}

fn pay<'a>(wallet: &Wallet, coins: &'a [Coin]) -> Request<'a> {
    let mut payment = request(coins, lock(wallet, AddressBranch::Change, 0));
    payment.payments = vec![TxOutput {
        amount: 120_000,
        lock: lock(wallet, AddressBranch::Receive, 5),
    }];
    payment
}

#[test]
fn a_payment_from_a_crowded_address_takes_its_smallest_outputs_along() {
    let fixture = fixture();
    let wallet = &fixture.wallet;
    let rules = rules();
    let limit = rules.input_limit(0);
    let worth = input_fees(&rules, lock(wallet, AddressBranch::Change, 0), 40, 2)
        .unwrap()
        .inline
        + 1;
    let small = (0..limit as u128 + 3)
        .map(|step| worth + step)
        .collect::<Vec<_>>();
    let coins = crowded(wallet, &small);

    let planned = plan(&rules, &pay(wallet, &coins)).unwrap();
    let mut taken = planned
        .inputs
        .iter()
        .map(|coin| coin.amount)
        .collect::<Vec<_>>();
    taken.sort_unstable();
    let mut expected = small[..limit - 1].to_vec();
    expected.push(LARGE);
    assert_eq!(taken, expected);
    assert_eq!(balance(&planned), planned.fee);
    assert_eq!(planned.body.outputs().len(), 2);
    let alone = plan(&rules, &pay(wallet, &coins[..1])).unwrap();
    assert!(planned.body.outputs()[1].amount > alone.body.outputs()[1].amount);
    sign(&rules, &planned, wallet, None).unwrap();
}

#[test]
fn outputs_not_worth_their_fee_stay_and_an_address_one_transaction_empties_is_left_alone() {
    let fixture = fixture();
    let wallet = &fixture.wallet;
    let rules = rules();
    let limit = rules.input_limit(0);
    let fee = input_fees(&rules, lock(wallet, AddressBranch::Change, 0), 40, 2)
        .unwrap()
        .inline;

    let dust = crowded(wallet, &vec![fee; limit + 3]);
    assert_eq!(plan(&rules, &pay(wallet, &dust)).unwrap().inputs.len(), 1);

    let few = crowded(wallet, &vec![fee * 10; limit - 1]);
    assert_eq!(plan(&rules, &pay(wallet, &few)).unwrap().inputs.len(), 1);
}

#[test]
fn a_fixed_fee_and_a_fee_the_payment_carries_take_nothing_along() {
    let fixture = fixture();
    let wallet = &fixture.wallet;
    let rules = rules();
    let fee = input_fees(&rules, lock(wallet, AddressBranch::Change, 0), 40, 2)
        .unwrap()
        .inline;
    let coins = crowded(wallet, &vec![fee * 10; rules.input_limit(0) + 3]);

    let mut fixed = pay(wallet, &coins);
    fixed.policy = FeePolicy::Total(fee * 3);
    assert_eq!(plan(&rules, &fixed).unwrap().inputs.len(), 1);

    let mut carried = pay(wallet, &coins);
    carried.subtract_fee = true;
    assert_eq!(plan(&rules, &carried).unwrap().inputs.len(), 1);
}

#[test]
fn a_registered_key_makes_another_input_cheaper() {
    let fixture = fixture();
    let wallet = &fixture.wallet;
    let fees = input_fees(&rules(), lock(wallet, AddressBranch::Change, 0), 40, 2).unwrap();
    assert!(fees.referenced > 0);
    assert!(fees.referenced < fees.inline);
}
