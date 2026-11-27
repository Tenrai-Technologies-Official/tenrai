use super::*;
use crate::tsp2::registration_funding_tests::{Fixture, INPUT_ATOMS};

fn coins(fixture: &Fixture) -> Vec<Tsp2RegistrationFundingCoin> {
    [0x41, 0x42]
        .into_iter()
        .map(|marker| {
            let record = fixture
                .utxos
                .get(&fixture.nodes, Fixture::coin(marker))
                .unwrap()
                .unwrap();
            Tsp2RegistrationFundingCoin {
                outpoint: record.outpoint(),
                amount_atoms: record.amount(),
                lock: record.lock(),
                public_key: fixture.sponsor.public_key().to_bytes(),
            }
        })
        .collect()
}

fn plan(
    fixture: &Fixture,
    coins: Vec<Tsp2RegistrationFundingCoin>,
    maximum_fee: u128,
) -> Result<Tsp2RegistrationFundingPlan, Tsp2RegistrationPlanError> {
    Tsp2RegistrationFundingPlan::new(
        fixture.authorization(0x32),
        Hash384([2; 48]),
        fixture.rules,
        coins,
        SpendLock::for_mldsa65(fixture.sponsor.public_key().as_bytes()),
        2,
        8,
        maximum_fee,
    )
}

fn sign(fixture: &Fixture, plan: &Tsp2RegistrationFundingPlan) -> WireTransaction {
    let witnesses = plan
        .coins()
        .iter()
        .enumerate()
        .map(|(index, coin)| {
            let message = plan
                .body()
                .spend_message(index as u32, coin.amount_atoms, coin.lock)
                .unwrap();
            let signature = fixture
                .sponsor
                .sign(message.as_bytes(), tenrai_wire::SPEND_CONTEXT, [0x76; 32])
                .unwrap();
            Witness::inline(coin.public_key, signature.to_bytes())
        })
        .collect();
    WireTransaction::new(
        plan.body().clone(),
        witnesses,
        fixture.rules.ledger().transaction_limits(),
    )
    .unwrap()
}

#[test]
fn no_funding_plan_exists_without_explicit_fee_consent() {
    let fixture = Fixture::new();
    let coins = vec![coins(&fixture).remove(0)];
    assert_eq!(
        plan(&fixture, coins.clone(), 0),
        Err(Tsp2RegistrationPlanError::FeeLimitRequired)
    );
    let reviewed = plan(&fixture, coins.clone(), u128::MAX).unwrap();
    assert!(reviewed.fee_atoms() > 0);
    assert_eq!(reviewed.fee_atoms() + reviewed.change_atoms(), INPUT_ATOMS);
    assert!(matches!(
        plan(&fixture, coins.clone(), reviewed.fee_atoms() - 1),
        Err(Tsp2RegistrationPlanError::FeeLimit { .. })
    ));
    let exact = plan(&fixture, coins, reviewed.fee_atoms()).unwrap();
    let frame = exact.finish(sign(&fixture, &exact)).unwrap();
    let admitted = fixture.admit(frame);
    assert_eq!(admitted.fee_atoms(), reviewed.fee_atoms());
    assert_ne!(
        reviewed.owner(),
        SpendLock::for_mldsa65(fixture.sponsor.public_key().as_bytes()),
        "a new recipient is sponsored independently of its own funds"
    );
}

#[test]
fn reviewed_coin_order_change_and_actual_signatures_cannot_be_substituted() {
    let fixture = Fixture::new();
    let mut reversed = coins(&fixture);
    reversed.reverse();
    let plan = plan(&fixture, reversed, u128::MAX).unwrap();
    assert!(
        plan.body()
            .inputs()
            .windows(2)
            .all(|pair| pair[0] < pair[1])
    );
    plan.finish(sign(&fixture, &plan)).unwrap();
    let changed = fixture.signed(
        &fixture.authorization(0x32),
        0x41,
        INPUT_ATOMS - 1,
        2,
        8,
        0x77,
    );
    assert_eq!(
        plan.finish(changed),
        Err(Tsp2RegistrationPlanError::ChangedFunding)
    );
    let mut unsigned = sign(&fixture, &plan).canonical_bytes();
    *unsigned.last_mut().unwrap() ^= 1;
    let forged =
        WireTransaction::from_bytes(&unsigned, fixture.rules.ledger().transaction_limits())
            .unwrap();
    assert!(plan.finish(forged).is_err());
}

#[test]
fn funding_plan_rejects_duplicate_coins_value_overflow_and_insufficient_funds() {
    let fixture = Fixture::new();
    let first = coins(&fixture).remove(0);
    assert_eq!(
        plan(&fixture, vec![first.clone(), first.clone()], u128::MAX),
        Err(Tsp2RegistrationPlanError::DuplicateInput)
    );
    let mut overflow = coins(&fixture);
    overflow[0].amount_atoms = u128::MAX;
    overflow[1].amount_atoms = 1;
    assert_eq!(
        plan(&fixture, overflow, u128::MAX),
        Err(Tsp2RegistrationPlanError::ValueOverflow)
    );
    let mut tiny = first;
    tiny.amount_atoms = 1;
    assert_eq!(
        plan(&fixture, vec![tiny], u128::MAX),
        Err(Tsp2RegistrationPlanError::Insufficient)
    );
}

#[test]
fn exact_fee_coin_may_have_no_change_but_never_exceeds_its_authorized_cap() {
    let fixture = Fixture::new();
    let mut coin = coins(&fixture).remove(0);
    let authorization = fixture.authorization(0x32);
    let body = TransactionBody::new(
        2,
        fixture.rules.chain_id(),
        fixture.rules.ledger().hash(),
        TransactionType::PrivateRegister,
        2,
        8,
        vec![coin.outpoint],
        vec![],
        Some(NativeOperation::PrivateRegister {
            authorization_id: authorization.id(),
        }),
        fixture.rules.ledger().transaction_limits(),
    )
    .unwrap();
    let draft = WireTransaction::new(
        body,
        vec![Witness::inline(
            coin.public_key,
            [0; tenrai_wire::MLDSA65_SIGNATURE_BYTES],
        )],
        fixture.rules.ledger().transaction_limits(),
    )
    .unwrap();
    let fee = tsp2_registration_fee_quote(&draft, fixture.rules)
        .unwrap()
        .minimum_fee_atoms;
    coin.amount_atoms = fee;
    let reviewed = plan(&fixture, vec![coin], fee).unwrap();
    assert_eq!((reviewed.fee_atoms(), reviewed.change_atoms()), (fee, 0));
    assert!(reviewed.body().outputs().is_empty());
    reviewed.finish(sign(&fixture, &reviewed)).unwrap();
}
