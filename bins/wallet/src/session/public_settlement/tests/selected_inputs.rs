//! Real ML-DSA cut quorum, Patricia evidence and nonce-signed HTTP; no consensus execution claim.
use super::*;
use tenrai_traidag::{UtxoRecord, UtxoSource};
async fn fixture() -> (Harness, Session, Coin) {
    let harness = Harness::with_wallet(|wallet| {
        Proofs::new(9, |sent| {
            vec![
                UtxoRecord::new(
                    sent.spends[0],
                    100_000_000,
                    wallet.lock(),
                    1,
                    UtxoSource::Regular,
                )
                .unwrap(),
            ]
        })
    })
    .await;
    let mut session = harness.session().await;
    let coin = Coin {
        outpoint: harness.source.sent.spends[0],
        amount: 100_000_000,
        lock: session.wallet.get().unwrap().lock(),
        path: tenrai_wallet::DerivationPath::DEFAULT,
    };
    let record = UtxoRecord::new(
        coin.outpoint,
        coin.amount,
        coin.lock,
        1,
        UtxoSource::Regular,
    )
    .unwrap();
    let owner = tenrai_primitives::Address::new(coin.lock).to_text(session.network());
    harness.coin_snapshot(&session.account.addresses(), &owner, record);
    session.account.refresh(&session.service).await.unwrap();
    (harness, session, coin)
}
#[tokio::test]
async fn inputs_on_several_pages_are_proved_together_and_one_spent_record_still_refuses_them() {
    let points = (0..17_u32)
        .map(|output_index| tenrai_wire::OutPoint {
            transaction_id: tenrai_primitives::Hash384([0x5a; 48]),
            output_index,
        })
        .collect::<Vec<_>>();
    let records = |lock| {
        points
            .iter()
            .map(|point| {
                UtxoRecord::new(*point, 100_000_000, lock, 1, UtxoSource::Regular).unwrap()
            })
            .collect::<Vec<_>>()
    };
    let harness = Harness::with_wallet(|wallet| Proofs::new(9, |_| records(wallet.lock()))).await;
    let mut session = harness.session().await;
    let lock = session.wallet.get().unwrap().lock();
    let coins = points
        .iter()
        .map(|point| Coin {
            outpoint: *point,
            amount: 100_000_000,
            lock,
            path: tenrai_wallet::DerivationPath::DEFAULT,
        })
        .collect::<Vec<_>>();
    let owner = tenrai_primitives::Address::new(lock).to_text(session.network());
    harness.coin_snapshots(&session.account.addresses(), &owner, &records(lock));
    session.account.refresh(&session.service).await.unwrap();
    session.verify_public_coins(&coins).await.unwrap();
    harness.poison_presence(|value| value["proofs"][0]["record"] = serde_json::Value::Null);
    assert!(session.verify_public_coins(&coins).await.is_err());
    assert_eq!(harness.posts(), 0);
}
#[tokio::test]
async fn genuine_current_input_facts_are_required_before_exporting_a_new_authorization() {
    let (harness, mut session, coin) = fixture().await;
    session.verify_public_coins(&[coin]).await.unwrap();
    let mut wrong = coin;
    wrong.amount -= 1;
    assert!(session.verify_public_coins(&[wrong]).await.is_err());
    let mut wrong = coin;
    wrong.lock = SpendLock::key_mldsa65([99; 40]).unwrap();
    assert!(session.verify_public_coins(&[wrong]).await.is_err());
    assert_eq!(session.waiting().count(), 0);
    assert_eq!(harness.posts(), 0);
}
#[tokio::test]
async fn a_compound_output_becomes_spendable_after_durable_parent_closure() {
    let harness = Harness::with_wallet(|wallet| {
        let basis = Basis::new();
        let sent = basis.compound(wallet.lock());
        Proofs::with_sent(basis, sent, 9, |sent| vec![output(sent, 0)])
    })
    .await;
    let mut session = harness.session().await;
    let sent = &harness.source.sent;
    let record = output(sent, 0);
    let owner = Address::new(record.lock()).to_text(session.network());
    harness.coin_snapshot(&session.account.addresses(), &owner, record);
    session.account.refresh(&session.service).await.unwrap();
    let [coin]: [Coin; 1] = session.spendable().unwrap().try_into().unwrap();
    assert_eq!(coin.outpoint, record.outpoint());

    let operation = OperationLock::acquire(&harness.vault).unwrap();
    session.remember(vec![sent.clone()], &operation).unwrap();
    assert_eq!(session.reserved(), sent.spends.iter().copied().collect());
    assert!(session.spendable().unwrap().is_empty());
    assert_eq!(session.available().unwrap(), 0);
    assert!(session.verify_public_coins(&[coin]).await.is_err());

    let closed = session.settle_public(Some(&operation)).await.unwrap();
    assert_eq!(closed, vec![(sent.clone(), Settlement::Finalized)]);
    assert!(session.public_closed(sent).unwrap().is_some());
    let [spendable]: [Coin; 1] = session.spendable().unwrap().try_into().unwrap();
    assert_eq!(spendable.outpoint, coin.outpoint);
    assert_eq!(session.available().unwrap(), record.amount());
    session.verify_public_coins(&[coin]).await.unwrap();
    assert_eq!(harness.posts(), 0);
}

#[tokio::test]
async fn a_new_certified_spend_or_poisoned_current_proof_cannot_authorize_old_cached_inputs() {
    let (harness, mut session, coin) = fixture().await;
    harness.poison_presence(|value| value["proofs"][0]["record"] = serde_json::Value::Null);
    assert!(session.verify_public_coins(&[coin]).await.is_err());
    assert!(
        session.ensure_private_journal_ready().is_ok(),
        "malformed evidence must not latch a genuine fork"
    );
    assert_eq!(harness.posts(), 0);
    let (harness, mut session, coin) = fixture().await;
    harness.switch_source(Proofs::new(10, |_| Vec::new()));
    assert!(session.verify_public_coins(&[coin]).await.is_err());
    assert_eq!(harness.posts(), 0);
    assert_eq!(session.waiting().count(), 0);
}
#[tokio::test]
async fn an_uncertain_proof_cannot_release_another_originals_global_reservations() {
    let (harness, mut session, coin) = fixture().await;
    let operation = OperationLock::acquire(&harness.vault).unwrap();
    session
        .remember(vec![harness.source.sent.clone()], &operation)
        .unwrap();
    let held = session.reserved();
    harness.poison_presence(|value| {
        value["anchor"]["state_root"] = serde_json::json!(Hash384([98; 48]).to_hex())
    });
    assert!(session.verify_public_coins(&[coin]).await.is_err());
    assert_eq!(session.reserved(), held);
    assert_eq!(session.waiting().count(), 1);
    assert_eq!(harness.posts(), 0);
}

#[tokio::test]
async fn genuine_selected_input_quorum_conflict_halts_reopened_native_money_state() {
    let (harness, mut session, coin) = fixture().await;
    session.verify_public_coins(&[coin]).await.unwrap();
    harness.switch_source(Proofs::new(9, |_| Vec::new()));
    assert!(session.verify_public_coins(&[coin]).await.is_err());
    assert!(session.ensure_private_journal_ready().is_err());
    drop(session);
    assert!(harness.try_session().await.is_err());
    assert_eq!(harness.posts(), 0);
}
