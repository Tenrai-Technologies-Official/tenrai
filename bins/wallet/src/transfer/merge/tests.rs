use super::*;

#[test]
fn compound_capacity_stops_at_the_run_limit() {
    assert_eq!(
        compound_capacity(0).unwrap(),
        MAX_COMPOUND_TRANSFERS_PER_RUN
    );
    assert_eq!(
        compound_capacity(MAX_COMPOUND_TRANSFERS_PER_RUN).unwrap(),
        0
    );
    assert!(compound_capacity(MAX_COMPOUND_TRANSFERS_PER_RUN + 1).is_err());
}

#[tokio::test]
async fn the_wait_before_a_payment_ends_once_its_compounds_are_final() {
    let (harness, finalized, _) =
        crate::session::public_settlement::tests::settlement_batch().await;
    let mut session = harness.session().await;
    let addresses = session.account.addresses();
    harness.coin_snapshots(&addresses, &addresses[0], &[]);
    let operation = OperationLock::acquire(&harness.vault).unwrap();
    let ids = finalized.each_ref().map(|sent| sent.transaction_id);
    session.remember(finalized.to_vec(), &operation).unwrap();
    tokio::time::timeout(
        Duration::from_secs(60),
        wait_final(&mut session, &operation, &ids),
    )
    .await
    .expect("the wait never saw its finalized compounds")
    .unwrap();
    assert_eq!(session.waiting().count(), 0);
}

#[test]
fn payout_wave_uses_the_largest_inputs_that_fit_its_capacity() {
    let lock =
        Address::from_mldsa65_public_key(&[9; tenrai_primitives::MLDSA65_PUBLIC_KEY_BYTES]).lock();
    let path = tenrai_wallet::DerivationPath::DEFAULT;
    let mut coins = (1_u8..=24)
        .map(|amount| tenrai_wallet::Coin {
            outpoint: tenrai_wire::OutPoint {
                transaction_id: Hash384([amount; 48]),
                output_index: 0,
            },
            amount: u128::from(amount),
            lock,
            path,
        })
        .collect();
    keep_largest_for_wave(&mut coins, 8, 2);
    assert_eq!(
        coins.iter().map(|coin| coin.amount).collect::<Vec<_>>(),
        (9_u128..=24).rev().collect::<Vec<_>>()
    );
}
