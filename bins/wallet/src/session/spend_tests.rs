use super::*;

fn point(marker: u8) -> OutPoint {
    OutPoint {
        transaction_id: Hash384([marker; 48]),
        output_index: 0,
    }
}

#[test]
fn an_input_of_a_send_settled_before_the_account_saw_it_is_the_wallets_own_spend() {
    let reserved = BTreeSet::from([point(1)]);
    let mut settled = SettledSpends::default();
    settled.settle([point(2), point(4)]);
    let foreign = foreign_spends(vec![point(1), point(2), point(3)], &reserved, &mut settled);
    assert_eq!(
        foreign,
        vec![point(3)],
        "only an output that no send of this wallet spent"
    );
    assert!(
        !settled.take(&point(2)),
        "a settled input leaves the list once the account saw it spent"
    );
    assert!(settled.take(&point(4)));
}
