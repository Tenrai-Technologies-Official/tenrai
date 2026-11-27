use super::*;
use tenrai_client_api::{AtomAmount, Hash384Hex, OutPointDto};
fn event(tx: u64, height: u64, output: u32, amount: u128) -> AddressEvent {
    let mut id = [7; 48];
    id[..8].copy_from_slice(&tx.to_be_bytes());
    AddressEvent {
        finalized_height: height,
        kind: AddressEventKind::Received,
        outpoint: OutPointDto {
            transaction_id: Hash384Hex::new(Hash384(id)),
            output_index: output,
        },
        amount: AtomAmount::new(amount),
        source: UtxoSource::Regular,
        transaction_id: None,
    }
}
#[test]
fn ten_thousand_address_histories_keep_only_the_requested_global_transactions() {
    let mut history = History::new(3).unwrap();
    for index in 0..10000 {
        history
            .take(&format!("address{index}"), event(index, index, 0, 1))
            .unwrap();
        assert!(history.groups.len() <= 3);
        assert!(history.rows <= 3);
    }
    let rows = history.finish();
    assert_eq!(rows.len(), 3);
    assert_eq!(
        rows.iter()
            .map(|(_, event)| event.finalized_height)
            .collect::<Vec<_>>(),
        [9999, 9998, 9997]
    );
}
#[test]
fn duplicate_pages_do_not_count_twice_and_changed_facts_fail_closed() {
    let mut history = History::new(3).unwrap();
    let row = event(1, 5, 0, 7);
    history.take("address", row.clone()).unwrap();
    history.take("address", row).unwrap();
    assert_eq!(history.rows, 1);
    assert!(history.take("address", event(1, 5, 0, 8)).is_err());
    assert!(history.take("otheraddress", event(1, 5, 0, 7)).is_err());
    assert!(history.take("address", event(1, 6, 1, 7)).is_err());
}
#[test]
fn overflowing_history_amounts_are_not_silently_saturated() {
    let mut history = History::new(1).unwrap();
    history.take("address", event(1, 5, 0, u128::MAX)).unwrap();
    assert!(matches!(
        history.take("address", event(1, 5, 1, 1)),
        Err(AccountError::Arithmetic)
    ));
}
