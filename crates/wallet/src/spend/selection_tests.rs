use super::{Coin, DerivationPath, SpendError, selection::select};
use crate::AddressBranch;
use std::collections::BTreeSet;
use tenrai_primitives::{Hash384, SpendLock};
use tenrai_wire::OutPoint;

fn coin(marker: u8, amount: u128) -> Coin {
    Coin {
        outpoint: OutPoint {
            transaction_id: Hash384([marker; 48]),
            output_index: 0,
        },
        amount,
        lock: SpendLock::key_mldsa65([marker; 40]).unwrap(),
        path: DerivationPath::new(0, AddressBranch::Receive, 0).unwrap(),
    }
}

#[test]
fn selection_rejects_an_unrepresentable_total() {
    let coins = [coin(1, u128::MAX - 1), coin(2, 2)];
    assert!(matches!(
        select(&coins, u128::MAX, 2, &BTreeSet::new()),
        Err(SpendError::Arithmetic)
    ));
}
