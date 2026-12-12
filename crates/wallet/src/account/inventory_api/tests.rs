use super::*;
use crate::{AddressBranch, DerivationPath};
use tenrai_client_api::UtxoSource;
use tenrai_primitives::Hash384;

fn holding(index: u32) -> Holding {
    let mut id = [9; 48];
    id[..4].copy_from_slice(&index.to_be_bytes());
    Holding {
        coin: Coin {
            outpoint: OutPoint {
                transaction_id: Hash384(id),
                output_index: 0,
            },
            amount: u128::from(index + 1),
            lock: SpendLock::key_mldsa65([7; 40]).unwrap(),
            path: DerivationPath::new(0, AddressBranch::Receive, 0).unwrap(),
        },
        address: Arc::from("indexed-address"),
        source: UtxoSource::WorkReward,
        created_height: 1,
    }
}
fn account() -> Account {
    let mut account = Account {
        account: 0,
        network: AddressNetwork::Development,
        owned: BTreeMap::new(),
        active: BTreeSet::new(),
        last_receive: None,
        last_change: None,
        holdings: inventory::Inventory::temporary().unwrap(),
        checkpoint: None,
        ready: false,
        totals: checked_totals::CheckedTotals::default(),
        crowded: Vec::new(),
        synced: BTreeMap::new(),
        names: BTreeMap::new(),
        indexed_height: 5,
        spent: Vec::new(),
        room: Default::default(),
    };
    let mut total = 0_u128;
    for index in 0..1025 {
        let row = holding(index);
        total += row.coin.amount;
        account.holdings.insert(&row).unwrap();
    }
    account
        .totals
        .insert("indexed-address".into(), (total, 1025))
        .unwrap();
    account.ready = true;
    account
}
#[test]
fn managed_account_routes_to_largest_index_and_subtracts_only_present_exact_holds() {
    use crate::CoinSource;
    let account = account();
    let held = [
        holding(1024).coin.outpoint,
        holding(1000).coin.outpoint,
        holding(9000).coin.outpoint,
    ]
    .into_iter()
    .collect();
    let source = account.coin_source(held).unwrap();
    assert!(source.indexed());
    assert_eq!(
        source.available().unwrap(),
        account.total().unwrap() - 1025 - 1001
    );
    let largest = source.largest(2).unwrap();
    assert_eq!(
        largest.iter().map(|row| row.amount).collect::<Vec<_>>(),
        [1024, 1023]
    );
    assert!(source.largest(9).is_err());
}
#[test]
fn partial_accounts_excessive_holds_and_inconsistent_subtraction_refuse_new_selection() {
    let mut account = account();
    account.ready = false;
    assert!(account.coin_source(BTreeSet::new()).is_err());
    account.ready = true;
    let points = (0..4097)
        .map(|index| holding(index).coin.outpoint)
        .collect();
    assert!(matches!(
        account.coin_source(points),
        Err(AccountError::TooManyReservations)
    ));
    account.totals.clear();
    assert!(matches!(
        account.coin_source([holding(0).coin.outpoint].into_iter().collect()),
        Err(AccountError::Arithmetic)
    ));
}
