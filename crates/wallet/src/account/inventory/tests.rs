use super::*;
use crate::{AddressBranch, Coin, DerivationPath};
use std::sync::Arc;
use tenrai_client_api::UtxoSource;
use tenrai_primitives::{Hash384, SpendLock};
fn row(index: u32, owner: u8) -> Holding {
    let mut id = [9; 48];
    id[..4].copy_from_slice(&index.to_be_bytes());
    Holding {
        coin: Coin {
            outpoint: OutPoint {
                transaction_id: Hash384(id),
                output_index: index % 3,
            },
            amount: u128::from(index % 13 + 1),
            lock: SpendLock::key_mldsa65([owner; 40]).unwrap(),
            path: DerivationPath::new(0, AddressBranch::Receive, u32::from(owner)).unwrap(),
        },
        address: Arc::from(format!("address{owner}")),
        source: UtxoSource::WorkReward,
        created_height: u64::from(index),
    }
}
#[test]
fn disk_inventory_pages_and_global_largest_include_every_output() {
    let inventory = Inventory::temporary().unwrap();
    for index in 0..4097 {
        inventory.insert(&row(index, (index % 17) as u8)).unwrap();
    }
    assert_eq!(inventory.len().unwrap(), 4097);
    assert!(matches!(
        inventory.page(None, 257, None),
        Err(AccountError::InventoryPage)
    ));
    let (mut after, mut count) = (None, 0);
    loop {
        let page = inventory.page(after, PAGE, None).unwrap();
        if page.is_empty() {
            break;
        }
        for value in page {
            assert!(after.is_none_or(|point| point < value.coin.outpoint));
            after = Some(value.coin.outpoint);
            count += 1;
        }
    }
    assert_eq!(count, 4097);
    let (mut after, mut amounts) = (None, Vec::new());
    loop {
        let page = inventory.largest_page(after, PAGE, None).unwrap();
        if page.is_empty() {
            break;
        }
        for value in page {
            after = Some((value.coin.amount, value.coin.outpoint));
            amounts.push(value.coin.amount);
        }
    }
    assert_eq!(amounts.len(), 4097);
    assert!(amounts.windows(2).all(|pair| pair[0] >= pair[1]));
    let page = inventory
        .largest_page(None, PAGE, Some("address16"))
        .unwrap();
    assert!(page.iter().all(|row| row.address.as_ref() == "address16"));
}
#[test]
fn rebuild_diff_is_paged_and_deleted_rows_reclaim_the_temporary_database() {
    let inventory = Inventory::temporary().unwrap();
    for index in 0..4097 {
        inventory.insert(&row(index, 1)).unwrap();
    }
    let mut after = None;
    while let Some(next) = inventory.copy_previous_page(after, None).unwrap() {
        after = Some(next);
    }
    for index in 0..4097 {
        if index % 3 == 0 {
            inventory.remove(row(index, 1).coin.outpoint).unwrap();
        }
    }
    let (mut after, mut gone) = (None, 0);
    loop {
        let page = inventory.gone_page(after).unwrap();
        if page.is_empty() {
            break;
        }
        for point in page {
            assert!(after.is_none_or(|old| old < point));
            after = Some(point);
            gone += 1;
        }
    }
    assert_eq!(gone, 1366);
    while !inventory.clear_previous_page().unwrap() {}
    inventory.clear().unwrap();
    let mut finished = false;
    for _ in 0..10000 {
        if inventory.reclaim_step().unwrap() {
            finished = true;
            break;
        }
    }
    assert!(finished);
    assert_eq!(inventory.len().unwrap(), 0);
    inventory.insert(&row(5000, 1)).unwrap();
    assert!(inventory.get(row(5000, 1).coin.outpoint).unwrap().is_some());
}
#[test]
fn immutable_insert_failure_never_increments_the_inventory_count() {
    let inventory = Inventory::temporary().unwrap();
    let value = row(1, 1);
    inventory.insert(&value).unwrap();
    assert!(inventory.insert(&value).is_err());
    assert_eq!(inventory.len().unwrap(), 1);
    let state = inventory.lock().unwrap();
    let store: i64 = state
        .connection
        .query_row("PRAGMA temp_store", [], |row| row.get(0))
        .unwrap();
    assert_eq!(
        store, 1,
        "temporary sorting must stay file-backed; holdings use the explicit main database"
    );
    let ceiling: i64 = state
        .connection
        .query_row("PRAGMA main.max_page_count", [], |row| row.get(0))
        .unwrap();
    assert!(ceiling > 0);
}
