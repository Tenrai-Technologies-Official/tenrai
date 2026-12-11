use super::*;
use crate::{AddressBranch, Coin, DerivationPath};
use rusqlite::StatementStatus;
use std::sync::Arc;
use tenrai_client_api::UtxoSource;
use tenrai_primitives::{Hash384, SpendLock};
fn sample(index: u32) -> Holding {
    let mut hash = [0; 48];
    hash[..4].copy_from_slice(&index.to_be_bytes());
    Holding {
        coin: Coin {
            outpoint: OutPoint {
                transaction_id: Hash384(hash),
                output_index: 0,
            },
            amount: u128::from(index % 13 + 1),
            lock: SpendLock::key_mldsa65([7; 40]).unwrap(),
            path: DerivationPath::new(0, AddressBranch::Receive, index % 17).unwrap(),
        },
        address: Arc::from(format!("owner{}", index % 17)),
        source: UtxoSource::Regular,
        created_height: 1,
    }
}
fn details(connection: &Connection, query: &Query) -> Vec<String> {
    let mut explain = connection
        .prepare(&format!("EXPLAIN QUERY PLAN {}", query.sql))
        .unwrap();
    explain
        .query_map(rusqlite::params_from_iter(query.values.iter()), |row| {
            row.get(3)
        })
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap()
}
fn traced(connection: &Connection, query: &Query) -> (usize, i32) {
    let mut statement = connection.prepare(&query.sql).unwrap();
    let mut count = 0;
    {
        let mut rows = statement
            .query(rusqlite::params_from_iter(query.values.iter()))
            .unwrap();
        while rows.next().unwrap().is_some() {
            count += 1;
        }
    }
    (count, statement.get_status(StatementStatus::VmStep))
}
fn seek(plan: &[String]) {
    assert!(plan.iter().any(|row| row.contains("SEARCH")), "{plan:?}");
    assert!(
        plan.iter().all(|row| !row.contains("SCAN holdings")
            && !row.contains("SCAN previous")
            && !row.contains("USE TEMP B-TREE")),
        "{plan:?}"
    );
}
#[test]
fn deep_cursor_queries_seek_real_primary_and_address_indexes() {
    let inventory = Inventory::temporary().unwrap();
    for index in 0..16384 {
        inventory.insert(&sample(index)).unwrap();
    }
    let deep = sample(15000).coin.outpoint;
    let state = inventory.lock().unwrap();
    for address in [None, Some("owner6")] {
        for query in [
            page(Some(deep), address, PAGE),
            previous(Some(deep), address),
        ] {
            seek(&details(&state.connection, &query));
            let (count, steps) = traced(&state.connection, &query);
            assert!(count <= PAGE);
            assert!(steps < 50000, "deep cursor used {steps} VM instructions");
        }
        for range in [
            AmountRange::Tie {
                amount: 1,
                after: deep,
            },
            AmountRange::Lower(2),
        ] {
            let query = largest(range, address, PAGE);
            seek(&details(&state.connection, &query));
            let (count, steps) = traced(&state.connection, &query);
            assert!(count <= PAGE);
            assert!(steps < 50000, "amount cursor used {steps} VM instructions");
        }
        for range in [
            AmountRange::Tie {
                amount: 13,
                after: deep,
            },
            AmountRange::Higher(12),
        ] {
            let query = smallest(range, address, PAGE);
            seek(&details(&state.connection, &query));
            let (count, steps) = traced(&state.connection, &query);
            assert!(count <= PAGE);
            assert!(
                steps < 50000,
                "smallest cursor used {steps} VM instructions"
            );
        }
    }
    drop(state);
    let mut after = None;
    while let Some(next) = inventory.copy_previous_page(after, None).unwrap() {
        after = Some(next);
    }
    for index in 15001..15257 {
        inventory.remove(sample(index).coin.outpoint).unwrap();
    }
    let state = inventory.lock().unwrap();
    let query = gone(Some(deep));
    seek(&details(&state.connection, &query));
    let (count, steps) = traced(&state.connection, &query);
    assert_eq!(count, 256);
    assert!(steps < 50000, "gone cursor used {steps} VM instructions");
}
#[test]
fn mixed_amount_order_pages_preserve_all_ties_and_address_subsets() {
    let inventory = Inventory::temporary().unwrap();
    for index in 0..4097 {
        inventory.insert(&sample(index)).unwrap();
    }
    for address in [None, Some("owner4")] {
        let mut actual = Vec::new();
        let mut cursor = None;
        loop {
            let rows = inventory.largest_page(cursor, 37, address).unwrap();
            if rows.is_empty() {
                break;
            }
            assert!(rows.len() <= 37);
            for row in rows {
                cursor = Some((row.coin.amount, row.coin.outpoint));
                actual.push(row.coin);
            }
        }
        let mut expected = (0..4097)
            .map(sample)
            .filter(|row| address.is_none_or(|address| row.address.as_ref() == address))
            .map(|row| row.coin)
            .collect::<Vec<_>>();
        expected.sort_by(|a, b| b.amount.cmp(&a.amount).then(a.outpoint.cmp(&b.outpoint)));
        let facts = |coins: Vec<Coin>| {
            coins
                .into_iter()
                .map(|coin| (coin.outpoint, coin.amount, coin.lock, coin.path))
                .collect::<Vec<_>>()
        };
        assert_eq!(facts(actual), facts(expected));
    }
}
#[test]
fn smallest_first_pages_preserve_all_ties_and_address_subsets() {
    let inventory = Inventory::temporary().unwrap();
    for index in 0..4097 {
        inventory.insert(&sample(index)).unwrap();
    }
    for address in [None, Some("owner4")] {
        let mut actual = Vec::new();
        let mut cursor = None;
        loop {
            let rows = inventory.smallest_page(cursor, 37, address).unwrap();
            if rows.is_empty() {
                break;
            }
            assert!(rows.len() <= 37);
            for row in rows {
                cursor = Some((row.coin.amount, row.coin.outpoint));
                actual.push(row.coin);
            }
        }
        let mut expected = (0..4097)
            .map(sample)
            .filter(|row| address.is_none_or(|address| row.address.as_ref() == address))
            .map(|row| row.coin)
            .collect::<Vec<_>>();
        expected.sort_by(|a, b| a.amount.cmp(&b.amount).then(b.outpoint.cmp(&a.outpoint)));
        let facts = |coins: Vec<Coin>| {
            coins
                .into_iter()
                .map(|coin| (coin.outpoint, coin.amount, coin.lock, coin.path))
                .collect::<Vec<_>>()
        };
        assert_eq!(facts(actual), facts(expected));
    }
}
#[test]
#[ignore = "explicit million-row disk/RSS release qualification"]
fn million_output_cache_keyset_capacity_qualification() {
    let inventory = Inventory::temporary().unwrap();
    for index in 0..1000000 {
        inventory.insert(&sample(index)).unwrap();
    }
    let deep = sample(990000).coin.outpoint;
    let state = inventory.lock().unwrap();
    let name: String = state
        .connection
        .query_row(
            "SELECT file FROM pragma_database_list WHERE name='main'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let physical = std::fs::metadata(&name).unwrap().len();
    let query = page(Some(deep), None, PAGE);
    let (count, steps) = traced(&state.connection, &query);
    assert_eq!(count, PAGE);
    assert!(steps < 50000);
    assert!(physical > 16 << 20);
    eprintln!("public_cache_rows=1000000 physical_bytes={physical} deep_page_vm_steps={steps}");
}
