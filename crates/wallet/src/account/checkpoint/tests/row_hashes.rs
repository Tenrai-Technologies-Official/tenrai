//! A cache in the row-content layout of earlier releases moves to row hashes: built and compared at
//! the open, switched by the next update and sealed with it.
use super::*;

fn version(f: &Fixture) -> i64 {
    rusqlite::Connection::open(f.database(0))
        .unwrap()
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .unwrap()
}

fn present(f: &Fixture, kind: &str, name: &str) -> bool {
    rusqlite::Connection::open(f.database(0))
        .unwrap()
        .query_row(
            "SELECT COUNT(*) FROM sqlite_schema WHERE type=?1 AND name=?2",
            [kind, name],
            |row| row.get::<_, i64>(0),
        )
        .unwrap()
        == 1
}

/// A complete row-content cache with two seeded outputs and `extra` more on the first address.
async fn row_content_cache(f: &Fixture, extra: u32) -> String {
    inventory::checkpoint::ROW_CONTENT_FOR_TEST.with(|old| old.set(true));
    let mut account = f.fresh(0);
    f.attach(&mut account).await;
    f.seed(&mut account).await;
    inventory::checkpoint::ROW_CONTENT_FOR_TEST.with(|old| old.set(false));
    account.begin_cache_update().await.unwrap();
    let address = account
        .at(&f.wallet, AddressBranch::Receive, 0)
        .unwrap()
        .address;
    for index in 0..extra {
        let mut row = record(9, 10, 4);
        row.outpoint.output_index = index;
        account.hold(&address, &row).unwrap();
    }
    account.finish_cache_update().await.unwrap();
    assert_eq!(version(f), 1);
    address
}

#[tokio::test]
async fn the_open_builds_and_compares_row_hashes_and_the_next_update_seals_the_switch() {
    let f = Fixture::new();
    let address = row_content_cache(&f, 3_000).await;
    let before = f.metadata();
    inventory::ROW_HASH_CHUNK_FOR_TEST.with(|chunk| chunk.set(700));
    let mut account = f.fresh(0);
    assert!(f.attach(&mut account).await);
    assert_eq!(account.replaced_because(), None);
    assert_eq!(version(&f), 1, "the open alone switches nothing");
    assert!(present(&f, "table", "coin_rows"));
    assert!(present(&f, "index", "holdings_bucket"));
    assert_eq!(f.metadata().digest, before.digest);
    account.begin_cache_update().await.unwrap();
    let mut spent = record(9, 10, 4);
    spent.outpoint.output_index = 5;
    account.release(&address, &spent.outpoint).unwrap();
    account.finish_cache_update().await.unwrap();
    assert_eq!(version(&f), 2);
    assert!(!present(&f, "index", "holdings_bucket"));
    let after = f.metadata();
    assert_ne!(after.digest, before.digest);
    assert_eq!(after.count, before.count - 1);
    drop(account);
    let mut reopened = f.fresh(0);
    assert!(f.attach(&mut reopened).await);
    assert_eq!(reopened.replaced_because(), None);
    assert_eq!(reopened.holdings.len().unwrap(), 3_001);
    assert_eq!(reopened.totals.total(), 300 + 2_999 * 10);
}

#[tokio::test]
async fn a_cache_that_stopped_before_its_switch_keeps_verifying_in_the_old_layout() {
    let f = Fixture::new();
    row_content_cache(&f, 1_000).await;
    let before = f.metadata();
    let mut account = f.fresh(0);
    assert!(f.attach(&mut account).await);
    drop(account);
    let mut reopened = f.fresh(0);
    assert!(f.attach(&mut reopened).await);
    assert_eq!(reopened.replaced_because(), None);
    assert_eq!(version(&f), 1);
    assert_eq!(f.metadata().digest, before.digest);
    reopened.begin_cache_update().await.unwrap();
    reopened.finish_cache_update().await.unwrap();
    assert_eq!(version(&f), 2);
    assert_eq!(f.metadata().count, before.count);
}
