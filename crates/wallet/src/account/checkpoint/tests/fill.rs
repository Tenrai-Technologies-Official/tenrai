use super::*;
use crate::address_outputs::ReadProgress;
use tenrai_client_api::UtxoRecord;

/// The ordered indexes present: two in a complete row-hash cache, three in a row-content cache.
fn ordered_indexes(f: &Fixture) -> i64 {
    rusqlite::Connection::open(f.database(0))
        .unwrap()
        .query_row(
            "SELECT COUNT(*) FROM sqlite_schema WHERE type='index' AND name IN('holdings_amount','holdings_address_amount','holdings_bucket')",
            [],
            |row| row.get(0),
        )
        .unwrap()
}

fn output(marker: u8, index: u32) -> UtxoRecord {
    let mut row = record(marker, 10, 4);
    row.outpoint.output_index = index;
    row
}

fn point(marker: u8, index: u32) -> OutPoint {
    OutPoint {
        transaction_id: Hash384([marker; 48]),
        output_index: index,
    }
}

fn next_chunk(account: &mut Account) {
    account.holdings.begin_checkpoint().unwrap();
    let retained = account.checkpoint.as_mut().unwrap();
    retained.pages = 0;
    retained.updating = true;
}

/// A fresh cache whose address walk passed the threshold: sealed at 250 outputs, then filling.
async fn walking_past_the_threshold(f: &Fixture) -> (Account, String) {
    FILL_FROM_ROWS_FOR_TEST.with(|rows| rows.set(200));
    let mut account = f.fresh(0);
    assert!(!f.attach(&mut account).await);
    account.begin_cache_update().await.unwrap();
    let address = account
        .at(&f.wallet, AddressBranch::Receive, 0)
        .unwrap()
        .address;
    for name in account.addresses() {
        account.synced.insert(name, 5);
    }
    account.indexed_height = 5;
    account.last_receive = Some(0);
    account.active.insert(address.clone());
    account
        .checkpoint
        .as_mut()
        .unwrap()
        .phases
        .insert(address.clone(), ReadProgress::Reset { after: None });
    for index in 0..250 {
        account.hold(&address, &output(7, index)).unwrap();
    }
    account.persist_checkpoint(false).await.unwrap();
    assert!(
        account.holdings.filling().unwrap(),
        "a walk past the threshold goes on as a fill"
    );
    assert_eq!(ordered_indexes(f), 0);
    (account, address)
}

async fn finish(account: &mut Account) {
    account.checkpoint.as_mut().unwrap().phases.clear();
    account.finish_cache_update().await.unwrap();
}

#[tokio::test]
async fn a_long_walk_fills_without_ordered_indexes_and_sorts_them_once_at_the_end() {
    let f = Fixture::new();
    let (mut account, address) = walking_past_the_threshold(&f).await;
    next_chunk(&mut account);
    assert!(matches!(
        account.holdings.largest_page(None, 8, None),
        Err(AccountError::InventoryIncomplete)
    ));
    for index in 250..400 {
        account.hold(&address, &output(7, index)).unwrap();
    }
    account.persist_checkpoint(false).await.unwrap();
    assert_eq!(
        account.holdings.unsealed_changes().unwrap(),
        0,
        "150 changes passed the seal interval"
    );
    next_chunk(&mut account);
    for index in 400..420 {
        account.hold(&address, &output(7, index)).unwrap();
    }
    finish(&mut account).await;
    assert!(!account.holdings.filling().unwrap());
    assert_eq!(ordered_indexes(&f), 2);
    drop(account);
    let mut reopened = f.fresh(0);
    assert!(f.attach(&mut reopened).await);
    assert_eq!(reopened.holdings.len().unwrap(), 420);
    assert_eq!(reopened.totals.total(), 4_200);
    assert_eq!(
        reopened.holdings.largest_page(None, 2, None).unwrap().len(),
        2
    );
}

#[tokio::test]
async fn a_fill_interrupted_between_seals_resumes_from_its_last_seal() {
    let f = Fixture::new();
    let (mut account, address) = walking_past_the_threshold(&f).await;
    next_chunk(&mut account);
    for index in 250..290 {
        account.hold(&address, &output(7, index)).unwrap();
    }
    account.persist_checkpoint(false).await.unwrap();
    assert_eq!(account.holdings.unsealed_changes().unwrap(), 40);
    next_chunk(&mut account);
    for index in 290..295 {
        account.hold(&address, &output(7, index)).unwrap();
    }
    drop(account);
    let mut resumed = f.fresh(0);
    assert!(f.attach(&mut resumed).await, "the last seal verifies");
    assert_eq!(resumed.replaced_because(), None);
    assert_eq!(resumed.holdings.len().unwrap(), 250);
    assert_eq!(resumed.totals.outputs(), 250);
    assert!(resumed.holdings.filling().unwrap());
    assert_eq!(resumed.holdings.unsealed_changes().unwrap(), 0);
    resumed.begin_cache_update().await.unwrap();
    for index in 250..300 {
        resumed.hold(&address, &output(7, index)).unwrap();
    }
    finish(&mut resumed).await;
    drop(resumed);
    let mut again = f.fresh(0);
    assert!(f.attach(&mut again).await);
    assert_eq!(again.holdings.len().unwrap(), 300);
    assert_eq!(ordered_indexes(&f), 2);
}

#[tokio::test]
async fn a_resumed_fill_returns_spent_outputs_and_drops_received_ones_until_they_are_read_again() {
    let f = Fixture::new();
    let (mut account, address) = walking_past_the_threshold(&f).await;
    next_chunk(&mut account);
    for index in 0..20 {
        account
            .release(&address, &output(7, index).outpoint)
            .unwrap();
    }
    for index in 0..30 {
        account.hold(&address, &output(6, index)).unwrap();
    }
    for index in 0..5 {
        account
            .release(&address, &output(6, index).outpoint)
            .unwrap();
    }
    account.hold(&address, &output(7, 30)).unwrap();
    assert_eq!(account.holdings.len().unwrap(), 255);
    account.persist_checkpoint(false).await.unwrap();
    assert_eq!(account.holdings.unsealed_changes().unwrap(), 55);
    drop(account);
    let mut resumed = f.fresh(0);
    assert!(f.attach(&mut resumed).await);
    assert_eq!(resumed.holdings.len().unwrap(), 250);
    for index in 0..20 {
        assert!(resumed.holdings.get(point(7, index)).unwrap().is_some());
    }
    for index in 0..30 {
        assert!(resumed.holdings.get(point(6, index)).unwrap().is_none());
    }
}

#[tokio::test]
async fn a_fill_that_never_sealed_is_replaced_and_read_from_the_start() {
    let f = Fixture::new();
    let (account, address) = walking_past_the_threshold(&f).await;
    drop(account);
    let db = rusqlite::Connection::open(f.database(0)).unwrap();
    db.execute("UPDATE checkpoint SET ready=0,sealed=NULL", [])
        .unwrap();
    drop(db);
    let mut account = f.fresh(0);
    assert!(!f.attach(&mut account).await);
    assert_eq!(
        account.replaced_because(),
        Some("the cache holds no sealed checkpoint")
    );
    assert_eq!(account.holdings.len().unwrap(), 0);
    assert!(!account.holdings.filling().unwrap());
    assert_eq!(
        ordered_indexes(&f),
        2,
        "an empty cache starts with every index"
    );
    let _ = address;
}

fn undo_records(f: &Fixture) -> i64 {
    rusqlite::Connection::open(f.database(0))
        .unwrap()
        .query_row("SELECT COUNT(*) FROM fill_undo", [], |row| row.get(0))
        .unwrap()
}

/// Polls `future` at most `times` times, then drops it the way a stop does.
async fn polled<F: std::future::Future>(future: F, times: usize) -> Option<F::Output> {
    let mut future = std::pin::pin!(future);
    for _ in 0..times {
        let step =
            std::future::poll_fn(|context| std::task::Poll::Ready(future.as_mut().poll(context)))
                .await;
        if let std::task::Poll::Ready(output) = step {
            return Some(output);
        }
    }
    None
}

#[tokio::test]
async fn an_index_build_stopped_midway_keeps_the_finished_indexes_and_builds_only_the_rest() {
    let f = Fixture::new();
    let (mut account, address) = walking_past_the_threshold(&f).await;
    next_chunk(&mut account);
    for index in 250..300 {
        account.hold(&address, &output(7, index)).unwrap();
    }
    account.persist_checkpoint(false).await.unwrap();
    // An earlier build that a stop ended had finished this index.
    rusqlite::Connection::open(f.database(0))
        .unwrap()
        .execute_batch("CREATE INDEX holdings_amount ON holdings(amount DESC,point)")
        .unwrap();
    next_chunk(&mut account);
    account.checkpoint.as_mut().unwrap().phases.clear();
    // The fill's last rows are sealed as at the end of an update; the stop comes during the build.
    account.holdings.seal_fill_point().await.unwrap();
    account.seal(false).await.unwrap();
    crate::stop::STOP_FOR_TEST.with(|stop| stop.set(true));
    let stopped = account.holdings.build_ordered_indexes().await;
    crate::stop::STOP_FOR_TEST.with(|stop| stop.set(false));
    let stopped = stopped.expect_err("the stop ended the index build");
    assert!(
        matches!(
            &stopped,
            AccountError::Inventory(rusqlite::Error::SqliteFailure(error, _))
                if error.code == rusqlite::ErrorCode::OperationInterrupted
        ),
        "{stopped}"
    );
    assert!(!invalid_cache(&stopped), "a stop never condemns the cache");
    assert_eq!(ordered_indexes(&f), 1);
    drop(account);
    let mut resumed = f.fresh(0);
    assert!(
        f.attach(&mut resumed).await,
        "the seal before the build verifies"
    );
    assert_eq!(resumed.replaced_because(), None);
    assert!(resumed.holdings.filling().unwrap());
    assert_eq!(resumed.holdings.len().unwrap(), 300);
    resumed.begin_cache_update().await.unwrap();
    finish(&mut resumed).await;
    assert_eq!(ordered_indexes(&f), 2);
    drop(resumed);
    let mut again = f.fresh(0);
    assert!(f.attach(&mut again).await);
    assert_eq!(again.holdings.len().unwrap(), 300);
}

#[tokio::test]
async fn a_stop_during_the_last_seal_of_a_fill_goes_back_to_the_seal_before_it() {
    let f = Fixture::new();
    let (mut account, address) = walking_past_the_threshold(&f).await;
    next_chunk(&mut account);
    for index in 250..300 {
        account.hold(&address, &output(7, index)).unwrap();
    }
    account.persist_checkpoint(false).await.unwrap();
    next_chunk(&mut account);
    account.checkpoint.as_mut().unwrap().phases.clear();
    crate::stop::STOP_FOR_TEST.with(|stop| stop.set(true));
    let stopped = account.finish_cache_update().await;
    crate::stop::STOP_FOR_TEST.with(|stop| stop.set(false));
    let stopped = stopped.expect_err("the stop ended the seal pass");
    assert!(
        matches!(
            &stopped,
            AccountError::Inventory(rusqlite::Error::SqliteFailure(error, _))
                if error.code == rusqlite::ErrorCode::OperationInterrupted
        ),
        "{stopped}"
    );
    assert!(!invalid_cache(&stopped), "a stop never condemns the cache");
    assert_eq!(ordered_indexes(&f), 0, "no index build began");
    drop(account);
    let mut resumed = f.fresh(0);
    assert!(f.attach(&mut resumed).await, "the seal at 250 verifies");
    assert_eq!(resumed.replaced_because(), None);
    assert!(resumed.holdings.filling().unwrap());
    assert_eq!(
        resumed.holdings.len().unwrap(),
        250,
        "the unsealed rows were undone"
    );
    resumed.begin_cache_update().await.unwrap();
    for index in 250..300 {
        resumed.hold(&address, &output(7, index)).unwrap();
    }
    finish(&mut resumed).await;
    assert_eq!(ordered_indexes(&f), 2);
    drop(resumed);
    let mut again = f.fresh(0);
    assert!(f.attach(&mut again).await);
    assert_eq!(again.holdings.len().unwrap(), 300);
}

#[tokio::test]
async fn undo_runs_in_steps_and_a_stop_between_them_leaves_the_rest_for_the_next_open() {
    FILL_SEAL_LEAST_FOR_TEST.with(|least| least.set(100_000));
    let f = Fixture::new();
    let (mut account, address) = walking_past_the_threshold(&f).await;
    next_chunk(&mut account);
    for index in 0..5_000 {
        account.hold(&address, &output(5, index)).unwrap();
    }
    account.persist_checkpoint(false).await.unwrap();
    assert_eq!(account.holdings.unsealed_changes().unwrap(), 5_000);
    drop(account);
    let mut stopped = f.fresh(0);
    assert!(
        polled(f.attach(&mut stopped), 1).await.is_none(),
        "the open stopped after one undo step"
    );
    drop(stopped);
    assert_eq!(undo_records(&f), 5_000 - 4_096);
    let mut resumed = f.fresh(0);
    assert!(f.attach(&mut resumed).await);
    assert_eq!(resumed.holdings.len().unwrap(), 250);
    assert_eq!(undo_records(&f), 0);
    assert!(resumed.holdings.get(point(5, 0)).unwrap().is_none());
}

/// A complete cache of `rows` outputs on the first receive address, filled without a fill.
async fn complete_with(f: &Fixture, rows: u32) -> String {
    let mut account = f.fresh(0);
    f.attach(&mut account).await;
    f.seed(&mut account).await;
    account.begin_cache_update().await.unwrap();
    let address = account
        .at(&f.wallet, AddressBranch::Receive, 0)
        .unwrap()
        .address;
    for index in 0..rows {
        account.hold(&address, &output(4, index)).unwrap();
    }
    account.finish_cache_update().await.unwrap();
    address
}

#[tokio::test]
async fn a_catch_up_walk_on_a_full_cache_keeps_its_indexes() {
    let f = Fixture::new();
    let address = complete_with(&f, 400).await;
    FILL_FROM_ROWS_FOR_TEST.with(|rows| rows.set(200));
    let mut account = f.fresh(0);
    assert!(f.attach(&mut account).await);
    account.begin_cache_update().await.unwrap();
    account
        .checkpoint
        .as_mut()
        .unwrap()
        .phases
        .insert(address.clone(), ReadProgress::Reset { after: None });
    for index in 0..50 {
        account.hold(&address, &output(3, index)).unwrap();
    }
    account.persist_checkpoint(false).await.unwrap();
    assert!(
        !account.holdings.filling().unwrap(),
        "50 new outputs on a cache of 402 are no fill"
    );
    assert_eq!(ordered_indexes(&f), 2);
}

#[tokio::test]
async fn many_changed_buckets_are_hashed_in_one_pass_that_verifies_on_open() {
    let f = Fixture::new();
    complete_with(&f, 10_000).await;
    let mut reopened = f.fresh(0);
    assert!(
        f.attach(&mut reopened).await,
        "every bucket matches its rows"
    );
    assert_eq!(reopened.holdings.len().unwrap(), 10_002);
    reopened.begin_cache_update().await.unwrap();
    let address = reopened
        .at(&f.wallet, AddressBranch::Receive, 0)
        .unwrap()
        .address;
    for index in 0..9_000 {
        reopened
            .release(&address, &output(4, index).outpoint)
            .unwrap();
    }
    reopened.finish_cache_update().await.unwrap();
    drop(reopened);
    let mut again = f.fresh(0);
    assert!(f.attach(&mut again).await);
    assert_eq!(again.holdings.len().unwrap(), 1_002);
    assert_eq!(again.totals.outputs(), 1_002);
}

#[tokio::test]
async fn a_row_content_cache_fills_without_its_row_table_and_moves_to_row_hashes_after_the_fill() {
    inventory::checkpoint::ROW_CONTENT_FOR_TEST.with(|old| old.set(true));
    let f = Fixture::new();
    let (mut account, address) = walking_past_the_threshold(&f).await;
    inventory::checkpoint::ROW_CONTENT_FOR_TEST.with(|old| old.set(false));
    next_chunk(&mut account);
    for index in 250..300 {
        account.hold(&address, &output(7, index)).unwrap();
    }
    for index in 0..10 {
        account
            .release(&address, &output(7, index).outpoint)
            .unwrap();
    }
    finish(&mut account).await;
    assert_eq!(
        ordered_indexes(&f),
        3,
        "the bucket index is back after the fill"
    );
    let db = rusqlite::Connection::open(f.database(0)).unwrap();
    let (version, tables): (i64, i64) = db
        .query_row(
            "SELECT (SELECT user_version FROM pragma_user_version),(SELECT COUNT(*) FROM sqlite_schema WHERE name='coin_rows')",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!((version, tables), (1, 0));
    drop(db);
    drop(account);
    let mut reopened = f.fresh(0);
    assert!(f.attach(&mut reopened).await);
    reopened.begin_cache_update().await.unwrap();
    reopened.finish_cache_update().await.unwrap();
    assert_eq!(
        ordered_indexes(&f),
        2,
        "the switch dropped the bucket index"
    );
    drop(reopened);
    let mut again = f.fresh(0);
    assert!(f.attach(&mut again).await);
    assert_eq!(again.replaced_because(), None);
    assert_eq!(again.holdings.len().unwrap(), 290);
    assert_eq!(again.totals.total(), 2_900);
}
