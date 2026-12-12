use super::*;

/// A completed cache whose file is clearly larger than an empty one.
async fn seeded_with(f: &Fixture, extra: u32) {
    let mut account = f.fresh(0);
    f.attach(&mut account).await;
    f.seed(&mut account).await;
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
}

#[tokio::test]
async fn an_unusable_cache_is_replaced_by_an_empty_file_instead_of_being_deleted_row_by_row() {
    let f = Fixture::new();
    seeded_with(&f, 4_000).await;
    let vault = std::fs::read(&f.vault).unwrap();
    let before = std::fs::metadata(f.database(0)).unwrap().len();
    let db = rusqlite::Connection::open(f.database(0)).unwrap();
    db.execute("UPDATE checkpoint SET ready=0,sealed=NULL", [])
        .unwrap();
    drop(db);
    let mut reopened = f.fresh(0);
    assert!(!f.attach(&mut reopened).await);
    assert_eq!(
        reopened.replaced_because(),
        Some("the cache holds no sealed checkpoint")
    );
    assert!(reopened.total().is_err());
    assert_eq!(reopened.holdings.len().unwrap(), 0);
    let after = std::fs::metadata(f.database(0)).unwrap().len();
    assert!(
        after * 8 < before,
        "an empty database took the file's place: {before} -> {after} bytes"
    );
    assert!(reopened.holdings.page_count().unwrap() < 64);
    assert_eq!(std::fs::read(&f.vault).unwrap(), vault, "the vault stays");
    f.seed(&mut reopened).await;
    drop(reopened);
    let mut again = f.fresh(0);
    assert!(
        f.attach(&mut again).await,
        "the refilled cache passes every check on the next open"
    );
    assert_eq!(again.replaced_because(), None);
    assert_eq!(again.holdings.len().unwrap(), 2);
}

/// A change to sealed metadata and the reason a rejection must name.
type Mutation = (&'static str, fn(&mut Completed));

#[tokio::test]
async fn every_replacement_names_the_defect_that_caused_it() {
    let f = Fixture::new();
    let mutations: [Mutation; 5] = [
        (
            "belongs to another vault, wallet, chain or account",
            |metadata| metadata.scope.account = 1,
        ),
        ("do not match the sealed root over 2 outputs", |metadata| {
            metadata.digest = Hash384([48; 48]).to_hex()
        }),
        ("do not match the sealed root over 3 outputs", |metadata| {
            metadata.count += 1
        }),
        ("was not read up to the checkpoint height", |metadata| {
            metadata.addresses[0].head = Some(metadata.indexed_height - 1)
        }),
        (
            "a complete checkpoint still lists interrupted reads",
            |metadata| {
                let address = metadata.addresses[0].address.clone();
                metadata.phases.insert(
                    address,
                    crate::address_outputs::ReadProgress::Reset { after: None },
                );
            },
        ),
    ];
    for (reason, mutate) in mutations {
        let mut first = f.fresh(0);
        f.attach(&mut first).await;
        f.seed(&mut first).await;
        drop(first);
        let mut metadata = f.metadata();
        mutate(&mut metadata);
        f.replace_metadata(&metadata);
        let mut reopened = f.fresh(0);
        assert!(!f.attach(&mut reopened).await, "{reason}");
        let named = reopened.replaced_because().unwrap_or_default().to_owned();
        assert!(
            named.contains(reason),
            "expected {reason:?}, named {named:?}"
        );
    }
    let mut first = f.fresh(0);
    f.attach(&mut first).await;
    f.seed(&mut first).await;
    drop(first);
    let db = rusqlite::Connection::open(f.database(0)).unwrap();
    let mut sealed: Vec<u8> = db
        .query_row("SELECT sealed FROM checkpoint", [], |r| r.get(0))
        .unwrap();
    *sealed.last_mut().unwrap() ^= 1;
    db.execute("UPDATE checkpoint SET sealed=?1", [sealed])
        .unwrap();
    drop(db);
    let mut reopened = f.fresh(0);
    assert!(!f.attach(&mut reopened).await);
    assert_eq!(
        reopened.replaced_because(),
        Some("the sealed checkpoint does not open with this wallet's cache key")
    );
    drop(reopened);
    let mut first = f.fresh(0);
    f.attach(&mut first).await;
    f.seed(&mut first).await;
    drop(first);
    let db = rusqlite::Connection::open(f.database(0)).unwrap();
    db.execute(
        "UPDATE holdings SET amount=?1 WHERE point=(SELECT point FROM holdings LIMIT 1)",
        [999u128.to_be_bytes().as_slice()],
    )
    .unwrap();
    drop(db);
    let mut reopened = f.fresh(0);
    assert!(!f.attach(&mut reopened).await);
    let named = reopened.replaced_because().unwrap_or_default();
    assert!(
        named.starts_with("the cached rows do not match their bucket and group commitments"),
        "{named}"
    );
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
async fn a_stop_during_the_cache_check_at_open_leaves_the_cache_intact() {
    let f = Fixture::new();
    seeded_with(&f, 4_000).await;
    let mut account = f.fresh(0);
    let finished = polled(f.attach(&mut account), 3).await;
    assert!(finished.is_none(), "the check was stopped midway");
    drop(account);
    let mut reopened = f.fresh(0);
    assert!(
        f.attach(&mut reopened).await,
        "the intact cache is restored, not replaced"
    );
    assert_eq!(reopened.replaced_because(), None);
    assert_eq!(reopened.holdings.len().unwrap(), 4_002);
}

#[tokio::test]
async fn a_stop_while_a_chunk_is_sealed_keeps_the_last_sealed_cache() {
    let f = Fixture::new();
    seeded_with(&f, 1_000).await;
    let mut account = f.fresh(0);
    assert!(f.attach(&mut account).await);
    account.begin_cache_update().await.unwrap();
    let address = account
        .at(&f.wallet, AddressBranch::Receive, 0)
        .unwrap()
        .address;
    for index in 0..300 {
        let mut row = record(8, 10, 4);
        row.outpoint.output_index = index;
        account.hold(&address, &row).unwrap();
    }
    let finished = polled(account.finish_cache_update(), 2).await;
    assert!(finished.is_none(), "the seal was stopped midway");
    drop(account);
    let mut reopened = f.fresh(0);
    assert!(f.attach(&mut reopened).await);
    assert_eq!(reopened.holdings.len().unwrap(), 1_002);
    assert_eq!(reopened.totals.outputs(), 1_002);
}

#[tokio::test]
async fn an_interrupted_exchange_never_replays_the_old_journal_into_the_new_cache() {
    use std::io::Write;
    let f = Fixture::new();
    seeded_with(&f, 2_000).await;
    let database = f.database(0);
    let journal = database.with_file_name("coins.sqlite-journal");
    // A transaction that spilled into the database file has a hot journal beside it.
    let db = rusqlite::Connection::open(&database).unwrap();
    db.execute_batch(
        "PRAGMA cache_size=1;BEGIN IMMEDIATE;UPDATE holdings SET height=x'0000000000000001';",
    )
    .unwrap();
    let hot = std::fs::read(&journal).unwrap();
    assert!(hot.len() > 4096, "the transaction spilled");
    db.execute_batch("ROLLBACK").unwrap();
    drop(db);
    // The exchange stopped after the database went and before its journal did.
    std::fs::remove_file(&database).unwrap();
    match std::fs::remove_file(&journal) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => panic!("{error}"),
    }
    let mut leftover = tenrai_platform::create_private_file(&journal).unwrap();
    leftover.write_all(&hot).unwrap();
    leftover.sync_all().unwrap();
    drop(leftover);
    let mut account = f.fresh(0);
    assert!(!f.attach(&mut account).await);
    assert_eq!(account.holdings.len().unwrap(), 0);
    let check = rusqlite::Connection::open(&database).unwrap();
    let integrity: String = check
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .unwrap();
    assert_eq!(integrity, "ok");
    let rows: u64 = check
        .query_row("SELECT COUNT(*) FROM holdings", [], |row| row.get(0))
        .unwrap();
    assert_eq!(rows, 0, "no page of the old cache came back");
    drop(check);
    f.seed(&mut account).await;
    drop(account);
    let mut again = f.fresh(0);
    assert!(f.attach(&mut again).await);
    assert_eq!(again.holdings.len().unwrap(), 2);
}

#[cfg(unix)]
#[tokio::test]
async fn a_failed_replacement_refuses_every_use_until_the_next_update_finishes_it() {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new();
    seeded_with(&f, 300).await;
    let db = rusqlite::Connection::open(f.database(0)).unwrap();
    db.execute("UPDATE checkpoint SET ready=0,sealed=NULL", [])
        .unwrap();
    drop(db);
    let session = f.database(0).parent().unwrap().to_owned();
    std::fs::set_permissions(&session, std::fs::Permissions::from_mode(0o500)).unwrap();
    if std::fs::File::create(session.join("probe")).is_ok() {
        // Permissions do not bind this account; the failure cannot be staged.
        std::fs::remove_file(session.join("probe")).unwrap();
        std::fs::set_permissions(&session, std::fs::Permissions::from_mode(0o700)).unwrap();
        return;
    }
    let mut account = f.fresh(0);
    let attached = f.try_attach(&mut account).await;
    std::fs::set_permissions(&session, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(attached.is_err(), "the cache files could not be swapped");
    assert!(account.holdings.replacing().unwrap());
    assert!(matches!(
        account.holdings.len(),
        Err(AccountError::InventoryIncomplete)
    ));
    assert!(account.holdings.page(None, 1, None).is_err());
    assert!(account.total().is_err());
    assert_eq!(account.totals.outputs(), 0, "no stale balance is kept");
    assert!(account.synced.is_empty());
    account.begin_cache_update().await.unwrap();
    assert!(!account.holdings.replacing().unwrap());
    assert_eq!(
        account.replaced_because(),
        Some("an earlier replacement of the cache did not finish")
    );
    assert_eq!(account.holdings.len().unwrap(), 0);
    f.seed(&mut account).await;
    drop(account);
    let mut again = f.fresh(0);
    assert!(f.attach(&mut again).await);
    assert_eq!(again.holdings.len().unwrap(), 2);
}
