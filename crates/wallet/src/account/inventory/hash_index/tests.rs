use super::*;
use crate::{AddressBranch, Coin, DerivationPath};
use rand_core::{OsRng, RngCore};
use std::{path::PathBuf, sync::Arc};
use tenrai_auth::WalletRoot;
use tenrai_client_api::UtxoSource;
use tenrai_primitives::SpendLock;
const SCOPE: Hash384 = Hash384([29; 48]);
struct Base(PathBuf);
impl Base {
    fn new() -> Self {
        let parent = std::env::var_os("TENRAI_TEST_CWD")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let mut nonce = [0; 16];
        OsRng.try_fill_bytes(&mut nonce).unwrap();
        let path = parent.join(format!("cache-index-{}", hex::encode(nonce)));
        tenrai_platform::create_private_directory(&path).unwrap();
        Self(std::fs::canonicalize(path).unwrap())
    }
    fn inventory(&self) -> Inventory {
        let root = WalletRoot::new(&[91; 32], "").unwrap();
        let key = Arc::new(
            tenrai_auth::derive_wallet_coin_cache_key(&root, &[7; 48], &[9; 48], 0).unwrap(),
        );
        Inventory::retained_in(&self.0, SCOPE, key).unwrap()
    }
}
impl Drop for Base {
    fn drop(&mut self) {
        let root = self.0.join("tenrai-retained-public-coins-v1");
        let path = root.join(SCOPE.to_hex());
        for name in ["coins.sqlite", "coins.sqlite-journal", "owner.lock"] {
            let _ = std::fs::remove_file(path.join(name));
        }
        let _ = std::fs::remove_dir(path);
        let _ = std::fs::remove_file(root.join(".maintenance.lock"));
        let _ = std::fs::remove_dir(root);
        let _ = std::fs::remove_dir(&self.0);
    }
}
fn row(number: u32, amount: u128) -> Holding {
    let mut point = [0; 48];
    point[..4].copy_from_slice(&number.to_be_bytes());
    Holding {
        coin: Coin {
            outpoint: OutPoint {
                transaction_id: Hash384(point),
                output_index: 0,
            },
            amount,
            lock: SpendLock::key_mldsa65([7; 40]).unwrap(),
            path: DerivationPath::new(0, AddressBranch::Receive, 0).unwrap(),
        },
        address: Arc::from("cache-owner"),
        source: UtxoSource::Regular,
        created_height: 1,
    }
}
async fn seeded(base: &Base, count: u32) -> Inventory {
    let inventory = base.inventory();
    inventory.begin_checkpoint().unwrap();
    for number in 0..count {
        inventory.insert(&row(number, 100)).unwrap();
    }
    inventory.flush_hash_index().await.unwrap();
    inventory
        .commit_checkpoint(b"indexed storage fixture")
        .unwrap();
    inventory
}

#[tokio::test]
async fn hot_update_reads_only_changed_secret_buckets_instead_of_the_global_inventory() {
    let base = Base::new();
    let inventory = seeded(&base, 8192).await;
    inventory.begin_checkpoint().unwrap();
    let old = bucket_for(&inventory.lock().unwrap(), row(0, 100).coin.outpoint).unwrap();
    let mut replacement = 8192;
    while bucket_for(
        &inventory.lock().unwrap(),
        row(replacement, 200).coin.outpoint,
    )
    .unwrap()
        == old
    {
        replacement += 1;
        assert!(replacement < 16384)
    }
    inventory.remove(row(0, 100).coin.outpoint).unwrap();
    inventory.insert(&row(replacement, 200)).unwrap();
    let dirty = inventory
        .lock()
        .unwrap()
        .dirty
        .iter()
        .copied()
        .collect::<Vec<_>>();
    assert_eq!(dirty.len(), 2);
    let expected: u64 = {
        let state = inventory.lock().unwrap();
        state
            .connection
            .query_row(
                "SELECT COUNT(*) FROM holdings WHERE bucket=?1 OR bucket=?2",
                params![dirty[0], dirty[1]],
                |row| row.get(0),
            )
            .unwrap()
    };
    let (commitment, work) = inventory.flush_hash_index().await.unwrap();
    assert_eq!(work.buckets, 2);
    assert!(work.groups <= 2);
    assert_eq!(work.rows, expected);
    assert!(work.rows < 8192 / 16);
    assert_eq!(
        (commitment.count, commitment.atoms),
        (8192, 8192 * 100 + 100)
    );
    let verified = inventory.verify_hash_rows(|_| Ok(())).await.unwrap();
    assert_eq!(verified, commitment);
    inventory
        .commit_checkpoint(b"updated storage fixture")
        .unwrap();
    inventory.begin_checkpoint().unwrap();
    let (unchanged, work) = inventory.flush_hash_index().await.unwrap();
    assert_eq!(unchanged, commitment);
    assert_eq!((work.buckets, work.groups, work.rows), (0, 0, 0));
}

#[tokio::test]
async fn reopen_verification_detects_wrong_assignment_rows_bucket_hashes_and_group_hashes() {
    for mutation in 0..4 {
        let base = Base::new();
        let inventory = seeded(&base, 1024).await;
        {
            let state = inventory.lock().unwrap();
            match mutation {
                0 => {
                    state.connection.execute("UPDATE holdings SET amount=?1 WHERE point=(SELECT point FROM holdings LIMIT 1)",[999u128.to_be_bytes().as_slice()]).unwrap();
                }
                1 => {
                    state.connection.execute("UPDATE holdings SET bucket=(bucket+1)%65536 WHERE point=(SELECT point FROM holdings LIMIT 1)",[]).unwrap();
                }
                2 => {
                    state.connection.execute("DELETE FROM coin_buckets WHERE prefix=(SELECT prefix FROM coin_buckets LIMIT 1)",[]).unwrap();
                }
                _ => {
                    state.connection.execute("UPDATE coin_groups SET hash=zeroblob(48) WHERE prefix=(SELECT prefix FROM coin_groups LIMIT 1)",[]).unwrap();
                }
            }
        }
        assert!(
            inventory.verify_hash_rows(|_| Ok(())).await.is_err(),
            "mutation{mutation}"
        );
    }
}

#[tokio::test]
async fn deleting_rows_retires_empty_bucket_and_group_records_without_permanent_garbage() {
    let base = Base::new();
    let inventory = seeded(&base, 2048).await;
    inventory.begin_checkpoint().unwrap();
    inventory.clear().unwrap();
    let (empty, _) = inventory.flush_hash_index().await.unwrap();
    assert_eq!((empty.count, empty.atoms), (0, 0));
    let state = inventory.lock().unwrap();
    assert_eq!(
        state
            .connection
            .query_row("SELECT COUNT(*) FROM coin_buckets", [], |row| row
                .get::<_, u64>(0))
            .unwrap(),
        0
    );
    assert_eq!(
        state
            .connection
            .query_row("SELECT COUNT(*) FROM coin_groups", [], |row| row
                .get::<_, u64>(0))
            .unwrap(),
        0
    );
    assert_eq!(
        state
            .connection
            .query_row("SELECT COUNT(*) FROM coin_root", [], |row| row
                .get::<_, u64>(0))
            .unwrap(),
        1
    );
}

#[tokio::test]
async fn equal_value_and_count_do_not_hide_a_changed_outpoint_or_row_order() {
    let base = Base::new();
    let inventory = seeded(&base, 512).await;
    let before = inventory.verify_hash_rows(|_| Ok(())).await.unwrap();
    inventory.begin_checkpoint().unwrap();
    inventory.remove(row(1, 100).coin.outpoint).unwrap();
    inventory.insert(&row(9000, 100)).unwrap();
    let (after, _) = inventory.flush_hash_index().await.unwrap();
    assert_eq!((before.count, before.atoms), (after.count, after.atoms));
    assert_ne!(before.digest, after.digest);
    assert_eq!(inventory.verify_hash_rows(|_| Ok(())).await.unwrap(), after);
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

/// A sealed cache of `count` rows in the row-content layout of earlier releases.
async fn row_content(base: &Base, count: u32) -> Inventory {
    checkpoint::ROW_CONTENT_FOR_TEST.with(|old| old.set(true));
    let inventory = seeded(base, count).await;
    checkpoint::ROW_CONTENT_FOR_TEST.with(|old| old.set(false));
    assert_eq!(version(&inventory), ROW_CONTENT);
    inventory
}

fn version(inventory: &Inventory) -> i64 {
    inventory
        .lock()
        .unwrap()
        .connection
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .unwrap()
}

fn present(inventory: &Inventory, kind: &str, name: &str) -> bool {
    inventory
        .lock()
        .unwrap()
        .connection
        .query_row(
            "SELECT COUNT(*) FROM sqlite_schema WHERE type=?1 AND name=?2",
            [kind, name],
            |row| row.get::<_, i64>(0),
        )
        .unwrap()
        == 1
}

/// The bucket and point of every row in `coin_rows`, or of every row of the store up to `through`.
fn keys(inventory: &Inventory, table: bool, through: (u16, [u8; 52])) -> Vec<(u16, Vec<u8>)> {
    let state = inventory.lock().unwrap();
    let pair = |row: &rusqlite::Row<'_>| Ok((row.get::<_, u16>(0)?, row.get::<_, Vec<u8>>(1)?));
    if table {
        let mut query = state
            .connection
            .prepare("SELECT prefix,point FROM coin_rows ORDER BY prefix,point")
            .unwrap();
        let rows = query.query_map([], pair).unwrap();
        rows.map(Result::unwrap).collect()
    } else {
        let mut query = state
            .connection
            .prepare("SELECT bucket,point FROM holdings WHERE (bucket,point)<=(?1,?2) ORDER BY bucket,point")
            .unwrap();
        let rows = query
            .query_map(params![through.0, through.1.as_slice()], pair)
            .unwrap();
        rows.map(Result::unwrap).collect()
    }
}

/// The point of the first row a query names.
fn first_point(inventory: &Inventory, sql: &str) -> OutPoint {
    let state = inventory.lock().unwrap();
    let bytes: Vec<u8> = state
        .connection
        .query_row(sql, [], |row| row.get(0))
        .unwrap();
    codec::point(&bytes).unwrap()
}

#[tokio::test]
async fn a_row_hash_cache_notices_every_difference_between_its_rows_and_its_row_hash_table() {
    for mutation in 0..6 {
        let base = Base::new();
        let inventory = seeded(&base, 1024).await;
        assert_eq!(version(&inventory), ROW_HASHES);
        assert!(!present(&inventory, "index", "holdings_bucket"));
        inventory.verify_hash_rows(|_| Ok(())).await.unwrap();
        {
            let state = inventory.lock().unwrap();
            let first = "(SELECT point FROM coin_rows LIMIT 1)";
            match mutation {
                0 => {
                    state
                        .connection
                        .execute(
                            &format!("UPDATE coin_rows SET hash=zeroblob(48) WHERE point={first}"),
                            [],
                        )
                        .unwrap();
                }
                1 => {
                    state
                        .connection
                        .execute(
                            &format!("UPDATE coin_rows SET amount=?1 WHERE point={first}"),
                            [999u128.to_be_bytes().as_slice()],
                        )
                        .unwrap();
                }
                2 => {
                    state
                        .connection
                        .execute(&format!("DELETE FROM coin_rows WHERE point={first}"), [])
                        .unwrap();
                }
                3 => {
                    let extra = row(70_000, 100);
                    let prefix = bucket_for(&state, extra.coin.outpoint).unwrap();
                    put_row(&state.connection, prefix, &extra).unwrap();
                }
                4 => {
                    state
                        .connection
                        .execute(
                            &format!(
                                "UPDATE coin_rows SET prefix=(prefix+1)%65536 WHERE point={first}"
                            ),
                            [],
                        )
                        .unwrap();
                }
                _ => {
                    state.connection.execute("UPDATE holdings SET address='someone-else' WHERE point=(SELECT point FROM holdings LIMIT 1)",[]).unwrap();
                }
            }
        }
        assert!(
            inventory.verify_hash_rows(|_| Ok(())).await.is_err(),
            "mutation{mutation}"
        );
    }
}

#[tokio::test]
async fn a_row_content_cache_copies_its_row_hashes_in_steps_that_resume_and_keep_changed_rows() {
    let base = Base::new();
    let old = row_content(&base, 2_000).await;
    let sealed = old.verify_hash_rows(|_| Ok(())).await.unwrap();
    drop(old);
    ROW_HASH_CHUNK_FOR_TEST.with(|chunk| chunk.set(300));
    let inventory = base.inventory();
    inventory.verify_hash_rows(|_| Ok(())).await.unwrap();
    assert!(
        polled(inventory.build_row_hashes(), 2).await.is_none(),
        "a stop came after two steps"
    );
    let through = match inventory.lock().unwrap().rows {
        RowHashes::Through(Some(through)) => through,
        other => panic!("{other:?}"),
    };
    assert_eq!(keys(&inventory, true, through).len(), 600);
    // An update in the old layout changes rows on both sides of the copied range.
    inventory.begin_checkpoint().unwrap();
    let below = first_point(
        &inventory,
        "SELECT point FROM coin_rows ORDER BY prefix,point LIMIT 1",
    );
    let above = {
        let state = inventory.lock().unwrap();
        let bytes: Vec<u8> = state
            .connection
            .query_row(
                "SELECT point FROM holdings WHERE (bucket,point)>(?1,?2) ORDER BY bucket,point LIMIT 1",
                params![through.0, through.1.as_slice()],
                |row| row.get(0),
            )
            .unwrap();
        codec::point(&bytes).unwrap()
    };
    inventory.remove(below).unwrap();
    inventory.remove(above).unwrap();
    for number in 5_000..5_100 {
        inventory.insert(&row(number, 300)).unwrap();
    }
    let changed = inventory.flush_hash_index().await.unwrap().0;
    inventory
        .commit_checkpoint(b"changed while copying")
        .unwrap();
    assert_eq!(changed.count, 2_098);
    assert_eq!(
        keys(&inventory, true, through),
        keys(&inventory, false, through),
        "the table holds exactly the rows up to where the copy ended"
    );
    drop(inventory);
    let inventory = base.inventory();
    assert_eq!(
        inventory.verify_hash_rows(|_| Ok(())).await.unwrap(),
        changed
    );
    assert!(inventory.build_row_hashes().await.unwrap());
    assert_eq!(inventory.check_row_hashes().await.unwrap(), Some(true));
    assert_eq!(
        version(&inventory),
        ROW_CONTENT,
        "nothing switched before an update"
    );
    assert_eq!(inventory.root_commitment().unwrap(), changed);
    inventory.begin_checkpoint().unwrap();
    assert!(matches!(
        inventory.activate_row_hashes().unwrap(),
        Switch::Switched
    ));
    inventory.remove(row(5_000, 300).coin.outpoint).unwrap();
    let (switched, _) = inventory.flush_hash_index().await.unwrap();
    inventory.commit_checkpoint(b"switched").unwrap();
    assert_eq!(
        (switched.count, switched.atoms),
        (changed.count - 1, changed.atoms - 300)
    );
    assert_ne!(sealed.digest, switched.digest);
    assert_eq!(version(&inventory), ROW_HASHES);
    assert!(!present(&inventory, "index", "holdings_bucket"));
    drop(inventory);
    let reopened = base.inventory();
    assert_eq!(
        reopened.verify_hash_rows(|_| Ok(())).await.unwrap(),
        switched
    );
    assert!(!reopened.build_row_hashes().await.unwrap());
}

#[tokio::test]
async fn a_row_hash_table_that_differs_from_the_rows_is_dropped_and_built_again() {
    for mutation in 0..4 {
        let base = Base::new();
        drop(row_content(&base, 1_000).await);
        let inventory = base.inventory();
        let sealed = inventory.verify_hash_rows(|_| Ok(())).await.unwrap();
        assert!(inventory.build_row_hashes().await.unwrap());
        {
            let state = inventory.lock().unwrap();
            let first = "(SELECT point FROM coin_rows LIMIT 1)";
            match mutation {
                0 => {
                    state
                        .connection
                        .execute(
                            &format!("UPDATE coin_rows SET hash=zeroblob(48) WHERE point={first}"),
                            [],
                        )
                        .unwrap();
                }
                1 => {
                    state
                        .connection
                        .execute(
                            &format!("UPDATE coin_rows SET amount=?1 WHERE point={first}"),
                            [7u128.to_be_bytes().as_slice()],
                        )
                        .unwrap();
                }
                2 => {
                    state
                        .connection
                        .execute(&format!("DELETE FROM coin_rows WHERE point={first}"), [])
                        .unwrap();
                }
                _ => {
                    let extra = row(70_000, 100);
                    let prefix = bucket_for(&state, extra.coin.outpoint).unwrap();
                    put_row(&state.connection, prefix, &extra).unwrap();
                }
            }
        }
        assert_eq!(
            inventory.check_row_hashes().await.unwrap(),
            Some(false),
            "mutation{mutation}"
        );
        assert!(!present(&inventory, "table", "coin_rows"));
        inventory.begin_checkpoint().unwrap();
        assert!(matches!(
            inventory.activate_row_hashes().unwrap(),
            Switch::Nothing
        ));
        inventory.commit_checkpoint(b"kept").unwrap();
        drop(inventory);
        let inventory = base.inventory();
        assert_eq!(
            inventory.verify_hash_rows(|_| Ok(())).await.unwrap(),
            sealed
        );
        assert!(inventory.build_row_hashes().await.unwrap());
        assert_eq!(inventory.check_row_hashes().await.unwrap(), Some(true));
    }
}

#[tokio::test]
async fn a_switch_counts_only_once_its_update_commits_and_is_ready_again_after_a_rollback() {
    let base = Base::new();
    drop(row_content(&base, 1_000).await);
    let inventory = base.inventory();
    let sealed = inventory.verify_hash_rows(|_| Ok(())).await.unwrap();
    assert!(inventory.build_row_hashes().await.unwrap());
    assert_eq!(inventory.check_row_hashes().await.unwrap(), Some(true));
    inventory.begin_checkpoint().unwrap();
    assert!(matches!(
        inventory.activate_row_hashes().unwrap(),
        Switch::Switched
    ));
    assert_eq!(version(&inventory), ROW_HASHES);
    // The update ends without its seal: the next one finds the old layout and switches again.
    assert!(inventory.begin_checkpoint().unwrap());
    assert_eq!(version(&inventory), ROW_CONTENT);
    assert!(present(&inventory, "index", "holdings_bucket"));
    assert_eq!(inventory.root_commitment().unwrap(), sealed);
    assert!(matches!(
        inventory.activate_row_hashes().unwrap(),
        Switch::Switched
    ));
    inventory.insert(&row(9_000, 50)).unwrap();
    let (switched, _) = inventory.flush_hash_index().await.unwrap();
    inventory.commit_checkpoint(b"switched").unwrap();
    drop(inventory);
    // A cache that never committed its switch still opens in the old layout.
    let reopened = base.inventory();
    assert_eq!(
        reopened.verify_hash_rows(|_| Ok(())).await.unwrap(),
        switched
    );
    assert_eq!(version(&reopened), ROW_HASHES);
}

#[tokio::test]
async fn a_switch_that_fails_is_undone_and_the_update_goes_on_with_the_old_commitments() {
    let base = Base::new();
    drop(row_content(&base, 1_000).await);
    let inventory = base.inventory();
    let sealed = inventory.verify_hash_rows(|_| Ok(())).await.unwrap();
    assert!(inventory.build_row_hashes().await.unwrap());
    assert_eq!(inventory.check_row_hashes().await.unwrap(), Some(true));
    inventory.begin_checkpoint().unwrap();
    crate::stop::STOP_FOR_TEST.with(|stop| stop.set(true));
    let kept = inventory.activate_row_hashes();
    crate::stop::STOP_FOR_TEST.with(|stop| stop.set(false));
    assert!(matches!(kept.unwrap(), Switch::Kept(_)));
    assert_eq!(version(&inventory), ROW_CONTENT);
    assert!(present(&inventory, "index", "holdings_bucket"));
    assert_eq!(inventory.root_commitment().unwrap(), sealed);
    inventory.insert(&row(9_000, 50)).unwrap();
    let (kept, _) = inventory.flush_hash_index().await.unwrap();
    inventory.commit_checkpoint(b"kept").unwrap();
    drop(inventory);
    let reopened = base.inventory();
    assert_eq!(reopened.verify_hash_rows(|_| Ok(())).await.unwrap(), kept);
    assert_eq!(version(&reopened), ROW_CONTENT);
}
