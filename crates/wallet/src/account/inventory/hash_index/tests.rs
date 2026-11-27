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
