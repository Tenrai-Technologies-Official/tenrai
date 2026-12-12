use super::*;
use crate::{AddressBranch, Coin, DerivationPath};
use rand_core::{OsRng, RngCore};
use std::{path::PathBuf, process::Command, sync::Arc};
use tenrai_client_api::UtxoSource;
use tenrai_primitives::SpendLock;
const SCOPE: Hash384 = Hash384([19; 48]);
const CHILD: &str = "account::inventory::checkpoint::tests::crash_child";

struct Base(PathBuf);
impl Base {
    fn new() -> Self {
        let parent = std::env::var_os("TENRAI_TEST_CWD")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let mut nonce = [0; 16];
        OsRng.try_fill_bytes(&mut nonce).unwrap();
        let path = parent.join(format!("retained-checkpoint-{}", hex::encode(nonce)));
        tenrai_platform::create_private_directory(&path).unwrap();
        Self(std::fs::canonicalize(path).unwrap())
    }
}
impl Drop for Base {
    fn drop(&mut self) {
        let root = self.0.join("tenrai-retained-public-coins-v1");
        let scope = root.join(SCOPE.to_hex());
        for file in ["coins.sqlite", "coins.sqlite-journal", "owner.lock"] {
            let _ = std::fs::remove_file(scope.join(file));
        }
        let _ = std::fs::remove_dir(scope);
        let _ = std::fs::remove_file(root.join(".maintenance.lock"));
        let _ = std::fs::remove_dir(root);
        let _ = std::fs::remove_dir(&self.0);
    }
}
fn row(marker: u8) -> Holding {
    Holding {
        coin: Coin {
            outpoint: OutPoint {
                transaction_id: Hash384([marker; 48]),
                output_index: 0,
            },
            amount: 100,
            lock: SpendLock::key_mldsa65([7; 40]).unwrap(),
            path: DerivationPath::new(0, AddressBranch::Receive, 0).unwrap(),
        },
        address: Arc::from("test-address"),
        source: UtxoSource::Regular,
        created_height: 3,
    }
}
fn cache_key() -> Arc<tenrai_auth::WalletCoinCacheKey> {
    let root = tenrai_auth::WalletRoot::new(&[89; 32], "").unwrap();
    Arc::new(tenrai_auth::derive_wallet_coin_cache_key(&root, &[7; 48], &[9; 48], 0).unwrap())
}
fn seeded(base: &Base) -> Inventory {
    let inventory = Inventory::retained_in(&base.0, SCOPE, cache_key()).unwrap();
    inventory.begin_checkpoint().unwrap();
    inventory.insert(&row(1)).unwrap();
    inventory.commit_checkpoint(b"old complete bytes").unwrap();
    inventory
}

#[test]
fn crash_child() {
    let Some(directory) = std::env::var_os("TENRAI_RETAINED_CACHE_CRASH_DIRECTORY") else {
        return;
    };
    let mode = std::env::var("TENRAI_RETAINED_CACHE_CRASH_MODE").unwrap();
    if mode == "busy" {
        let error = Inventory::retained_in(std::path::Path::new(&directory), SCOPE, cache_key())
            .err()
            .expect("other process owns cache");
        assert!(
            matches!(error,AccountError::InventoryIo(ref error)if error.kind()==std::io::ErrorKind::WouldBlock||cfg!(windows)&&matches!(error.raw_os_error(),Some(32|33)))
        );
        return;
    }
    let inventory =
        Inventory::retained_in(std::path::Path::new(&directory), SCOPE, cache_key()).unwrap();
    inventory.begin_checkpoint().unwrap();
    inventory.insert(&row(2)).unwrap();
    if mode == "after_commit" {
        inventory.commit_checkpoint(b"new complete bytes").unwrap();
    } else {
        inventory
            .lock()
            .unwrap()
            .connection
            .execute(
                "UPDATE checkpoint SET ready=1,sealed=?1",
                [b"uncommitted bytes".as_slice()],
            )
            .unwrap();
    }
    std::process::exit(0);
}

#[test]
fn actual_process_termination_before_commit_never_restores_its_ready_bit_or_partial_rows() {
    let base = Base::new();
    drop(seeded(&base));
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", CHILD, "--nocapture"])
        .env("TENRAI_RETAINED_CACHE_CRASH_DIRECTORY", &base.0)
        .env("TENRAI_RETAINED_CACHE_CRASH_MODE", "before_commit")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let inventory = Inventory::retained_in(&base.0, SCOPE, cache_key()).unwrap();
    assert!(inventory.checkpoint_bytes().unwrap().is_none());
    assert_eq!(inventory.len().unwrap(), 1);
    assert!(inventory.get(row(2).coin.outpoint).unwrap().is_none());
}

#[test]
fn actual_process_commit_and_shutdown_preserve_the_matching_rows_and_complete_metadata() {
    let base = Base::new();
    drop(seeded(&base));
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", CHILD, "--nocapture"])
        .env("TENRAI_RETAINED_CACHE_CRASH_DIRECTORY", &base.0)
        .env("TENRAI_RETAINED_CACHE_CRASH_MODE", "after_commit")
        .output()
        .unwrap();
    assert!(output.status.success());
    let inventory = Inventory::retained_in(&base.0, SCOPE, cache_key()).unwrap();
    assert_eq!(
        inventory.checkpoint_bytes().unwrap().unwrap(),
        b"new complete bytes"
    );
    assert_eq!(inventory.len().unwrap(), 2);
}

#[test]
fn another_actual_process_is_busy_until_the_sqlite_and_owner_handles_close() {
    let base = Base::new();
    let inventory = seeded(&base);
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", CHILD, "--nocapture"])
        .env("TENRAI_RETAINED_CACHE_CRASH_DIRECTORY", &base.0)
        .env("TENRAI_RETAINED_CACHE_CRASH_MODE", "busy")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    drop(inventory);
    let reopened = Inventory::retained_in(&base.0, SCOPE, cache_key()).unwrap();
    assert_eq!(reopened.len().unwrap(), 1);
}

#[test]
fn physical_sqlite_page_exhaustion_leaves_no_completed_snapshot_after_a_failed_mutation() {
    let base = Base::new();
    let inventory = seeded(&base);
    inventory.begin_checkpoint().unwrap();
    {
        let state = inventory.lock().unwrap();
        let pages: u64 = state
            .connection
            .query_row("PRAGMA page_count", [], |r| r.get(0))
            .unwrap();
        state
            .connection
            .query_row(&format!("PRAGMA max_page_count={pages}"), [], |r| {
                r.get::<_, u64>(0)
            })
            .unwrap();
    }
    let mut failed = false;
    for number in 2..=255 {
        if inventory.insert(&row(number)).is_err() {
            failed = true;
            break;
        }
    }
    assert!(failed, "the real SQLite page budget must stop writes");
    assert!(inventory.checkpoint_bytes().unwrap().is_none());
    drop(inventory);
    let reopened = Inventory::retained_in(&base.0, SCOPE, cache_key()).unwrap();
    assert!(reopened.checkpoint_bytes().unwrap().is_none());
}

#[test]
fn a_daemon_may_raise_the_page_cache_within_its_bounds_and_keeps_the_default_otherwise() {
    assert_eq!(page_cache_kib_from(None), RETAINED_PAGE_CACHE_KIB);
    assert_eq!(page_cache_kib_from(Some("1024")), 1024 * 1024);
    assert_eq!(page_cache_kib_from(Some(" 8192 ")), 8192 * 1024);
    for refused in ["255", "8193", "-1", "1 GiB", ""] {
        assert_eq!(
            page_cache_kib_from(Some(refused)),
            RETAINED_PAGE_CACHE_KIB,
            "{refused}"
        );
    }
}
