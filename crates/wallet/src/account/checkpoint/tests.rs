use super::*;
mod fill;
mod fixture;
mod http;
mod progress;
mod replace;
mod room;
mod row_hashes;
mod scale;
mod take_back;
use fixture::{Fixture, record};

#[tokio::test]
async fn completed_cache_reopens_all_rows_but_never_publishes_a_balance_before_reconciliation() {
    let f = Fixture::new();
    let mut first = f.fresh(0);
    assert!(!f.attach(&mut first).await);
    f.seed(&mut first).await;
    assert_eq!((first.total().unwrap(), first.outputs().unwrap()), (300, 2));
    drop(first);
    let mut reopened = f.fresh(0);
    assert!(f.attach(&mut reopened).await);
    assert_eq!(reopened.indexed_height, 5);
    assert_eq!(reopened.addresses().len(), 2);
    assert!(reopened.total().is_err());
    assert!(reopened.coin_source(BTreeSet::new()).is_err());
    assert_eq!(reopened.holdings.len().unwrap(), 2);
    assert!(reopened.synced.values().all(|head| *head == 5));
    reopened.begin_cache_update().await.unwrap();
    let address = reopened
        .at(&f.wallet, AddressBranch::Receive, 0)
        .unwrap()
        .address;
    let old = record(1, 100, 3).outpoint;
    assert!(
        reopened
            .apply(&tenrai_client_api::AddressChange {
                address: address.clone(),
                finalized_height: 6,
                received: vec![record(3, 50, 6)],
                spent: vec![old],
                balance: tenrai_client_api::AtomAmount::new(250),
                utxos: 2
            })
            .unwrap()
    );
    for address in reopened.addresses() {
        reopened.synced.insert(address, 6);
    }
    reopened.indexed_height = 6;
    reopened.finish_cache_update().await.unwrap();
    reopened.ready = true;
    assert_eq!(reopened.total().unwrap(), 250);
    assert!(
        reopened
            .holding(OutPoint {
                transaction_id: Hash384([1; 48]),
                output_index: 0
            })
            .unwrap()
            .is_none()
    );
    drop(reopened);
    let mut again = f.fresh(0);
    assert!(f.attach(&mut again).await);
    assert_eq!(again.indexed_height, 6);
    assert_eq!(again.totals.total(), 250);
    assert!(!again.ready);
}

#[tokio::test]
async fn uncommitted_mutations_and_an_error_retry_cannot_publish_partial_or_stale_balances() {
    let f = Fixture::new();
    let mut first = f.fresh(0);
    f.attach(&mut first).await;
    f.seed(&mut first).await;
    first.begin_cache_update().await.unwrap();
    let address = first
        .at(&f.wallet, AddressBranch::Receive, 0)
        .unwrap()
        .address;
    first.hold(&address, &record(3, 77, 5)).unwrap();
    assert!(!first.ready);
    drop(first);
    let mut reopened = f.fresh(0);
    assert!(
        f.attach(&mut reopened).await,
        "the prior sealed completed boundary survives an uncommitted chunk"
    );
    assert_eq!(reopened.holdings.len().unwrap(), 2);
    assert!(reopened.total().is_err());
    reopened.begin_cache_update().await.unwrap();
    reopened.hold(&address, &record(4, 88, 5)).unwrap();
    reopened.begin_cache_update().await.unwrap();
    assert_eq!(reopened.holdings.len().unwrap(), 2);
    assert_eq!(reopened.totals.outputs(), 2);
    assert!(reopened.synced.values().all(|height| *height == 5));
}

#[tokio::test]
async fn row_tampering_same_count_and_sealed_metadata_tampering_both_force_a_controlled_rebuild() {
    let f = Fixture::new();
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
    let mut bad = f.fresh(0);
    assert!(!f.attach(&mut bad).await);
    assert_eq!(bad.holdings.len().unwrap(), 0);
    f.seed(&mut bad).await;
    drop(bad);
    let db = rusqlite::Connection::open(f.database(0)).unwrap();
    let mut sealed: Vec<u8> = db
        .query_row("SELECT sealed FROM checkpoint", [], |r| r.get(0))
        .unwrap();
    *sealed.last_mut().unwrap() ^= 1;
    db.execute("UPDATE checkpoint SET sealed=?1", [sealed])
        .unwrap();
    drop(db);
    let mut bad = f.fresh(0);
    assert!(!f.attach(&mut bad).await);
    assert!(bad.total().is_err());
    assert_eq!(bad.holdings.len().unwrap(), 0);
}

#[tokio::test]
async fn authentic_foreign_scope_wrong_row_digest_count_and_partial_address_heads_never_restore() {
    let f = Fixture::new();
    for mutation in 0..8 {
        let mut first = f.fresh(0);
        f.attach(&mut first).await;
        f.seed(&mut first).await;
        drop(first);
        let mut metadata = f.metadata();
        match mutation {
            0 => metadata.scope.chain_id = Hash384([44; 48]).to_hex(),
            1 => metadata.scope.genesis_id = Hash384([45; 48]).to_hex(),
            2 => metadata.scope.account = 1,
            3 => metadata.scope.wallet_id = Hash384([46; 48]).to_hex(),
            4 => metadata.scope.vault_id = Hash384([47; 48]).to_hex(),
            5 => metadata.digest = Hash384([48; 48]).to_hex(),
            6 => metadata.count += 1,
            _ => metadata.addresses[0].head = Some(metadata.indexed_height - 1),
        }
        f.replace_metadata(&metadata);
        let mut reopened = f.fresh(0);
        assert!(!f.attach(&mut reopened).await, "mutation {mutation}");
        assert!(reopened.total().is_err());
        assert_eq!(reopened.holdings.len().unwrap(), 0);
    }
}

#[tokio::test]
async fn a_retained_cache_keeps_a_large_page_cache_that_a_reopen_restores() {
    let f = Fixture::new();
    let mut account = f.fresh(0);
    f.attach(&mut account).await;
    f.seed(&mut account).await;
    assert_eq!(
        account.holdings.page_cache_kib().unwrap(),
        inventory::checkpoint::RETAINED_PAGE_CACHE_KIB
    );
    drop(account);
    let mut reopened = f.fresh(0);
    assert!(f.attach(&mut reopened).await);
    assert_eq!(
        reopened.holdings.page_cache_kib().unwrap(),
        inventory::checkpoint::RETAINED_PAGE_CACHE_KIB
    );
    assert_eq!(reopened.holdings.len().unwrap(), 2);
}

#[tokio::test]
async fn separate_accounts_have_distinct_stable_namespaces_and_exclusive_lifetime_owners() {
    let f = Fixture::new();
    let mut first = f.fresh(0);
    f.attach(&mut first).await;
    f.seed(&mut first).await;
    let scope = f.scope(0).namespace().unwrap();
    let error = inventory::Inventory::retained_in(&f.directory, scope, Arc::new(f.key()))
        .err()
        .expect("one account has one physical cache owner");
    assert!(
        matches!(error,AccountError::InventoryIo(ref error)if error.kind()==std::io::ErrorKind::WouldBlock||cfg!(windows)&&matches!(error.raw_os_error(),Some(32|33)))
    );
    let mut second = f.fresh(1);
    assert!(!f.attach(&mut second).await);
    assert_ne!(f.database(0), f.database(1));
    assert_eq!(first.outputs().unwrap(), 2);
    assert_eq!(second.holdings.len().unwrap(), 0);
    drop(first);
    let mut reopened = f.fresh(0);
    assert!(f.attach(&mut reopened).await);
}

#[tokio::test]
async fn a_completed_cache_does_not_overrule_a_later_required_spend_floor() {
    let f = Fixture::new();
    let mut first = f.fresh(0);
    f.attach(&mut first).await;
    f.seed(&mut first).await;
    drop(first);
    let mut reopened = f.fresh(0);
    assert!(f.attach(&mut reopened).await);
    let authenticated_spend_floor = 9;
    assert!(reopened.indexed_height() < authenticated_spend_floor);
    assert!(reopened.total().is_err());
    // The session checks the authenticated floor again before planning.
    // Cache metadata cannot clear journal holds or change that floor.
    assert!(reopened.coin_source(BTreeSet::new()).is_err());
}
