//! A failed update rolls the store back to the last commit of this process; the account takes that
//! commit back only while the sealed checkpoint and the stored root still describe it.
use super::*;

fn row_streams() -> usize {
    inventory::ROW_STREAMS.with(std::cell::Cell::get)
}

fn old_outpoint() -> OutPoint {
    OutPoint {
        transaction_id: Hash384([1; 48]),
        output_index: 0,
    }
}

async fn seeded(f: &Fixture) -> (Account, String) {
    let mut account = f.fresh(0);
    f.attach(&mut account).await;
    f.seed(&mut account).await;
    let address = account
        .at(&f.wallet, AddressBranch::Receive, 0)
        .unwrap()
        .address;
    (account, address)
}

fn received_and_spent(address: &str) -> tenrai_client_api::AddressChange {
    tenrai_client_api::AddressChange {
        address: address.to_owned(),
        finalized_height: 6,
        received: vec![record(3, 50, 6)],
        spent: vec![record(1, 100, 3).outpoint],
        balance: tenrai_client_api::AtomAmount::new(250),
        utxos: 2,
    }
}

#[tokio::test]
async fn an_update_that_failed_after_writing_takes_the_last_commit_back_without_reading_every_row()
{
    let f = Fixture::new();
    let (mut account, address) = seeded(&f).await;
    account.begin_cache_update().await.unwrap();
    assert!(account.apply(&received_and_spent(&address)).unwrap());
    assert_eq!(account.totals.total(), 250);
    let streams = row_streams();
    account.begin_cache_update().await.unwrap();
    assert_eq!(row_streams(), streams);
    assert_eq!((account.totals.total(), account.totals.outputs()), (300, 2));
    assert_eq!(account.holdings.len().unwrap(), 2);
    assert!(account.holdings.get(old_outpoint()).unwrap().is_some());
    assert_eq!(account.indexed_height, 5);
    // The update applied again on top of the taken-back state commits it like the first time.
    assert!(account.apply(&received_and_spent(&address)).unwrap());
    for address in account.addresses() {
        account.synced.insert(address, 6);
    }
    account.indexed_height = 6;
    account.finish_cache_update().await.unwrap();
    assert_eq!(account.totals.total(), 250);
    drop(account);
    let mut reopened = f.fresh(0);
    assert!(f.attach(&mut reopened).await);
    assert_eq!((reopened.totals.total(), reopened.indexed_height), (250, 6));
}

#[tokio::test]
async fn a_state_the_store_does_not_describe_falls_back_to_reading_every_row() {
    let f = Fixture::new();
    let (mut account, address) = seeded(&f).await;
    account.begin_cache_update().await.unwrap();
    assert!(account.apply(&received_and_spent(&address)).unwrap());
    // A taken-back state that disagrees with the sealed checkpoint must not be trusted.
    account
        .checkpoint
        .as_mut()
        .unwrap()
        .committed
        .as_mut()
        .unwrap()
        .synced
        .insert(address.clone(), 4);
    let streams = row_streams();
    account.begin_cache_update().await.unwrap();
    assert_eq!(row_streams(), streams + 1);
    assert_eq!((account.totals.total(), account.totals.outputs()), (300, 2));
    assert_eq!(account.synced.get(&address).copied(), Some(5));
    assert!(account.holdings.get(old_outpoint()).unwrap().is_some());
}

#[tokio::test]
async fn a_failed_update_after_a_chunk_commit_takes_back_that_chunk() {
    let f = Fixture::new();
    let (mut account, address) = seeded(&f).await;
    account.begin_cache_update().await.unwrap();
    assert!(account.apply(&received_and_spent(&address)).unwrap());
    account
        .save_progress(&address, None, Some(6))
        .await
        .unwrap();
    // Enough progress for a chunk commit: the store keeps the change, the account its state.
    for _ in 0..64 {
        account.cache_tick().await.unwrap();
    }
    let committed = (account.totals.total(), account.totals.outputs());
    assert_eq!(committed, (250, 2));
    let streams = row_streams();
    account.begin_cache_update().await.unwrap();
    assert_eq!(row_streams(), streams);
    assert_eq!(
        (account.totals.total(), account.totals.outputs()),
        committed
    );
    assert!(account.holdings.get(old_outpoint()).unwrap().is_none());
    assert_eq!(account.synced.get(&address).copied(), Some(6));
}
