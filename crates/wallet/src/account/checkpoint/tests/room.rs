//! Every write path keeps one transaction's journal inside its room, and a refused one is taken back whole.
use super::*;
use crate::address_outputs::{BaseProgress, ReadProgress};
use tenrai_client_api::{
    AddressChange, AtomAmount, Hash384Hex, OutPointDto, UtxoPageAnchor, UtxoRecord, UtxoSource,
};

fn numbered(index: u32, atoms: u128, height: u64) -> UtxoRecord {
    UtxoRecord {
        outpoint: OutPointDto {
            transaction_id: Hash384Hex::new(Hash384([0xa5; 48])),
            output_index: index,
        },
        amount: AtomAmount::new(atoms),
        source: UtxoSource::Regular,
        created_finalized_height: height,
    }
}

fn receive(f: &Fixture, account: &Account) -> String {
    account
        .at(&f.wallet, AddressBranch::Receive, 0)
        .unwrap()
        .address
}

fn journal_seen() -> u64 {
    inventory::JOURNAL_SEEN.with(std::cell::Cell::get)
}

fn row_streams() -> usize {
    inventory::ROW_STREAMS.with(std::cell::Cell::get)
}

/// Ends the chunk as `save_progress` does after its 64th page: the store is sealed and a fill may start.
async fn chunk(account: &mut Account) {
    account.persist_checkpoint(false).await.unwrap();
    account.holdings.begin_checkpoint().unwrap();
    let retained = account.checkpoint.as_mut().unwrap();
    retained.pages = 0;
    retained.updating = true;
}

/// One service page of a walk: its outputs, then the walk position.
async fn read_page(account: &mut Account, address: &str, first: u32, count: u32) {
    for index in first..first + count {
        account.hold(address, &numbered(index, 10, 5)).unwrap();
    }
    account
        .save_progress(
            address,
            Some(ReadProgress::Base(BaseProgress {
                last: Some(numbered(first + count - 1, 10, 5).outpoint),
                anchor: UtxoPageAnchor {
                    height: 5,
                    cut_id: Hash384([13; 48]).into(),
                    state_root: Hash384([14; 48]).into(),
                },
                watermark: 5,
                more: true,
            })),
            None,
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn reads_resets_and_live_changes_keep_each_journal_below_the_stop() {
    reads_resets_and_live_changes(false).await;
}

#[tokio::test]
async fn a_filling_read_reset_and_live_changes_keep_each_journal_below_the_stop() {
    reads_resets_and_live_changes(true).await;
}

async fn reads_resets_and_live_changes(fill: bool) {
    if fill {
        FILL_FROM_ROWS_FOR_TEST.with(|rows| rows.set(200));
    }
    let f = Fixture::new();
    let mut account = f.fresh(0);
    f.attach(&mut account).await;
    let address = receive(&f, &account);
    // Stand-ins for the 256 MiB limit, the 960 MiB stop and the 1 GiB room; a commit's bucket
    // flush rewrites at most every bucket row once, which this stop also leaves room for.
    let (limit, stop) = (64 << 10, 16 << 20);
    inventory::JOURNAL_FOR_TEST.with(|journal| journal.set(Some((limit, stop, 32 << 20))));
    inventory::JOURNAL_SEEN.with(|seen| seen.set(0));
    account.begin_cache_update().await.unwrap();
    for page in 0..24 {
        read_page(&mut account, &address, page * 512, 512).await;
        // New pages need no journal, so in a fresh cache only a full chunk commits.
        if fill && page == 0 {
            chunk(&mut account).await;
        }
    }
    assert_eq!(account.holdings.len().unwrap(), 24 * 512);
    assert_eq!(
        account.holdings.filling().unwrap(),
        fill,
        "the read went on as a fill exactly when one was allowed"
    );
    account.reset_address(&address).await.unwrap();
    assert_eq!(account.holdings.len().unwrap(), 0);
    account.synced.insert(address.clone(), 5);
    for height in 6..30u64 {
        let first = u32::try_from(height).unwrap() * 256;
        let change = AddressChange {
            address: address.clone(),
            finalized_height: height,
            received: (first..first + 256)
                .map(|index| numbered(index, 10, height))
                .collect(),
            spent: Vec::new(),
            balance: AtomAmount::new(u128::from(height - 5) * 2560),
            utxos: (height - 5) * 256,
        };
        assert!(account.apply(&change).unwrap());
        account
            .save_progress(&address, None, Some(height))
            .await
            .unwrap();
    }
    let seen = journal_seen();
    inventory::JOURNAL_FOR_TEST.with(|journal| journal.set(None));
    assert!(
        seen > limit,
        "the work wrote journals past the limit: {seen}"
    );
    assert!(
        seen < stop,
        "the largest journal {seen} stayed below the stop"
    );
    for name in account.addresses() {
        account.synced.insert(name, 29);
    }
    account.indexed_height = 29;
    account.finish_cache_update().await.unwrap();
    drop(account);
    let mut reopened = f.fresh(0);
    assert!(f.attach(&mut reopened).await);
    assert!(!reopened.holdings.filling().unwrap());
    assert_eq!(reopened.totals.outputs(), 24 * 256);
    assert_eq!(reopened.totals.total(), 24 * 2560);
}

#[tokio::test]
async fn a_fill_whose_journal_reaches_the_stop_is_refused_and_returns_to_its_last_seal() {
    FILL_FROM_ROWS_FOR_TEST.with(|rows| rows.set(200));
    let f = Fixture::new();
    let mut account = f.fresh(0);
    f.attach(&mut account).await;
    let address = receive(&f, &account);
    inventory::JOURNAL_FOR_TEST.with(|journal| journal.set(Some((64 << 10, 16 << 20, 32 << 20))));
    account.begin_cache_update().await.unwrap();
    for page in 0..8 {
        read_page(&mut account, &address, page * 512, 512).await;
        if page == 0 {
            chunk(&mut account).await;
        }
    }
    assert!(account.holdings.filling().unwrap());
    // Every row stands in a committed page, whose deletion the journal has to hold.
    chunk(&mut account).await;
    // No early commit, and a stop far below the journal that deleting every row writes.
    inventory::JOURNAL_FOR_TEST.with(|journal| journal.set(Some((1 << 30, 256 << 10, 1 << 30))));
    let refused = account.reset_address(&address).await;
    inventory::JOURNAL_FOR_TEST.with(|journal| journal.set(None));
    let refused = refused.expect_err("the stop refused a write");
    assert!(refused.out_of_room(), "{refused}");
    account.begin_cache_update().await.unwrap();
    let rows = account.holdings.len().unwrap();
    assert!(rows > 0);
    assert_eq!(account.totals.outputs(), rows);
    drop(account);
    let mut reopened = f.fresh(0);
    assert!(f.attach(&mut reopened).await);
    assert_eq!(reopened.holdings.len().unwrap(), rows);
}

#[tokio::test]
async fn a_transaction_whose_journal_reaches_the_stop_is_refused_and_taken_back_whole() {
    let f = Fixture::new();
    let mut account = f.fresh(0);
    f.attach(&mut account).await;
    let address = receive(&f, &account);
    account.begin_cache_update().await.unwrap();
    for index in 0..8192 {
        account.hold(&address, &numbered(index, 10, 4)).unwrap();
    }
    for name in account.addresses() {
        account.synced.insert(name, 5);
    }
    account.indexed_height = 5;
    account.last_receive = Some(0);
    account.active.insert(address.clone());
    account.finish_cache_update().await.unwrap();
    // No early commit, and a stop far below the journal that deleting every row writes.
    inventory::JOURNAL_FOR_TEST.with(|journal| journal.set(Some((1 << 30, 256 << 10, 1 << 30))));
    account.begin_cache_update().await.unwrap();
    let refused = account.reset_address(&address).await;
    inventory::JOURNAL_FOR_TEST.with(|journal| journal.set(None));
    let refused = refused.expect_err("the stop refused a write");
    assert!(refused.out_of_room(), "{refused}");
    let streams = row_streams();
    account.begin_cache_update().await.unwrap();
    assert_eq!(
        row_streams(),
        streams,
        "taken back without reading every row"
    );
    assert_eq!(
        (account.totals.total(), account.totals.outputs()),
        (81_920, 8192)
    );
    assert_eq!(account.holdings.len().unwrap(), 8192);
    assert!(account.read_progress(&address).is_none());
    drop(account);
    let mut reopened = f.fresh(0);
    assert!(f.attach(&mut reopened).await);
    assert_eq!(reopened.totals.total(), 81_920);
}
