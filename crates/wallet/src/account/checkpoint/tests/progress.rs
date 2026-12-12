//! Source regressions use the real SQLite journal, sealed metadata and production sink hooks.
use super::*;
use crate::account::coins::AddressSink;
use crate::address_outputs::{
    AddressOutputsError, BaseProgress, EventPosition, OutputSource, ReadProgress, TailProgress,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use tenrai_client_api::{
    AddressEvent, AddressEventKind, AddressHistoryPage, ApiVersion, AtomAmount, Network,
    UtxoCursor, UtxoPage, UtxoPageAnchor, UtxoSource,
};
fn anchor(height: u64) -> UtxoPageAnchor {
    UtxoPageAnchor {
        height,
        cut_id: Hash384([13; 48]).into(),
        state_root: Hash384([14; 48]).into(),
    }
}
fn receive(f: &Fixture, account: &Account) -> String {
    account
        .at(&f.wallet, AddressBranch::Receive, 0)
        .unwrap()
        .address
}
async fn checkpoint_base(account: &mut Account, address: &str, marker: u8) {
    account.hold(address, &record(marker, 10, 5)).unwrap();
    account
        .save_progress(
            address,
            Some(ReadProgress::Base(BaseProgress {
                last: Some(record(marker, 10, 5).outpoint),
                anchor: anchor(5),
                watermark: 5,
                more: true,
            })),
            None,
        )
        .await
        .unwrap();
}
struct Suffix {
    first: u8,
    last: u8,
    anchor: u64,
    base: AtomicUsize,
    events: AtomicUsize,
}
impl OutputSource for Suffix {
    async fn page(
        &self,
        _: &str,
        _: Option<&str>,
        _: u16,
    ) -> Result<UtxoPage, crate::ServiceError> {
        panic!("no old snapshot-cursor walk")
    }
    async fn events(
        &self,
        _: &str,
        _: Option<&str>,
        _: u16,
    ) -> Result<AddressHistoryPage, crate::ServiceError> {
        panic!("no unbounded history query")
    }
    async fn moving_page(
        &self,
        address: &str,
        after: Option<&str>,
        limit: u16,
    ) -> Result<UtxoPage, crate::ServiceError> {
        self.base.fetch_add(1, Ordering::SeqCst);
        assert_eq!(limit, 512);
        let expected = record(self.first - 1, 10, 5).outpoint;
        assert_eq!(
            after,
            Some(
                format!(
                    "{}{:08x}",
                    expected.transaction_id.to_hex(),
                    expected.output_index
                )
                .as_str()
            )
        );
        Ok(UtxoPage {
            api_version: ApiVersion::V1,
            network: Network::Mainnet,
            address: address.to_owned(),
            anchor: anchor(self.anchor),
            utxos: (self.first..=self.last).map(|i| record(i, 10, 5)).collect(),
            next_cursor: None,
        })
    }
    async fn events_range(
        &self,
        address: &str,
        after: u64,
        target: u64,
        cursor: Option<&str>,
        limit: u16,
    ) -> Result<AddressHistoryPage, crate::ServiceError> {
        self.events.fetch_add(1, Ordering::SeqCst);
        assert_eq!(limit, 256);
        assert!(target >= after);
        assert!(cursor.is_none());
        Ok(AddressHistoryPage {
            api_version: ApiVersion::V1,
            address: address.to_owned(),
            indexed_height: target,
            history_from: 0,
            events: Vec::new(),
            next_cursor: None,
        })
    }
}
#[tokio::test]
async fn a_crash_rolls_back_only_the_last_chunk_and_resumes_after_the_sealed_outpoint() {
    let f = Fixture::new();
    let mut first = f.fresh(0);
    f.attach(&mut first).await;
    first.begin_cache_update().await.unwrap();
    let address = receive(&f, &first);
    for marker in 1..=70 {
        checkpoint_base(&mut first, &address, marker).await;
    }
    assert_eq!(first.holdings.len().unwrap(), 70);
    drop(first);
    let mut resumed = f.fresh(0);
    assert!(f.attach(&mut resumed).await);
    assert_eq!(resumed.holdings.len().unwrap(), 64);
    assert!(resumed.total().is_err());
    let ReadProgress::Base(base) = resumed.read_progress(&address).unwrap() else {
        panic!("base position")
    };
    assert_eq!(base.last, Some(record(64, 10, 5).outpoint));
    resumed.begin_cache_update().await.unwrap();
    let source = Suffix {
        first: 65,
        last: 70,
        anchor: 5,
        base: AtomicUsize::new(0),
        events: AtomicUsize::new(0),
    };
    let lock = resumed.owned[&address].lock;
    let mut sink = AddressSink {
        account: &mut resumed,
        address: &address,
    };
    let mut budget = 1000;
    assert_eq!(
        crate::address_outputs::read_into(
            &source,
            &address,
            lock,
            Network::Mainnet,
            &mut sink,
            &mut budget
        )
        .await
        .unwrap(),
        5
    );
    assert_eq!(source.base.load(Ordering::SeqCst), 1);
    assert_eq!(source.events.load(Ordering::SeqCst), 0);
    assert_eq!(resumed.holdings.len().unwrap(), 70);
    assert!(resumed.total().is_err());
    assert!(resumed.read_progress(&address).is_none());
    for name in resumed.addresses() {
        resumed.synced.insert(name, 5);
    }
    resumed.finish_cache_update().await.unwrap();
    resumed.ready = true;
    assert_eq!(resumed.total().unwrap(), 700);
    drop(resumed);
    let mut final_cache = f.fresh(0);
    assert!(f.attach(&mut final_cache).await);
    assert_eq!(final_cache.totals.total(), 700);
    assert!(!final_cache.ready);
}
#[tokio::test]
async fn a_stopped_walk_or_reset_keeps_the_last_chunk_for_the_next_open() {
    let f = Fixture::new();
    let mut first = f.fresh(0);
    f.attach(&mut first).await;
    first.begin_cache_update().await.unwrap();
    let address = receive(&f, &first);
    for marker in 1..=70 {
        checkpoint_base(&mut first, &address, marker).await;
    }
    let source = Suffix {
        first: 71,
        last: 80,
        anchor: 5,
        base: AtomicUsize::new(0),
        events: AtomicUsize::new(0),
    };
    let lock = first.owned[&address].lock;
    crate::stop::STOP_FOR_TEST.with(|stop| stop.set(true));
    let walked = {
        let mut sink = AddressSink {
            account: &mut first,
            address: &address,
        };
        let mut budget = 1000;
        crate::address_outputs::read_into(
            &source,
            &address,
            lock,
            Network::Mainnet,
            &mut sink,
            &mut budget,
        )
        .await
    };
    let reset = first.reset_address(&address).await;
    crate::stop::STOP_FOR_TEST.with(|stop| stop.set(false));
    assert!(
        matches!(walked, Err(AddressOutputsError::Stopped)),
        "{walked:?}"
    );
    assert_eq!(
        source.base.load(Ordering::SeqCst),
        0,
        "no page after the stop"
    );
    let reset = reset.expect_err("the stop ended the reset");
    assert!(
        matches!(
            &reset,
            AccountError::Inventory(rusqlite::Error::SqliteFailure(error, _))
                if error.code == rusqlite::ErrorCode::OperationInterrupted
        ),
        "{reset}"
    );
    assert!(!invalid_cache(&reset), "a stop never condemns the cache");
    assert!(!invalid_cache(&AddressOutputsError::Stopped.into()));
    assert_eq!(
        first.holdings.len().unwrap(),
        70,
        "the reset deleted nothing"
    );
    drop(first);
    let mut resumed = f.fresh(0);
    assert!(f.attach(&mut resumed).await);
    assert_eq!(resumed.replaced_because(), None);
    assert_eq!(resumed.holdings.len().unwrap(), 64);
    let ReadProgress::Base(base) = resumed.read_progress(&address).unwrap() else {
        panic!("base position")
    };
    assert_eq!(base.last, Some(record(64, 10, 5).outpoint));
}
#[tokio::test]
async fn a_stop_ends_a_seal_and_a_cache_check_without_condemning_the_cache() {
    let f = Fixture::new();
    let mut account = f.fresh(0);
    f.attach(&mut account).await;
    account.begin_cache_update().await.unwrap();
    let address = receive(&f, &account);
    for marker in 1..=10 {
        account.hold(&address, &record(marker, 10, 5)).unwrap();
    }
    for name in account.addresses() {
        account.synced.insert(name, 5);
    }
    account.indexed_height = 5;
    account.finish_cache_update().await.unwrap();
    account.ready = true;
    account.begin_cache_update().await.unwrap();
    account.hold(&address, &record(11, 10, 6)).unwrap();
    crate::stop::STOP_FOR_TEST.with(|stop| stop.set(true));
    let sealed = account.holdings.flush_hash_index().await;
    let rebuilt = account.holdings.rebuild_hash_index().await;
    let checked = account.holdings.verify_hash_rows(|_| Ok(())).await;
    crate::stop::STOP_FOR_TEST.with(|stop| stop.set(false));
    for stopped in [sealed.map(|_| ()), rebuilt.map(|_| ()), checked.map(|_| ())] {
        let stopped = stopped.expect_err("the stop ended the pass");
        assert!(
            matches!(
                &stopped,
                AccountError::Inventory(rusqlite::Error::SqliteFailure(error, _))
                    if error.code == rusqlite::ErrorCode::OperationInterrupted
            ),
            "{stopped}"
        );
        assert!(!invalid_cache(&stopped), "a stop never condemns the cache");
    }
    drop(account);
    let mut resumed = f.fresh(0);
    assert!(f.attach(&mut resumed).await, "the last seal still verifies");
    assert_eq!(resumed.replaced_because(), None);
    assert_eq!(resumed.holdings.len().unwrap(), 10);
}
#[tokio::test]
async fn a_chunk_commits_early_once_its_rollback_journal_passes_the_limit() {
    let f = Fixture::new();
    let mut account = f.fresh(0);
    f.attach(&mut account).await;
    account.begin_cache_update().await.unwrap();
    let address = receive(&f, &account);
    checkpoint_base(&mut account, &address, 1).await;
    assert!(account.holdings.saved_checkpoint_bytes().unwrap().is_none());
    assert_eq!(account.checkpoint.as_ref().unwrap().pages, 1);
    assert!(account.holdings.journal_bytes().unwrap() > 0);
    inventory::JOURNAL_FOR_TEST.with(|journal| journal.set(Some((1, 1 << 30, 1 << 30))));
    checkpoint_base(&mut account, &address, 2).await;
    inventory::JOURNAL_FOR_TEST.with(|journal| journal.set(None));
    assert!(account.holdings.saved_checkpoint_bytes().unwrap().is_some());
    assert_eq!(account.checkpoint.as_ref().unwrap().pages, 0);
    checkpoint_base(&mut account, &address, 3).await;
    drop(account);
    let mut resumed = f.fresh(0);
    assert!(f.attach(&mut resumed).await);
    assert_eq!(resumed.holdings.len().unwrap(), 2);
    let ReadProgress::Base(base) = resumed.read_progress(&address).unwrap() else {
        panic!("base position")
    };
    assert_eq!(base.last, Some(record(2, 10, 5).outpoint));
}
#[tokio::test]
async fn mixed_base_history_and_reset_work_share_the_same_sixty_four_page_limit() {
    let f = Fixture::new();
    let mut account = f.fresh(0);
    f.attach(&mut account).await;
    account.begin_cache_update().await.unwrap();
    let address = receive(&f, &account);
    for marker in 1..=32 {
        checkpoint_base(&mut account, &address, marker).await;
    }
    for _ in 0..31 {
        account.cache_tick().await.unwrap();
    }
    assert!(account.holdings.saved_checkpoint_bytes().unwrap().is_none());
    account
        .save_progress(
            &address,
            Some(ReadProgress::Tail(TailProgress {
                after: 5,
                target: 6,
                cursor: Some(UtxoCursor::new("next".to_owned()).unwrap()),
                previous: Some(EventPosition {
                    height: 6,
                    spent: false,
                    outpoint: record(32, 10, 5).outpoint,
                }),
                base: Some(BaseProgress {
                    last: Some(record(32, 10, 5).outpoint),
                    anchor: anchor(5),
                    watermark: 5,
                    more: true,
                }),
                expected: None,
                more: true,
            })),
            None,
        )
        .await
        .unwrap();
    assert!(account.holdings.saved_checkpoint_bytes().unwrap().is_some());
    assert!(account.holdings.checkpoint_bytes().unwrap().is_none());
    assert_eq!(account.checkpoint.as_ref().unwrap().pages, 0);
    drop(account);
    let mut resumed = f.fresh(0);
    assert!(f.attach(&mut resumed).await);
    assert_eq!(resumed.holdings.len().unwrap(), 32);
    assert!(matches!(
        resumed.read_progress(&address),
        Some(ReadProgress::Tail(_))
    ));
    assert!(resumed.total().is_err());
}
struct TailSource {
    calls: AtomicUsize,
}
impl OutputSource for TailSource {
    async fn page(
        &self,
        _: &str,
        _: Option<&str>,
        _: u16,
    ) -> Result<UtxoPage, crate::ServiceError> {
        panic!("tail only")
    }
    async fn moving_page(
        &self,
        _: &str,
        _: Option<&str>,
        _: u16,
    ) -> Result<UtxoPage, crate::ServiceError> {
        panic!("tail only")
    }
    async fn events(
        &self,
        _: &str,
        _: Option<&str>,
        _: u16,
    ) -> Result<AddressHistoryPage, crate::ServiceError> {
        panic!("finite tail only")
    }
    async fn events_range(
        &self,
        address: &str,
        after: u64,
        target: u64,
        cursor: Option<&str>,
        _: u16,
    ) -> Result<AddressHistoryPage, crate::ServiceError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        assert_eq!((after, target, cursor), (5, 6, Some("after-first-page")));
        let point = record(2, 200, 4).outpoint;
        Ok(AddressHistoryPage {
            api_version: ApiVersion::V1,
            address: address.to_owned(),
            indexed_height: 6,
            history_from: 0,
            events: vec![AddressEvent {
                finalized_height: 6,
                kind: AddressEventKind::Spent,
                outpoint: point,
                amount: AtomAmount::new(200),
                source: UtxoSource::Regular,
                transaction_id: Some(Hash384([99; 48]).into()),
            }],
            next_cursor: None,
        })
    }
}
#[tokio::test]
async fn interrupted_finite_history_resumes_its_cursor_and_order_without_replaying_a_first_page() {
    let f = Fixture::new();
    let mut account = f.fresh(0);
    f.attach(&mut account).await;
    f.seed(&mut account).await;
    account.begin_cache_update().await.unwrap();
    let address = receive(&f, &account);
    let phase = ReadProgress::Tail(TailProgress {
        after: 5,
        target: 6,
        cursor: Some(UtxoCursor::new("after-first-page".to_owned()).unwrap()),
        previous: Some(EventPosition {
            height: 6,
            spent: true,
            outpoint: record(1, 100, 3).outpoint,
        }),
        base: None,
        expected: None,
        more: true,
    });
    let point = record(1, 100, 3).outpoint;
    account.release(&address, &point).unwrap();
    for _ in 0..64 {
        account
            .save_progress(&address, Some(phase.clone()), None)
            .await
            .unwrap();
    }
    drop(account);
    let mut resumed = f.fresh(0);
    assert!(f.attach(&mut resumed).await);
    resumed.begin_cache_update().await.unwrap();
    let source = TailSource {
        calls: AtomicUsize::new(0),
    };
    let mut sink = AddressSink {
        account: &mut resumed,
        address: &address,
    };
    let mut budget = 3;
    crate::address_outputs::advance_into(&source, &address, 5, 6, &mut sink, &mut budget)
        .await
        .unwrap();
    assert_eq!(source.calls.load(Ordering::SeqCst), 1);
    assert_eq!(resumed.holdings.len().unwrap(), 0);
    assert_eq!(resumed.synced[&address], 6);
    assert!(resumed.read_progress(&address).is_none());
    assert!(resumed.total().is_err());
}
#[tokio::test]
async fn a_prefix_advanced_by_other_addresses_rejects_an_older_base_page_before_applying_it() {
    let f = Fixture::new();
    let mut account = f.fresh(0);
    f.attach(&mut account).await;
    account.begin_cache_update().await.unwrap();
    let address = receive(&f, &account);
    checkpoint_base(&mut account, &address, 1).await;
    let mut phase = account.read_progress(&address).unwrap();
    if let ReadProgress::Base(base) = &mut phase {
        base.watermark = 8;
    }
    account
        .save_progress(&address, Some(phase), None)
        .await
        .unwrap();
    let source = Suffix {
        first: 2,
        last: 3,
        anchor: 7,
        base: AtomicUsize::new(0),
        events: AtomicUsize::new(0),
    };
    let lock = account.owned[&address].lock;
    let mut sink = AddressSink {
        account: &mut account,
        address: &address,
    };
    let mut budget = 5;
    assert!(matches!(
        crate::address_outputs::read_into(
            &source,
            &address,
            lock,
            Network::Mainnet,
            &mut sink,
            &mut budget
        )
        .await,
        Err(crate::address_outputs::AddressOutputsError::Backwards)
    ));
    assert_eq!(account.holdings.len().unwrap(), 1);
}

fn numbered(number: u32) -> tenrai_client_api::UtxoRecord {
    let mut id = [37; 48];
    id[..4].copy_from_slice(&number.to_be_bytes());
    tenrai_client_api::UtxoRecord {
        outpoint: tenrai_client_api::OutPointDto {
            transaction_id: Hash384(id).into(),
            output_index: 0,
        },
        amount: AtomAmount::new(1),
        created_finalized_height: 5,
        source: UtxoSource::WorkReward,
    }
}
#[tokio::test]
async fn large_address_reset_commits_bounded_progress_and_resumes_only_its_remaining_rows() {
    let f = Fixture::new();
    let mut account = f.fresh(0);
    f.attach(&mut account).await;
    account.begin_cache_update().await.unwrap();
    let address = receive(&f, &account);
    for index in 1..=20_000 {
        account.hold(&address, &numbered(index)).unwrap();
    }
    for name in account.addresses() {
        account.synced.insert(name, 5);
    }
    account.indexed_height = 5;
    account.finish_cache_update().await.unwrap();
    account.ready = true;
    account.begin_cache_update().await.unwrap();
    account.reset_address(&address).await.unwrap();
    assert_eq!(account.holdings.len().unwrap(), 0);
    assert!(account.total().is_err());
    drop(account);
    let mut resumed = f.fresh(0);
    assert!(f.attach(&mut resumed).await);
    assert_eq!(
        resumed.holdings.len().unwrap(),
        20_000 - 64 * inventory::PAGE as u64
    );
    let Some(ReadProgress::Reset { after: Some(point) }) = resumed.read_progress(&address) else {
        panic!("durable reset position")
    };
    assert_eq!(point, numbered(64 * inventory::PAGE as u32).outpoint);
    resumed.begin_cache_update().await.unwrap();
    resumed.reset_address(&address).await.unwrap();
    assert_eq!(resumed.holdings.len().unwrap(), 0);
    assert!(resumed.total().is_err());
}
#[tokio::test]
async fn authentic_but_inconsistent_partial_progress_or_changed_rows_cannot_restore() {
    let f = Fixture::new();
    for mutation in 0..3 {
        let mut account = f.fresh(0);
        f.attach(&mut account).await;
        account.begin_cache_update().await.unwrap();
        let address = receive(&f, &account);
        for marker in 1..=64 {
            checkpoint_base(&mut account, &address, marker).await;
        }
        drop(account);
        if mutation == 2 {
            let db = rusqlite::Connection::open(f.database(0)).unwrap();
            db.execute(
                "UPDATE holdings SET amount=?1 WHERE point=(SELECT point FROM holdings LIMIT 1)",
                [99u128.to_be_bytes().as_slice()],
            )
            .unwrap();
        } else {
            let mut metadata = f.metadata();
            if mutation == 0 {
                metadata.complete = true;
            } else {
                metadata.phases.insert(
                    "foreign-address".to_owned(),
                    ReadProgress::Reset { after: None },
                );
            }
            f.replace_metadata(&metadata);
        }
        let mut rejected = f.fresh(0);
        assert!(!f.attach(&mut rejected).await, "mutation {mutation}");
        assert_eq!(rejected.holdings.len().unwrap(), 0);
        assert!(rejected.total().is_err());
    }
}

#[tokio::test]
async fn a_finished_base_maintained_to_a_newer_watermark_completes_without_refetching_its_rows() {
    let f = Fixture::new();
    let mut account = f.fresh(0);
    f.attach(&mut account).await;
    account.begin_cache_update().await.unwrap();
    let address = receive(&f, &account);
    account.hold(&address, &record(1, 10, 5)).unwrap();
    account
        .save_progress(
            &address,
            Some(ReadProgress::Base(BaseProgress {
                last: Some(record(1, 10, 5).outpoint),
                anchor: anchor(5),
                watermark: 8,
                more: false,
            })),
            None,
        )
        .await
        .unwrap();
    let source = Suffix {
        first: 2,
        last: 3,
        anchor: 7,
        base: AtomicUsize::new(0),
        events: AtomicUsize::new(0),
    };
    let lock = account.owned[&address].lock;
    let mut sink = AddressSink {
        account: &mut account,
        address: &address,
    };
    let mut budget = 1;
    assert_eq!(
        crate::address_outputs::read_into(
            &source,
            &address,
            lock,
            Network::Mainnet,
            &mut sink,
            &mut budget
        )
        .await
        .unwrap(),
        8
    );
    assert_eq!(source.base.load(Ordering::SeqCst), 0);
    assert_eq!(source.events.load(Ordering::SeqCst), 0);
    assert_eq!(account.synced[&address], 8);
    assert!(account.total().is_err());
}

#[tokio::test]
async fn duplicate_older_changes_cannot_regress_a_completed_address_head() {
    let f = Fixture::new();
    let mut account = f.fresh(0);
    f.attach(&mut account).await;
    f.seed(&mut account).await;
    account.begin_cache_update().await.unwrap();
    let address = receive(&f, &account);
    account
        .save_progress(&address, None, Some(8))
        .await
        .unwrap();
    account
        .save_progress(&address, None, Some(6))
        .await
        .unwrap();
    assert_eq!(account.synced[&address], 8);
    assert_eq!(account.indexed_height, 8);
    assert_eq!(account.totals.total(), 300);
    assert!(account.total().is_err());
}
