use super::*;
use crate::address_outputs::OutputSource;
use tenrai_client_api::{AddressHistoryPage, ApiVersion, UtxoPage};
struct History {
    first: String,
    rows: Vec<AddressEvent>,
    floor: u64,
}
impl OutputSource for History {
    async fn page(&self, _: &str, _: Option<&str>, _: u16) -> Result<UtxoPage, ServiceError> {
        Err(ServiceError::Document(
            "cohort completion must use tail history, not restart the full walk".into(),
        ))
    }
    async fn moving_page(
        &self,
        _: &str,
        _: Option<&str>,
        _: u16,
    ) -> Result<tenrai_client_api::UtxoPage, crate::ServiceError> {
        unreachable!()
    }
    async fn events_range(
        &self,
        address: &str,
        after: u64,
        target: u64,
        _: Option<&str>,
        _: u16,
    ) -> Result<AddressHistoryPage, crate::ServiceError> {
        let mut page = self.events(address, None, 256).await?;
        page.events
            .retain(|event| event.finalized_height > after && event.finalized_height <= target);
        page.events.sort_by_key(|event| {
            (
                event.finalized_height,
                event.kind == AddressEventKind::Spent,
                event.outpoint,
            )
        });
        Ok(page)
    }
    async fn events(
        &self,
        address: &str,
        _: Option<&str>,
        _: u16,
    ) -> Result<AddressHistoryPage, ServiceError> {
        assert_eq!(address, self.first);
        Ok(AddressHistoryPage {
            api_version: ApiVersion::V1,
            address: address.into(),
            indexed_height: 12,
            history_from: self.floor,
            events: self.rows.clone(),
            next_cursor: None,
        })
    }
}
#[tokio::test]
async fn cross_address_transfer_during_base_reads_has_one_exact_common_head() {
    let (wallet, mut account) = blank("common-snapshot");
    let first = account
        .derive(&wallet, AddressBranch::Receive, 0)
        .unwrap()
        .address;
    let second = account
        .derive(&wallet, AddressBranch::Receive, 1)
        .unwrap()
        .address;
    account.hold(&first, &record(1, 100, 9)).unwrap();
    account.hold(&second, &record(2, 100, 11)).unwrap();
    account.synced.insert(first.clone(), 10);
    account.synced.insert(second.clone(), 11);
    account.ready = false;
    let make = |kind, marker, height, amount| AddressEvent {
        finalized_height: height,
        kind,
        outpoint: record(marker, amount, height).outpoint,
        amount: AtomAmount::new(amount),
        source: UtxoSource::WorkReward,
        transaction_id: None,
    };
    let history = History {
        first: first.clone(),
        floor: 0,
        rows: vec![
            make(AddressEventKind::Received, 4, 12, 900),
            make(AddressEventKind::Spent, 1, 11, 100),
            make(AddressEventKind::Received, 3, 11, 50),
            make(AddressEventKind::Spent, 3, 11, 50),
        ],
    };
    account.finish_snapshot(&history).await.unwrap();
    assert!(
        !account.ready,
        "the caller publishes only after all remaining durable work succeeds"
    );
    assert!(account.synced.values().all(|height| *height == 11));
    assert_eq!(account.indexed_height, 11);
    account.ready = true;
    assert_eq!(account.total().unwrap(), 100);
    assert_eq!(account.outputs().unwrap(), 1);
    assert!(
        account
            .holding(OutPoint {
                transaction_id: hash(1),
                output_index: 0
            })
            .unwrap()
            .is_none()
    );
    assert_eq!(account.address_total(&first), (0, 0));
    assert_eq!(account.address_total(&second), (100, 1));
}
#[tokio::test]
async fn a_common_snapshot_gap_remains_incomplete_instead_of_counting_both_transfer_sides() {
    let (wallet, mut account) = blank("common-snapshot-gap");
    let first = account
        .derive(&wallet, AddressBranch::Receive, 0)
        .unwrap()
        .address;
    let second = account
        .derive(&wallet, AddressBranch::Receive, 1)
        .unwrap()
        .address;
    account.hold(&first, &record(1, 100, 9)).unwrap();
    account.hold(&second, &record(2, 100, 11)).unwrap();
    account.synced.insert(first.clone(), 10);
    account.synced.insert(second, 11);
    account.ready = false;
    assert!(
        account
            .finish_snapshot(&History {
                first,
                rows: Vec::new(),
                floor: 12
            })
            .await
            .is_err()
    );
    assert!(matches!(
        account.total(),
        Err(AccountError::InventoryIncomplete)
    ));
}

#[tokio::test]
async fn completed_zero_addresses_advance_while_a_different_base_walk_is_incomplete() {
    struct Tail {
        address: String,
        row: AddressEvent,
        calls: std::sync::atomic::AtomicUsize,
    }
    impl OutputSource for Tail {
        async fn page(&self, _: &str, _: Option<&str>, _: u16) -> Result<UtxoPage, ServiceError> {
            unreachable!()
        }
        async fn moving_page(
            &self,
            _: &str,
            _: Option<&str>,
            _: u16,
        ) -> Result<UtxoPage, ServiceError> {
            unreachable!()
        }
        async fn events(
            &self,
            _: &str,
            _: Option<&str>,
            _: u16,
        ) -> Result<AddressHistoryPage, ServiceError> {
            unreachable!()
        }
        async fn events_range(
            &self,
            address: &str,
            after: u64,
            target: u64,
            _: Option<&str>,
            _: u16,
        ) -> Result<AddressHistoryPage, ServiceError> {
            self.calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            assert_eq!(address, self.address);
            assert_eq!((after, target), (10, 5000));
            Ok(AddressHistoryPage {
                api_version: ApiVersion::V1,
                address: address.into(),
                indexed_height: 5001,
                history_from: 0,
                events: vec![self.row.clone()],
                next_cursor: None,
            })
        }
    }
    let (wallet, mut account) = blank("watermark-maintenance");
    let complete = account
        .derive(&wallet, AddressBranch::Receive, 0)
        .unwrap()
        .address;
    let incomplete = account
        .derive(&wallet, AddressBranch::Receive, 1)
        .unwrap()
        .address;
    account.synced.insert(complete.clone(), 10);
    account.totals.insert(complete.clone(), (0, 0)).unwrap();
    let row = record(7, 21, 4000);
    let source = Tail {
        address: complete.clone(),
        calls: std::sync::atomic::AtomicUsize::new(0),
        row: AddressEvent {
            finalized_height: 4000,
            kind: AddressEventKind::Received,
            outpoint: row.outpoint,
            amount: row.amount,
            source: row.source,
            transaction_id: None,
        },
    };
    // Production load/reload starts the incomplete cache transaction before prefix maintenance.
    account.begin_cache_update().await.unwrap();
    assert!(!account.ready);
    let mut budget = 256;
    account
        .maintain_snapshot(&source, 5000, &mut budget)
        .await
        .unwrap();
    assert_eq!(source.calls.load(std::sync::atomic::Ordering::Relaxed), 1);
    assert_eq!(
        budget, 255,
        "one finite received event consumes exactly one event unit"
    );
    assert_eq!(account.synced.get(&complete), Some(&5000));
    assert!(
        !account.synced.contains_key(&incomplete),
        "maintenance cannot claim completion of an unfinished base"
    );
    assert_eq!(account.address_total(&complete), (21, 1));
    assert!(!account.ready);
    assert!(matches!(
        account.total(),
        Err(AccountError::InventoryIncomplete)
    ));
    assert!(account.coin_source(BTreeSet::new()).is_err());
}
