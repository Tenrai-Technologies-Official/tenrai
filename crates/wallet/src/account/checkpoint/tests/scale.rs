//! Run on its own with --ignored: a fill writes in proportion to its outputs, whatever their number.
use super::*;
use crate::address_outputs::{BaseProgress, ReadProgress};
use tenrai_client_api::{
    AtomAmount, Hash384Hex, OutPointDto, UtxoPageAnchor, UtxoRecord, UtxoSource,
};

fn walked(index: u32) -> UtxoRecord {
    let mut id = [0u8; 48];
    id[..4].copy_from_slice(&index.to_be_bytes());
    UtxoRecord {
        outpoint: OutPointDto {
            transaction_id: Hash384Hex::new(Hash384(id)),
            output_index: 0,
        },
        amount: AtomAmount::new(1 + u128::from(index.wrapping_mul(7_919) % 100_000)),
        source: UtxoSource::Regular,
        created_finalized_height: 5,
    }
}

/// Bytes this process handed to write calls so far, where the system counts them.
fn written() -> Option<u64> {
    std::fs::read_to_string("/proc/self/io")
        .ok()?
        .lines()
        .find_map(|line| line.strip_prefix("wchar: "))?
        .trim()
        .parse()
        .ok()
}

/// A first walk over `outputs` outputs of one address in pages of 512, as the service pages it, to its complete seal.
async fn fill(outputs: u32) -> (Option<u64>, u64, u64) {
    FILL_FROM_ROWS_FOR_TEST.with(|rows| rows.set(100_000));
    FILL_SEAL_LEAST_FOR_TEST.with(|least| least.set(1_000_000));
    inventory::JOURNAL_SEEN.with(|seen| seen.set(0));
    let f = Fixture::new();
    let mut account = f.fresh(0);
    f.attach(&mut account).await;
    let address = account
        .at(&f.wallet, AddressBranch::Receive, 0)
        .unwrap()
        .address;
    let before = written();
    account.begin_cache_update().await.unwrap();
    for first in (0..outputs).step_by(512) {
        for index in first..first + 512 {
            account.hold(&address, &walked(index)).unwrap();
        }
        account
            .save_progress(
                &address,
                Some(ReadProgress::Base(BaseProgress {
                    last: Some(walked(first + 511).outpoint),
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
    account
        .save_progress(&address, None, Some(5))
        .await
        .unwrap();
    for name in account.addresses() {
        account.synced.insert(name, 5);
    }
    account.indexed_height = 5;
    account.last_receive = Some(0);
    account.active.insert(address.clone());
    account.finish_cache_update().await.unwrap();
    let after = written();
    let journal = inventory::JOURNAL_SEEN.with(std::cell::Cell::get);
    let size = std::fs::metadata(f.database(0)).unwrap().len();
    drop(account);
    let mut reopened = f.fresh(0);
    assert!(f.attach(&mut reopened).await, "the filled cache verifies");
    assert_eq!(reopened.holdings.len().unwrap(), u64::from(outputs));
    (
        before.zip(after).map(|(before, after)| after - before),
        journal,
        size,
    )
}

#[tokio::test]
#[ignore = "writes and hashes three quarters of a million outputs; run on its own"]
async fn a_fill_writes_in_proportion_to_its_outputs() {
    let (small, small_journal, small_size) = fill(262_144).await;
    let (large, large_journal, large_size) = fill(524_288).await;
    eprintln!(
        "fill 262144: written {small:?} B, journal {small_journal} B, file {small_size} B; 524288: written {large:?} B, journal {large_journal} B, file {large_size} B"
    );
    let limit = inventory::journal_limit();
    assert!(small_journal <= limit && large_journal <= limit);
    if let (Some(small), Some(large)) = (small, large) {
        let (per_small, per_large) = (small as f64 / 262_144.0, large as f64 / 524_288.0);
        assert!(
            per_large <= per_small * 1.3,
            "bytes per output grew with the cache: {per_small:.0} -> {per_large:.0}"
        );
        assert!(
            large <= large_size * 12,
            "{large} bytes written for a {large_size} byte cache"
        );
    }
}
