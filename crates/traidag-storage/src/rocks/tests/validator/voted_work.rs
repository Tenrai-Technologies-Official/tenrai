use super::{TraiDagStore, VotedWorkError, retention_tests::hash, schema};
use crate::{
    StoreIdentity,
    rocks::test_support::{remove_test_directory, test_directory},
};
use rocksdb::{Direction, IteratorMode};
use std::sync::atomic::Ordering;
use tenrai_primitives::SpendLock;
use tenrai_traidag::{ConsensusProfile, GenesisDescriptor, ParentSet, WorkBody, WorkHeader};

fn work(profile: ConsensusProfile, marker: u8) -> (WorkHeader, WorkBody) {
    let rules = profile.execution_rules();
    let body = WorkBody::new(
        ParentSet::new(Vec::new()).unwrap(),
        Vec::new(),
        rules.work_body(),
    )
    .unwrap();
    let header = WorkHeader::new(
        rules.chain_id(),
        hash(marker),
        body.parents_root(),
        body.payload_root(),
        u32::try_from(body.encode().len()).unwrap(),
        rules.work_mass().payload_mass(&body).unwrap(),
        SpendLock::key_mldsa65([32; 40]).unwrap(),
        [marker; 32],
        [34; 32],
    )
    .unwrap();
    (header, body)
}

#[test]
fn voted_work_survives_a_restart_until_the_cut_of_its_height() {
    let path = test_directory("voted-work");
    let profile = super::epoch_snapshot_tests::profile();
    let genesis = GenesisDescriptor::new(profile, hash(5), hash(6), hash(7)).unwrap();
    let limits = profile.execution_rules().work_body();
    let earlier = work(profile, 40);
    let open = work(profile, 41);
    {
        let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
        store
            .record_voted_work(7, [(&earlier.0, &earlier.1)])
            .unwrap();
        store.record_voted_work(8, [(&open.0, &open.1)]).unwrap();
        assert!(store.has_logged_records());
        store.sync_logged().unwrap();
    }

    let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    assert_eq!(store.voted_work(7, limits).unwrap(), vec![earlier]);
    assert_eq!(store.voted_work(8, limits).unwrap(), vec![open.clone()]);

    store.prune_voted_work(7).unwrap();
    assert!(store.voted_work(7, limits).unwrap().is_empty());
    assert_eq!(store.voted_work(8, limits).unwrap(), vec![open]);
    assert!(!store.has_logged_records());

    store.keep_only_voted_work(9).unwrap();
    assert!(store.voted_work(8, limits).unwrap().is_empty());

    drop(store);
    remove_test_directory(path);
}

#[test]
fn only_the_open_height_keeps_its_voted_work() {
    let path = test_directory("voted-work-open-height");
    let profile = super::epoch_snapshot_tests::profile();
    let genesis = GenesisDescriptor::new(profile, hash(5), hash(6), hash(7)).unwrap();
    let limits = profile.execution_rules().work_body();
    let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    for (height, marker) in [(3, 50), (4, 51), (5, 52)] {
        let (header, body) = work(profile, marker);
        store.record_voted_work(height, [(&header, &body)]).unwrap();
    }

    store.keep_only_voted_work(4).unwrap();

    assert!(store.voted_work(3, limits).unwrap().is_empty());
    assert_eq!(store.voted_work(4, limits).unwrap().len(), 1);
    assert!(store.voted_work(5, limits).unwrap().is_empty());
    drop(store);
    remove_test_directory(path);
}

#[test]
fn masked_voted_work_survives_restart_without_storing_its_header_or_body_plaintext() {
    let path = test_directory("masked-voted-work");
    let profile = super::epoch_snapshot_tests::profile();
    let genesis = GenesisDescriptor::new(profile, hash(5), hash(6), hash(7)).unwrap();
    let identity = StoreIdentity::from_genesis(genesis).unwrap();
    let limits = profile.execution_rules().work_body();
    let expected = work(profile, 77);
    let key = 12_u64.to_be_bytes();

    {
        let store = TraiDagStore::open_masked(&path, identity, [11; 32]).unwrap();
        store
            .record_voted_work(12, [(&expected.0, &expected.1)])
            .unwrap();
        store.sync_logged().unwrap();

        let column = store.cf(schema::CF_WORK_LOCAL).unwrap();
        let (_, raw) = store
            .db
            .iterator_cf(&column, IteratorMode::From(&key, Direction::Forward))
            .next()
            .unwrap()
            .unwrap();
        let header = expected.0.encode();
        let body = expected.1.encode();
        let plaintext = [header.as_slice(), body.as_slice()].concat();
        assert!(
            !raw.windows(plaintext.len())
                .any(|window| window == plaintext)
        );
    }

    let reopened = TraiDagStore::open_masked(&path, identity, [11; 32]).unwrap();
    assert_eq!(reopened.voted_work(12, limits).unwrap(), vec![expected]);
    drop(reopened);
    remove_test_directory(path);
}

#[test]
fn a_store_without_voted_work_prunes_nothing_and_still_clears_what_comes_later() {
    let path = test_directory("voted-work-marker");
    let profile = super::epoch_snapshot_tests::profile();
    let genesis = GenesisDescriptor::new(profile, hash(5), hash(6), hash(7)).unwrap();
    let limits = profile.execution_rules().work_body();
    {
        let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
        store.prune_voted_work(1).unwrap();
        assert_eq!(store.voted_work_up_to.load(Ordering::Acquire), 0);

        let (header, body) = work(profile, 60);
        store.record_voted_work(3, [(&header, &body)]).unwrap();
        store.prune_voted_work(2).unwrap();
        assert_eq!(store.voted_work(3, limits).unwrap().len(), 1);
        store.prune_voted_work(3).unwrap();
        assert!(store.voted_work(3, limits).unwrap().is_empty());
        assert_eq!(store.voted_work_up_to.load(Ordering::Acquire), 0);

        let (header, body) = work(profile, 61);
        store.record_voted_work(5, [(&header, &body)]).unwrap();
        store.sync_logged().unwrap();
    }

    let reopened = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    assert_eq!(reopened.voted_work_up_to.load(Ordering::Acquire), 5);
    reopened.prune_voted_work(5).unwrap();
    assert!(reopened.voted_work(5, limits).unwrap().is_empty());
    drop(reopened);
    remove_test_directory(path);
}

fn usage(store: &TraiDagStore, height: u64) -> Option<(u64, u64)> {
    let key = [
        b"availability-voted-work-usage/v1/".as_slice(),
        &height.to_be_bytes(),
    ]
    .concat();
    let value = store
        .db
        .get_cf(&store.cf(schema::CF_META).unwrap(), key)
        .unwrap()?;
    assert_eq!(value.len(), 16);
    Some((
        u64::from_be_bytes(value[..8].try_into().unwrap()),
        u64::from_be_bytes(value[8..].try_into().unwrap()),
    ))
}

fn work_bytes(work: &(WorkHeader, WorkBody)) -> u64 {
    (work.0.encode().len() + work.1.encode().len()) as u64
}

#[test]
fn custody_limits_count_unique_work_and_allow_exact_retransmission_and_empty_votes() {
    let path = test_directory("voted-work-quota");
    let profile = super::epoch_snapshot_tests::profile();
    let genesis = GenesisDescriptor::new(profile, hash(5), hash(6), hash(7)).unwrap();
    let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    let works = [work(profile, 80), work(profile, 81), work(profile, 82)];
    let bytes = work_bytes(&works[0]);
    let record = |indices: &[usize], count, cap| {
        store.record_voted_work_bounded(
            7,
            indices
                .iter()
                .map(|index| (&works[*index].0, &works[*index].1)),
            count,
            cap,
        )
    };
    record(&[0, 0], 2, bytes * 2).unwrap();
    assert_eq!(usage(&store, 7), Some((1, bytes)));
    assert!(
        matches!(
            record(&[1], 10, bytes * 2 - 1),
            Err(VotedWorkError::Capacity)
        ),
        "byte cap, below count cap"
    );
    assert_eq!(usage(&store, 7), Some((1, bytes)));
    record(&[1], 2, bytes * 2).unwrap();
    assert!(
        matches!(record(&[2], 2, bytes * 10), Err(VotedWorkError::Capacity)),
        "count cap, below byte cap"
    );
    assert!(
        matches!(record(&[0, 2], 2, bytes * 2), Err(VotedWorkError::Capacity)),
        "a mixed batch is atomic"
    );
    record(&[0, 1, 0], 2, bytes * 2).unwrap();
    record(&[], 2, bytes * 2).unwrap();
    assert_eq!(usage(&store, 7), Some((2, bytes * 2)));
    let limits = profile.execution_rules().work_body();
    assert_eq!(store.voted_work(7, limits).unwrap().len(), 2);
    assert_eq!(
        store
            .voted_work_at(7, works[0].0.block_id(), limits)
            .unwrap(),
        Some(works[0].clone())
    );
    assert!(
        store
            .voted_work_at(7, works[2].0.block_id(), limits)
            .unwrap()
            .is_none()
    );
    drop(store);
    remove_test_directory(path);
}

#[test]
fn custody_usage_survives_masked_restart_and_resets_with_installed_height_cleanup() {
    let path = test_directory("voted-work-quota-restart");
    let profile = super::epoch_snapshot_tests::profile();
    let genesis = GenesisDescriptor::new(profile, hash(5), hash(6), hash(7)).unwrap();
    let identity = StoreIdentity::from_genesis(genesis).unwrap();
    let works = [work(profile, 80), work(profile, 81), work(profile, 82)];
    let bytes = work_bytes(&works[0]);
    {
        let store = TraiDagStore::open_masked(&path, identity, [11; 32]).unwrap();
        store
            .record_voted_work_bounded(7, works[..2].iter().map(|w| (&w.0, &w.1)), 2, bytes * 2)
            .unwrap();
        store
            .record_voted_work_bounded(8, [(&works[2].0, &works[2].1)], 2, bytes * 2)
            .unwrap();
        store.sync_logged().unwrap();
    }
    let store = TraiDagStore::open_masked(&path, identity, [11; 32]).unwrap();
    assert_eq!(usage(&store, 7), Some((2, bytes * 2)));
    assert!(matches!(
        store.record_voted_work_bounded(7, [(&works[2].0, &works[2].1)], 2, bytes * 2),
        Err(VotedWorkError::Capacity)
    ));
    let limits = profile.execution_rules().work_body();
    assert_eq!(
        store
            .voted_work_at(7, works[0].0.block_id(), limits)
            .unwrap(),
        Some(works[0].clone())
    );
    store.prune_voted_work(7).unwrap();
    assert_eq!(usage(&store, 7), None);
    assert_eq!(usage(&store, 8), Some((1, bytes)));
    store.keep_only_voted_work(9).unwrap();
    assert_eq!(usage(&store, 8), None);
    store
        .record_voted_work_bounded(9, works[..2].iter().map(|w| (&w.0, &w.1)), 2, bytes * 2)
        .unwrap();
    assert_eq!(usage(&store, 9), Some((2, bytes * 2)));
    drop(store);
    remove_test_directory(path);
}

#[test]
fn concurrent_custody_writers_never_overcommit_or_lose_the_exact_counter() {
    let path = test_directory("voted-work-quota-concurrent");
    let profile = super::epoch_snapshot_tests::profile();
    let genesis = GenesisDescriptor::new(profile, hash(5), hash(6), hash(7)).unwrap();
    let store = std::sync::Arc::new(TraiDagStore::open_with_genesis(&path, genesis).unwrap());
    let bytes = work_bytes(&work(profile, 80));
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
    let tasks = (80..88)
        .map(|marker| {
            let store = store.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                let work = work(profile, marker);
                barrier.wait();
                store.record_voted_work_bounded(7, [(&work.0, &work.1)], 4, bytes * 4)
            })
        })
        .collect::<Vec<_>>();
    let results = tasks
        .into_iter()
        .map(|task| task.join().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 4);
    assert_eq!(
        results
            .iter()
            .filter(|result| matches!(result, Err(VotedWorkError::Capacity)))
            .count(),
        4
    );
    assert_eq!(usage(&store, 7), Some((4, bytes * 4)));
    assert_eq!(
        store
            .voted_work(7, profile.execution_rules().work_body())
            .unwrap()
            .len(),
        4
    );
    drop(store);
    remove_test_directory(path);
}

#[test]
fn oversized_custody_is_bounded_on_restore_and_preserved_on_disk() {
    let path = test_directory("voted-work-quota-oversized");
    let profile = super::epoch_snapshot_tests::profile();
    let genesis = GenesisDescriptor::new(profile, hash(5), hash(6), hash(7)).unwrap();
    let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    let works = [
        work(profile, 80),
        work(profile, 81),
        work(profile, 82),
        work(profile, 83),
    ];
    store
        .record_voted_work(7, works[..3].iter().map(|w| (&w.0, &w.1)))
        .unwrap();
    let key = [
        b"availability-voted-work-usage/v1/".as_slice(),
        &7_u64.to_be_bytes(),
    ]
    .concat();
    store
        .db
        .delete_cf(&store.cf(schema::CF_META).unwrap(), key)
        .unwrap();
    let limits = profile.execution_rules().work_body();
    let bytes = work_bytes(&works[0]);
    assert!(matches!(
        store.voted_work_bounded(7, limits, 2, bytes * 2),
        Err(VotedWorkError::Capacity)
    ));
    assert!(matches!(
        store.record_voted_work_bounded(7, [(&works[3].0, &works[3].1)], 2, bytes * 2),
        Err(VotedWorkError::Capacity)
    ));
    store
        .record_voted_work_bounded(7, [(&works[0].0, &works[0].1)], 2, bytes * 2)
        .unwrap();
    assert_eq!(
        store.voted_work(7, limits).unwrap().len(),
        3,
        "no obligation was dropped"
    );
    assert_eq!(
        usage(&store, 7),
        None,
        "a partial scan is not an exact usage counter"
    );
    for work in &works[..3] {
        assert_eq!(
            store.voted_work_at(7, work.0.block_id(), limits).unwrap(),
            Some(work.clone())
        );
    }
    drop(store);
    remove_test_directory(path);
}

#[test]
fn custody_refuses_foreign_chains_and_conflicting_bytes_without_overwriting() {
    let path = test_directory("voted-work-quota-identity");
    let profile = super::epoch_snapshot_tests::profile();
    let genesis = GenesisDescriptor::new(profile, hash(5), hash(6), hash(7)).unwrap();
    let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    let work = work(profile, 80);
    let mut foreign = work.0.encode();
    foreign[0] ^= 1;
    let foreign = WorkHeader::from_bytes(&foreign).unwrap();
    assert!(matches!(
        store.record_voted_work(7, [(&foreign, &work.1)]),
        Err(VotedWorkError::WrongChain)
    ));
    assert_eq!(usage(&store, 7), None);
    store.record_voted_work(7, [(&work.0, &work.1)]).unwrap();
    let key = [7_u64.to_be_bytes().as_slice(), work.0.block_id().as_bytes()].concat();
    let column = store.cf(schema::CF_WORK_LOCAL).unwrap();
    let mut corrupted = store.db.get_cf(&column, &key).unwrap().unwrap();
    corrupted.push(0);
    store.db.put_cf(&column, &key, &corrupted).unwrap();
    assert!(matches!(
        store.record_voted_work(7, [(&work.0, &work.1)]),
        Err(VotedWorkError::Conflict)
    ));
    assert_eq!(store.db.get_cf(&column, &key).unwrap().unwrap(), corrupted);
    drop(column);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn custody_cleanup_handles_the_last_height_without_wrapping() {
    let path = test_directory("voted-work-last-height");
    let profile = super::epoch_snapshot_tests::profile();
    let genesis = GenesisDescriptor::new(profile, hash(5), hash(6), hash(7)).unwrap();
    let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    let work = work(profile, 80);
    store
        .record_voted_work(u64::MAX, [(&work.0, &work.1)])
        .unwrap();
    store.keep_only_voted_work(u64::MAX).unwrap();
    assert!(usage(&store, u64::MAX).is_some());
    store.prune_voted_work(u64::MAX).unwrap();
    assert_eq!(usage(&store, u64::MAX), None);
    assert!(
        store
            .voted_work(u64::MAX, profile.execution_rules().work_body())
            .unwrap()
            .is_empty()
    );
    drop(store);
    remove_test_directory(path);
}

#[test]
fn installed_height_cannot_reopen_custody_after_empty_or_populated_pruning_and_restart() {
    let path = test_directory("voted-work-closed-height");
    let profile = super::epoch_snapshot_tests::profile();
    let genesis = GenesisDescriptor::new(profile, hash(5), hash(6), hash(7)).unwrap();
    let work = work(profile, 80);
    {
        let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
        store.prune_voted_work(7).unwrap();
        assert!(matches!(
            store.record_voted_work(7, [(&work.0, &work.1)]),
            Err(VotedWorkError::ClosedHeight)
        ));
        store.record_voted_work(8, [(&work.0, &work.1)]).unwrap();
        store.prune_voted_work(8).unwrap();
        assert!(matches!(
            store.record_voted_work(8, [(&work.0, &work.1)]),
            Err(VotedWorkError::ClosedHeight)
        ));
        assert_eq!(store.voted_work_up_to.load(Ordering::Acquire), 0);
    }
    let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    assert!(matches!(
        store.record_voted_work(8, [(&work.0, &work.1)]),
        Err(VotedWorkError::ClosedHeight)
    ));
    store.keep_only_voted_work(10).unwrap();
    assert!(matches!(
        store.record_voted_work(9, [(&work.0, &work.1)]),
        Err(VotedWorkError::ClosedHeight)
    ));
    store.record_voted_work(10, [(&work.0, &work.1)]).unwrap();
    assert_eq!(usage(&store, 10), Some((1, work_bytes(&work))));
    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_power_cut_keeps_or_loses_a_retirement_whole_and_the_restart_closes_its_height() {
    use crate::rocks::test_support::{power_cut_copy, wal_lengths};

    let path = test_directory("voted-work-power-cut");
    let profile = super::epoch_snapshot_tests::profile();
    let genesis = GenesisDescriptor::new(profile, hash(5), hash(6), hash(7)).unwrap();
    let limits = profile.execution_rules().work_body();
    let installed = work(profile, 90);
    let open = work(profile, 91);
    let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    store
        .record_voted_work(7, [(&installed.0, &installed.1)])
        .unwrap();
    store.record_voted_work(8, [(&open.0, &open.1)]).unwrap();
    store.sync_logged().unwrap();
    let before = wal_lengths(&path);

    store.prune_voted_work(7).unwrap();
    assert!(!store.has_logged_records());
    assert!(
        store.unsynced_through.load(Ordering::Acquire)
            > store.durable_through.load(Ordering::Acquire)
    );
    assert!(matches!(
        store.record_voted_work(7, [(&installed.0, &installed.1)]),
        Err(VotedWorkError::ClosedHeight)
    ));
    // The store is never closed; each copy loses the log from another byte of the batch on.
    let after = wal_lengths(&path);
    let newest = after.keys().max().unwrap().clone();
    let (start, end) = (before.get(&newest).copied().unwrap_or(0), after[&newest]);
    assert!(end > start);
    for cut in [start, start + 1, start.midpoint(end), end - 1, end] {
        let mut kept = after.clone();
        kept.insert(newest.clone(), cut);
        let copy = power_cut_copy(&path, &kept, "voted-work-power-cut-copy");
        let recovered = TraiDagStore::open_with_genesis(&copy, genesis).unwrap();
        let retired = recovered.voted_work(7, limits).unwrap().is_empty();
        assert_eq!(retired, cut == end, "cut at byte {cut}");
        assert_eq!(usage(&recovered, 7).is_none(), retired, "cut at byte {cut}");
        recovered.keep_only_voted_work(8).unwrap();
        assert!(recovered.voted_work(7, limits).unwrap().is_empty());
        assert_eq!(recovered.voted_work(8, limits).unwrap(), vec![open.clone()]);
        assert!(matches!(
            recovered.record_voted_work(7, [(&installed.0, &installed.1)]),
            Err(VotedWorkError::ClosedHeight)
        ));
        drop(recovered);
        remove_test_directory(copy);
    }

    store.sync_unsynced().unwrap();
    assert!(
        store.durable_through.load(Ordering::Acquire)
            >= store.unsynced_through.load(Ordering::Acquire)
    );
    drop(store);
    remove_test_directory(path);
}

/// The private items of a voted cut share the work's custody: kept masked across a restart, apart
/// from the work's readers and quota, and gone with the work once their height is installed.
#[test]
fn voted_private_items_share_the_custody_of_their_height() {
    use tenrai_traidag::tsp2::cut_items::{Tsp2ItemId, Tsp2StatementClass, Tsp2StatementId};

    let path = test_directory("voted-private-items");
    let profile = super::epoch_snapshot_tests::profile();
    let genesis = GenesisDescriptor::new(profile, hash(5), hash(6), hash(7)).unwrap();
    let identity = StoreIdentity::from_genesis(genesis).unwrap();
    let limits = profile.execution_rules().work_body();
    let statement = Tsp2ItemId::Statement(Tsp2StatementId {
        class: Tsp2StatementClass::Enter,
        digest: hash(60),
    });
    let registration = Tsp2ItemId::Registration(hash(61));
    let items = vec![
        (statement, vec![0x5a; 4_096]),
        (registration, vec![0xa5; 512]),
    ];
    let later = vec![(Tsp2ItemId::Registration(hash(62)), vec![7; 64])];
    let open = work(profile, 63);
    {
        let store = TraiDagStore::open_masked(&path, identity, [11; 32]).unwrap();
        store.record_voted_work(9, [(&open.0, &open.1)]).unwrap();
        store.record_voted_private_items(9, &items).unwrap();
        store.record_voted_private_items(9, &items).unwrap();
        store.record_voted_private_items(10, &later).unwrap();
        assert!(matches!(
            store.record_voted_private_items(9, &[(statement, vec![0x5b; 4_096])]),
            Err(VotedWorkError::Conflict)
        ));
        store.sync_logged().unwrap();
        let column = store.cf(schema::CF_WORK_LOCAL).unwrap();
        for entry in store.db.iterator_cf(&column, IteratorMode::Start) {
            let (_, raw) = entry.unwrap();
            assert!(
                !raw.windows(64).any(|window| window == [0x5a; 64]),
                "kept masked"
            );
        }
    }

    let store = TraiDagStore::open_masked(&path, identity, [11; 32]).unwrap();
    let mut kept = store.voted_private_items(9).unwrap();
    kept.sort();
    let mut expected = items.clone();
    expected.sort();
    assert_eq!(kept, expected);
    assert_eq!(
        store.voted_work(9, limits).unwrap(),
        vec![open],
        "the work's readers pass over the items"
    );
    assert_eq!(
        usage(&store, 9),
        Some((1, work_bytes(&work(profile, 63)))),
        "nor do they count them"
    );
    assert!(matches!(
        store.record_voted_private_items(
            9,
            &[(
                Tsp2ItemId::Registration(hash(64)),
                vec![1; 65 * 1024 * 1024]
            )]
        ),
        Err(VotedWorkError::Capacity)
    ));

    store.prune_voted_work(9).unwrap();
    assert!(store.voted_private_items(9).unwrap().is_empty());
    assert_eq!(store.voted_private_items(10).unwrap(), later);
    assert!(matches!(
        store.record_voted_private_items(9, &items),
        Err(VotedWorkError::ClosedHeight)
    ));
    store.keep_only_voted_work(11).unwrap();
    assert!(
        store.voted_private_items(10).unwrap().is_empty(),
        "only the open height keeps its items"
    );
    drop(store);
    remove_test_directory(path);
}

#[path = "voted_work_ranges.rs"]
mod ranges;
