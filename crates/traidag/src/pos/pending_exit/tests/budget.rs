use crate::daa::OperatingWorkProfile;
use crate::ordered_index::{
    ORDERED_INDEX_MAX_UPDATE_NODES, ORDERED_INDEX_MAX_UPDATE_OPERATIONS,
    OrderedIndexMemoryNodeStore, OrderedIndexOverlayLimits,
};
use crate::pos::pending_exit::*;
use std::sync::OnceLock;
use tenrai_primitives::{
    Hash384,
    params::staking::{MAX_STAKE_POSITIONS, MAX_STAKE_RELEASES_PER_CUT},
};

/// The deepest queue consensus allows: one entry per stake position.
const DEEPEST: u32 = MAX_STAKE_POSITIONS;

/// The most exit requests one Testnet100 cut can carry.
fn max_requests_per_cut() -> u32 {
    let expected = OperatingWorkProfile::testnet_100()
        .expected_transactions_per_cut()
        .expect("the Testnet100 profile must define transaction capacity");
    assert_eq!(expected.denominator(), 1);
    u32::try_from(expected.numerator()).expect("the per-cut transaction count fits u32")
}

fn entry(index: u32) -> PendingExit {
    let mut bytes = [0_u8; 48];
    bytes[44..].copy_from_slice(&index.to_be_bytes());
    bytes[43] = 0x9c;
    PendingExit::new(u64::from(index) / 64, Hash384(bytes))
}

fn limits() -> OrderedIndexOverlayLimits {
    OrderedIndexOverlayLimits::default()
}

fn deepest_queue() -> &'static (PendingExitQueue, OrderedIndexMemoryNodeStore) {
    static QUEUE: OnceLock<(PendingExitQueue, OrderedIndexMemoryNodeStore)> = OnceLock::new();
    QUEUE.get_or_init(|| {
        let mut store = OrderedIndexMemoryNodeStore::default();
        let mut queue = PendingExitQueue::empty();
        let mut index = 0;
        while index < DEEPEST {
            let mut overlay = queue.overlay(&store, limits()).unwrap();
            for offset in 0..512.min(DEEPEST - index) {
                overlay.enqueue(entry(index + offset)).unwrap();
            }
            let update = overlay.finish().unwrap();
            queue = PendingExitQueue::from_root(
                queue
                    .index()
                    .apply_to_memory_store(&mut store, &update)
                    .unwrap()
                    .root(),
            )
            .unwrap();
            index += 512;
        }
        (queue, store)
    })
}

fn request(index: u32) -> PendingExit {
    let mut bytes = [0xab_u8; 48];
    bytes[44..].copy_from_slice(&index.to_be_bytes());
    PendingExit::new(9_000, Hash384(bytes))
}

#[test]
fn a_full_release_batch_and_a_full_cut_of_new_requests_both_stay_inside_the_budget() {
    let budget = MAX_STAKE_RELEASES_PER_CUT as usize;
    assert!(budget <= ORDERED_INDEX_MAX_UPDATE_OPERATIONS);

    let (queue, store) = deepest_queue();
    let eligible = queue.eligible_prefix(store, u64::MAX, budget).unwrap();
    assert_eq!(eligible.len(), budget);

    let mut overlay = queue.overlay(store, limits()).unwrap();
    for exit in &eligible {
        overlay
            .dequeue(*exit)
            .expect("a consensus-valid cut must never be able to reach an internal update limit");
    }
    let released = overlay.finish().unwrap();
    assert!(
        released.node_count() <= ORDERED_INDEX_MAX_UPDATE_NODES,
        "{} staged nodes exceed the update budget",
        released.node_count()
    );

    let mut drained = store.clone();
    let mut current = PendingExitQueue::from_root(
        queue
            .index()
            .apply_to_memory_store(&mut drained, &released)
            .unwrap()
            .root(),
    )
    .unwrap();

    for index in 0..max_requests_per_cut() {
        let mut overlay = current.overlay(&drained, limits()).unwrap();
        overlay
            .enqueue(request(index))
            .expect("every request in a full cut gets its own bounded update");
        let update = overlay.finish().unwrap();
        assert!(
            update.node_count() <= ORDERED_INDEX_MAX_UPDATE_NODES,
            "request {index} staged {} nodes",
            update.node_count()
        );
        current = PendingExitQueue::from_root(
            current
                .index()
                .apply_to_memory_store(&mut drained, &update)
                .unwrap()
                .root(),
        )
        .unwrap();
    }

    assert_eq!(
        current.head(&drained).unwrap(),
        Some(queue.eligible_prefix(store, u64::MAX, budget + 1).unwrap()[budget]),
        "draining and growing in one cut leaves the next eligible entry at the head"
    );
}

#[test]
fn every_staged_exit_operation_gets_its_own_update_budget() {
    let (queue, store) = deepest_queue();

    let first = {
        let mut overlay = queue.overlay(store, limits()).unwrap();
        overlay.enqueue(request(900_000)).unwrap();
        overlay.finish().unwrap()
    };
    let second = {
        let mut overlay = queue.overlay(store, limits()).unwrap();
        overlay.enqueue(request(900_001)).unwrap();
        overlay.finish().unwrap()
    };

    assert_eq!(first.base_root(), second.base_root());
    assert!(first.node_count() <= ORDERED_INDEX_MAX_UPDATE_NODES);
    assert!(second.node_count() <= ORDERED_INDEX_MAX_UPDATE_NODES);
    assert_ne!(
        first.root(),
        second.root(),
        "two operations produce two updates, each with its own budget"
    );
}

#[test]
fn the_queue_can_never_grow_past_one_entry_per_stake_position() {
    assert_eq!(DEEPEST, 65_536);
    let (queue, store) = deepest_queue();
    assert_eq!(
        queue.page(store, None, 1).unwrap().len(),
        1,
        "the deepest consensus-allowed queue is still readable from its head"
    );
    assert!(
        queue
            .eligible_prefix(store, u64::MAX, MAX_STAKE_RELEASES_PER_CUT as usize)
            .unwrap()
            .len()
            == MAX_STAKE_RELEASES_PER_CUT as usize
    );
}
