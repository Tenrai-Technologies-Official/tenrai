use crate::ordered_index::{
    OrderedIndexError, OrderedIndexMemoryNodeStore, OrderedIndexOverlayLimits,
};
use crate::pos::pending_exit::*;
use tenrai_primitives::Hash384;

fn position(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

fn limits() -> OrderedIndexOverlayLimits {
    OrderedIndexOverlayLimits::default()
}

fn queued(entries: &[PendingExit]) -> (PendingExitQueue, OrderedIndexMemoryNodeStore) {
    let mut store = OrderedIndexMemoryNodeStore::default();
    let mut queue = PendingExitQueue::empty();
    for entry in entries {
        let mut overlay = queue.overlay(&store, limits()).unwrap();
        overlay.enqueue(*entry).unwrap();
        let update = overlay.finish().unwrap();
        queue = PendingExitQueue::from_root(
            queue
                .index()
                .apply_to_memory_store(&mut store, &update)
                .unwrap()
                .root(),
        )
        .unwrap();
    }
    (queue, store)
}

#[test]
fn a_key_round_trips_and_orders_by_height_then_position() {
    let early = PendingExit::new(4, position(9));
    let late = PendingExit::new(9, position(1));
    assert!(early.key() < late.key(), "height dominates the order");

    let first = PendingExit::new(7, position(1));
    let second = PendingExit::new(7, position(2));
    assert!(
        first.key() < second.key(),
        "one height orders by position identifier"
    );

    for entry in [early, late, first, second] {
        assert_eq!(PendingExit::from_key(&entry.key()).unwrap(), entry);
    }
    assert_eq!(
        PendingExit::from_key(&[0; PENDING_EXIT_KEY_BYTES - 1]),
        Err(PendingExitError::KeyLength)
    );
}

#[test]
fn an_empty_queue_has_no_head() {
    let queue = PendingExitQueue::empty();
    let store = OrderedIndexMemoryNodeStore::default();
    assert!(queue.is_empty());
    assert_eq!(queue.head(&store).unwrap(), None);
    assert_eq!(
        queue.eligible_prefix(&store, u64::MAX, 8).unwrap(),
        Vec::new()
    );
}

#[test]
fn complete_validation_rejects_a_missing_ordered_index_node() {
    let queue = PendingExitQueue::from_root(Hash384([0xa5; 48])).unwrap();
    let store = OrderedIndexMemoryNodeStore::default();

    assert_eq!(
        queue.validate_against_positions(&store, &[], PendingExitValidationLimits::default()),
        Err(PendingExitError::Index(OrderedIndexError::MissingNode))
    );
}

#[test]
fn the_head_is_the_oldest_request_regardless_of_insertion_order() {
    let entries = [
        PendingExit::new(9, position(1)),
        PendingExit::new(3, position(7)),
        PendingExit::new(3, position(2)),
        PendingExit::new(5, position(4)),
    ];
    let (queue, store) = queued(&entries);
    assert_eq!(
        queue.head(&store).unwrap(),
        Some(PendingExit::new(3, position(2)))
    );

    let ordered = queue.page(&store, None, 8).unwrap();
    let mut expected = entries.to_vec();
    expected.sort();
    assert_eq!(ordered, expected);
}

#[test]
fn only_the_eligible_prefix_comes_back() {
    let (queue, store) = queued(&[
        PendingExit::new(2, position(1)),
        PendingExit::new(2, position(2)),
        PendingExit::new(6, position(3)),
        PendingExit::new(9, position(4)),
    ]);

    assert_eq!(queue.eligible_prefix(&store, 1, 16).unwrap(), Vec::new());
    assert_eq!(
        queue.eligible_prefix(&store, 2, 16).unwrap(),
        vec![
            PendingExit::new(2, position(1)),
            PendingExit::new(2, position(2))
        ]
    );
    assert_eq!(queue.eligible_prefix(&store, 6, 16).unwrap().len(), 3);
    assert_eq!(
        queue.eligible_prefix(&store, u64::MAX, 16).unwrap().len(),
        4
    );
}

#[test]
fn the_release_budget_bounds_the_prefix_without_reordering_it() {
    let entries: Vec<PendingExit> = (0..40_u8)
        .map(|index| PendingExit::new(u64::from(index) / 4, position(index)))
        .collect();
    let (queue, store) = queued(&entries);

    let mut expected = entries.clone();
    expected.sort();

    for budget in [1_usize, 2, 7, 39, 40, 64] {
        let prefix = queue.eligible_prefix(&store, u64::MAX, budget).unwrap();
        assert_eq!(prefix.len(), budget.min(entries.len()));
        assert_eq!(prefix, expected[..prefix.len()]);
    }
    assert_eq!(
        queue.eligible_prefix(&store, u64::MAX, 0),
        Err(PendingExitError::ZeroReleaseBudget)
    );
}

#[test]
fn a_prefix_longer_than_one_page_stays_in_order() {
    let entries: Vec<PendingExit> = (0..600_u32)
        .map(|index| {
            let mut bytes = [0_u8; 48];
            bytes[44..].copy_from_slice(&index.to_be_bytes());
            PendingExit::new(u64::from(index) / 100, Hash384(bytes))
        })
        .collect();
    let (queue, store) = queued(&entries);

    let mut expected = entries.clone();
    expected.sort();
    let prefix = queue.eligible_prefix(&store, u64::MAX, 600).unwrap();
    assert_eq!(prefix.len(), 600);
    assert_eq!(prefix, expected);
}

#[test]
fn the_terminal_key_is_not_read_twice() {
    let terminal = PendingExit::new(u64::MAX, Hash384([u8::MAX; 48]));
    let (queue, store) = queued(&[terminal]);

    assert_eq!(
        queue.eligible_prefix(&store, u64::MAX, 8).unwrap(),
        vec![terminal]
    );
}

#[test]
fn enqueueing_the_same_exit_twice_is_refused() {
    let entry = PendingExit::new(5, position(3));
    let (queue, store) = queued(&[entry]);
    let mut overlay = queue.overlay(&store, limits()).unwrap();
    assert_eq!(overlay.enqueue(entry), Err(PendingExitError::DuplicateExit));
}

#[test]
fn dequeueing_an_absent_exit_is_refused() {
    let (queue, store) = queued(&[PendingExit::new(5, position(3))]);
    let mut overlay = queue.overlay(&store, limits()).unwrap();
    assert_eq!(
        overlay.dequeue(PendingExit::new(5, position(4))),
        Err(PendingExitError::MissingExit)
    );
    assert_eq!(
        overlay.dequeue(PendingExit::new(6, position(3))),
        Err(PendingExitError::MissingExit)
    );
}

#[test]
fn draining_the_queue_returns_to_the_empty_root() {
    let entries = [
        PendingExit::new(1, position(1)),
        PendingExit::new(2, position(2)),
        PendingExit::new(3, position(3)),
    ];
    let (queue, mut store) = queued(&entries);
    assert!(!queue.is_empty());

    let mut overlay = queue.overlay(&store, limits()).unwrap();
    for entry in entries {
        overlay.dequeue(entry).unwrap();
    }
    let update = overlay.finish().unwrap();
    let drained = queue
        .index()
        .apply_to_memory_store(&mut store, &update)
        .unwrap();

    assert_eq!(drained.root(), PendingExitQueue::empty().root());
    assert!(
        PendingExitQueue::from_root(drained.root())
            .unwrap()
            .is_empty()
    );
}

#[test]
fn the_root_is_insertion_order_independent() {
    let forward = [
        PendingExit::new(1, position(1)),
        PendingExit::new(2, position(2)),
        PendingExit::new(3, position(3)),
    ];
    let mut backward = forward;
    backward.reverse();

    assert_eq!(queued(&forward).0.root(), queued(&backward).0.root());
}

#[test]
fn a_queued_exit_is_visible_by_its_own_key() {
    let entry = PendingExit::new(11, position(6));
    let (queue, store) = queued(&[entry, PendingExit::new(11, position(7))]);
    assert!(queue.contains(&store, entry).unwrap());
    assert!(
        !queue
            .contains(&store, PendingExit::new(12, position(6)))
            .unwrap()
    );
}

#[test]
fn the_height_is_big_endian_so_key_order_is_numeric_order() {
    const HEIGHTS: [u64; 12] = [
        0,
        1,
        254,
        255,
        256,
        65_535,
        65_536,
        16_777_215,
        16_777_216,
        4_294_967_295,
        4_294_967_296,
        u64::MAX - 1,
    ];

    for window in HEIGHTS.windows(2) {
        let (low, high) = (window[0], window[1]);
        assert!(low < high);
        assert!(
            PendingExit::new(low, position(9)).key() < PendingExit::new(high, position(1)).key(),
            "{low} must sort before {high} even with a larger position identifier"
        );
    }

    for height in HEIGHTS {
        let key = PendingExit::new(height, position(3)).key();
        assert_eq!(
            &key[..8],
            &height.to_be_bytes(),
            "the height must be stored big-endian"
        );
        assert_eq!(
            PendingExit::from_key(&key).unwrap().exit_request_height(),
            height
        );
    }
}

#[test]
fn a_byte_carry_in_the_height_does_not_reorder_the_queue() {
    let entries: Vec<PendingExit> = [255_u64, 256, 65_535, 65_536, 1, 0]
        .into_iter()
        .map(|height| PendingExit::new(height, position(7)))
        .collect();
    let (queue, store) = queued(&entries);

    let ordered = queue.page(&store, None, 16).unwrap();
    assert_eq!(
        ordered
            .iter()
            .map(|entry| entry.exit_request_height())
            .collect::<Vec<_>>(),
        vec![0, 1, 255, 256, 65_535, 65_536]
    );
    assert_eq!(queue.eligible_prefix(&store, 255, 16).unwrap().len(), 3);
    assert_eq!(queue.eligible_prefix(&store, 256, 16).unwrap().len(), 4);
    assert_eq!(queue.eligible_prefix(&store, 65_535, 16).unwrap().len(), 5);
}

#[test]
fn the_queue_navigates_by_raw_key_bytes_and_never_by_their_hash() {
    use crate::ordered_index::{ORDERED_INDEX_MAX_KEY_BYTES, node::encoded_key_bit};

    assert_eq!(
        PENDING_EXIT_KEY_BYTES, 56,
        "8 bytes of height and 48 of position identifier"
    );
    const _: () = assert!(PENDING_EXIT_KEY_BYTES <= ORDERED_INDEX_MAX_KEY_BYTES);

    let entry = PendingExit::new(0x0102_0304_0506_0708, position(0xa5));
    let key = entry.key();
    for (index, byte) in key.iter().enumerate() {
        for offset in 0..8_u16 {
            let bit = (index as u16) * 9 + 1 + offset;
            assert_eq!(
                encoded_key_bit(&key, bit),
                (byte & (0x80 >> offset)) != 0,
                "byte {index} bit {offset} must come from the key, not a digest"
            );
        }
        assert!(
            encoded_key_bit(&key, (index as u16) * 9),
            "each byte carries its own continuation marker"
        );
    }
    assert!(
        !encoded_key_bit(&key, (PENDING_EXIT_KEY_BYTES as u16) * 9),
        "the encoding terminates after the last byte"
    );
}

#[test]
fn the_pending_exit_keyspace_bounds_are_pinned() {
    let index = PendingExitQueue::empty();
    assert_eq!(
        index.index().config().max_key_bytes(),
        PENDING_EXIT_KEY_BYTES as u8
    );
    assert_eq!(index.index().config().max_value_bytes(), 0);
    assert_eq!(index.index().config().domain(), PENDING_EXIT_INDEX_DOMAIN);

    let encoded_bits = (PENDING_EXIT_KEY_BYTES as u16) * 9 + 1;
    assert_eq!(
        encoded_bits, 505,
        "56 raw bytes become 505 ordered bits, not 384 and not 448"
    );
    assert!(encoded_bits <= crate::ordered_index::ORDERED_INDEX_MAX_ENCODED_KEY_BITS);
}

#[test]
fn two_keys_that_share_a_hash_prefix_still_sort_by_their_bytes() {
    let mut low = [0_u8; 48];
    let mut high = [0_u8; 48];
    low[47] = 0x01;
    high[47] = 0x02;
    let first = PendingExit::new(5, Hash384(low));
    let second = PendingExit::new(5, Hash384(high));

    let forward = queued(&[first, second]);
    let ordered = forward.0.page(&forward.1, None, 4).unwrap();
    assert_eq!(ordered, vec![first, second]);
    assert_eq!(forward.0.head(&forward.1).unwrap(), Some(first));
}

#[test]
fn the_release_budget_fits_one_ordered_index_update_at_the_deepest_queue() {
    use tenrai_primitives::params::staking::MAX_STAKE_RELEASES_PER_CUT;

    let budget = MAX_STAKE_RELEASES_PER_CUT as usize;
    let entries: Vec<PendingExit> = (0..4_096_u32)
        .map(|index| {
            let mut bytes = [0_u8; 48];
            bytes[44..].copy_from_slice(&index.to_be_bytes());
            bytes[43] = 0x9c;
            PendingExit::new(u64::from(index) / 64, Hash384(bytes))
        })
        .collect();
    let (queue, store) = queued(&entries);

    let eligible = queue.eligible_prefix(&store, u64::MAX, budget).unwrap();
    assert_eq!(eligible.len(), budget);

    let mut overlay = queue.overlay(&store, limits()).unwrap();
    for entry in &eligible {
        overlay
            .dequeue(*entry)
            .expect("the per-cut release budget must fit one ordered-index update");
    }
    overlay.finish().unwrap();
}
