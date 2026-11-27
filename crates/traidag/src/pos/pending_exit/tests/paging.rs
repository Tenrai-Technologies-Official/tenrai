use crate::ordered_index::{OrderedIndexMemoryNodeStore, OrderedIndexOverlayLimits};
use crate::pos::pending_exit::*;
use tenrai_primitives::Hash384;

fn entry(index: u32) -> PendingExit {
    let mut bytes = [0_u8; 48];
    bytes[44..].copy_from_slice(&index.to_be_bytes());
    bytes[43] = 0x9c;
    PendingExit::new(u64::from(index) / 64, Hash384(bytes))
}

#[test]
fn paging_across_the_page_boundary_returns_the_same_order_as_one_page() {
    let mut store = OrderedIndexMemoryNodeStore::default();
    let mut queue = PendingExitQueue::empty();
    let mut index = 0;
    while index < 1_024 {
        let mut overlay = queue
            .overlay(&store, OrderedIndexOverlayLimits::default())
            .unwrap();
        for offset in 0..512.min(1_024 - index) {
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

    let expected: Vec<PendingExit> = (0..1_024_u32).map(entry).collect();
    let mut sorted = expected.clone();
    sorted.sort();
    assert_eq!(expected, sorted, "the fixture is already in key order");

    for budget in [1_usize, 255, 256, 257, 300, 511, 512, 513, 1_024] {
        let prefix = queue.eligible_prefix(&store, u64::MAX, budget).unwrap();
        assert_eq!(prefix.len(), budget.min(1_024), "budget {budget}");
        for (offset, (got, want)) in prefix.iter().zip(&sorted).enumerate() {
            assert_eq!(
                got,
                want,
                "budget {budget}: entry {offset} is height {} position {:?} but should be                  height {} position {:?}",
                got.exit_request_height(),
                &got.position_id().as_bytes()[43..],
                want.exit_request_height(),
                &want.position_id().as_bytes()[43..]
            );
        }
    }
}
