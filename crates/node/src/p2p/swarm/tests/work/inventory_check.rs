use super::*;
use tenrai_primitives::Hash384;

fn batch(byte: u8, ids: usize) -> Batch {
    Batch {
        peer: PeerId::random(),
        ids: (0..ids)
            .map(|_| InventoryId::Work(Hash384([byte; 48])))
            .collect(),
        since: Instant::now(),
    }
}

#[test]
fn the_oldest_batches_go_once_the_queue_is_full() {
    let mut deferred = DeferredInventory::default();
    deferred.push(batch(1, MAX_DEFERRED_IDS / 2));
    deferred.push(batch(2, MAX_DEFERRED_IDS / 2));
    deferred.push(batch(3, 10));

    assert_eq!(deferred.len(), MAX_DEFERRED_IDS / 2 + 10);
    let kept = deferred.take();
    assert_eq!(kept.len(), 2);
    assert_eq!(kept[0].ids[0], InventoryId::Work(Hash384([2; 48])));
    assert_eq!(deferred.len(), 0);
}
