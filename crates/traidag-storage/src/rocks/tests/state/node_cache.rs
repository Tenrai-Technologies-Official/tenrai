use super::NodeCache;
use super::node_cache::SHALLOW_NODE_DEPTH;
use std::sync::Arc;
use tenrai_primitives::Hash384;

fn id(marker: u16) -> Hash384 {
    let mut bytes = [0; 48];
    bytes[..2].copy_from_slice(&marker.to_be_bytes());
    Hash384(bytes)
}

fn fill(cache: &NodeCache, markers: std::ops::Range<u16>) {
    for marker in markers {
        cache.put(id(marker), Arc::new(marker.to_be_bytes().to_vec()));
    }
}

#[test]
fn a_full_cache_keeps_the_previous_generation_instead_of_going_cold() {
    let cache = NodeCache::new(8, 64, 0);
    fill(&cache, 0..8);
    assert_eq!(cache.len(), 8);
    assert_eq!(cache.get(id(7)).as_deref(), Some(&vec![0, 7]));
    assert_eq!(cache.get(id(0)).as_deref(), Some(&vec![0, 0]));
}

#[test]
fn a_node_still_in_use_moves_forward_and_the_rest_ages_out() {
    let cache = NodeCache::new(8, 64, 0);
    fill(&cache, 0..5);
    assert_eq!(cache.get(id(0)).as_deref(), Some(&vec![0, 0]));
    fill(&cache, 5..8);
    assert!(
        cache.get(id(0)).is_some(),
        "the node read after the turnover was carried over"
    );
    assert!(
        cache.get(id(1)).is_none(),
        "an unread node of the oldest generation is gone"
    );
    assert!(cache.len() <= 8);
}

#[test]
fn warming_takes_a_whole_batch_of_fresh_nodes() {
    let cache = NodeCache::new(64, 64, 0);
    cache.put_all([(id(1), &[1_u8, 2][..]), (id(2), &[3_u8][..])]);
    assert_eq!(cache.get(id(1)).as_deref(), Some(&vec![1, 2]));
    assert_eq!(cache.get(id(2)).as_deref(), Some(&vec![3]));
}

#[test]
fn a_byte_limited_cache_retires_cold_entries() {
    let cache = NodeCache::new(8, 8, 0);
    for marker in 0..3 {
        cache.put(id(marker), Arc::new(vec![marker as u8; 4]));
    }

    assert_eq!(cache.cached_bytes(), 8);
    assert!(cache.get(id(0)).is_none());
    assert!(cache.get(id(1)).is_some());
    assert!(cache.get(id(2)).is_some());
}

#[test]
fn an_oversized_node_falls_back_to_storage() {
    let cache = NodeCache::new(8, 8, 0);
    let bytes = [7_u8; 5];
    cache.put_all([(id(1), &bytes[..])]);

    assert!(cache.get(id(1)).is_none());
    assert_eq!(cache.cached_bytes(), 0);
}

/// A branch at `depth`, as its encoding begins; the rest of the node does not matter here.
fn branch_at(depth: u16) -> Arc<Vec<u8>> {
    let mut bytes = vec![1_u8];
    bytes.extend_from_slice(&depth.to_be_bytes());
    bytes.extend_from_slice(&[0; 13]);
    Arc::new(bytes)
}

#[test]
fn shallow_nodes_outlast_the_generations_until_forgotten() {
    let cache = NodeCache::new(8, 1024, 0).with_shallow_part(64, SHALLOW_NODE_DEPTH);
    cache.put(id(1_000), branch_at(SHALLOW_NODE_DEPTH));
    cache.put(id(1_001), branch_at(SHALLOW_NODE_DEPTH + 1));
    fill(&cache, 0..40);
    assert_eq!(cache.shallow_len(), 1);
    assert!(cache.get(id(1_000)).is_some(), "a shallow node stays");
    assert!(cache.get(id(1_001)).is_none(), "a deeper one aged out");
    cache.forget(&[id(1_000)]);
    assert_eq!(cache.shallow_len(), 0);
    assert!(cache.get(id(1_000)).is_none());
}

#[test]
fn a_full_shallow_part_starts_over() {
    let cache = NodeCache::new(8, 1024, 0).with_shallow_part(48, SHALLOW_NODE_DEPTH);
    for marker in 0..3 {
        cache.put(id(marker), branch_at(2));
    }
    assert_eq!(cache.shallow_len(), 3);
    cache.put(id(3), branch_at(2));
    assert_eq!(cache.shallow_len(), 1);
    assert!(cache.get(id(3)).is_some());
    assert!(cache.get(id(0)).is_none());
}

#[test]
fn without_a_shallow_part_every_node_takes_the_generations() {
    let cache = NodeCache::new(8, 1024, 0);
    cache.put(id(1), branch_at(1));
    assert_eq!(cache.shallow_len(), 0);
    assert!(cache.get(id(1)).is_some());
}
