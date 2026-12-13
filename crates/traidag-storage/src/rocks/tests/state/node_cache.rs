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

#[test]
fn a_released_shallow_node_is_read_from_the_generations_until_it_ages_out() {
    let cache = NodeCache::new(8, 1024, 0).with_shallow_part(64, SHALLOW_NODE_DEPTH);
    cache.put(id(1_000), branch_at(2));
    cache.demote(&[id(1_000)]);
    assert_eq!(
        cache.shallow_len(),
        0,
        "the shallow part keeps live nodes only"
    );
    fill(&cache, 0..4);
    assert!(
        cache.get(id(1_000)).is_some(),
        "a reader of the state before still finds it"
    );
    assert_eq!(cache.shallow_len(), 0, "a read does not bring it back");
    fill(&cache, 4..40);
    assert!(cache.get(id(1_000)).is_none(), "it aged out");
}

#[test]
fn many_nodes_go_in_a_few_at_a_time() {
    let cache = NodeCache::new(10_000, 1 << 20, 0);
    cache.put_owned((0..3_000).map(|marker| {
        if marker == 2_000 {
            assert!(cache.get(id(0)).is_some());
        }
        (id(marker), vec![1_u8; 8])
    }));
    assert!((0..3_000).all(|marker| cache.get(id(marker)).is_some()));
}

#[test]
fn a_deleted_node_leaves_every_part_of_the_cache() {
    let cache = NodeCache::new(8, 1024, 0).with_shallow_part(64, SHALLOW_NODE_DEPTH);
    cache.put(id(1_000), branch_at(2));
    cache.put(id(1_001), branch_at(2));
    cache.demote(&[id(1_000)]);
    fill(&cache, 0..4);
    cache.forget(&[id(1_000), id(1_001)]);
    assert!(cache.get(id(1_000)).is_none());
    assert!(cache.get(id(1_001)).is_none());
    assert_eq!(cache.shallow_len(), 0);
}

/// IDs spread over every shard the way hashes do: the shard comes from the first two bytes.
fn spread(index: u32) -> Hash384 {
    let mut bytes = [0; 48];
    bytes[..4].copy_from_slice(&index.to_le_bytes());
    Hash384(bytes)
}

#[test]
fn a_cache_split_into_shards_keeps_finds_and_forgets_every_node() {
    let cache = NodeCache::new(1 << 22, 1 << 30, 0);
    let nodes = (0..20_000_u32).map(|index| (spread(index), index.to_le_bytes().to_vec()));
    cache.put_owned(nodes);
    assert_eq!(cache.len(), 20_000);
    assert!((0..20_000_u32).all(|index| {
        cache.get(spread(index)).as_deref() == Some(&index.to_le_bytes().to_vec())
    }));
    let forgotten: Vec<_> = (0..1_000_u32).map(spread).collect();
    cache.forget(&forgotten);
    assert!(forgotten.iter().all(|id| cache.get(*id).is_none()));
    assert_eq!(cache.len(), 19_000);
}

#[test]
fn shallow_capacity_is_checked_per_shard_before_preloading() {
    let cache = NodeCache::new(1 << 22, 1 << 30, 0).with_shallow_part(32_000, SHALLOW_NODE_DEPTH);
    let spread_out = [spread(0), spread(1)];
    let together = [spread(0), spread(32)];
    assert!(cache.shallow_room_for(&spread_out, 900, 90));
    assert!(cache.shallow_room_for(&together, 450, 90));
    assert!(!cache.shallow_room_for(&together, 451, 90));
    assert!(!cache.shallow_room_for(&together, usize::MAX, 90));
}

#[test]
fn a_shallow_part_split_into_shards_holds_what_one_part_would() {
    let cache = NodeCache::new(1 << 22, 1 << 30, 0).with_shallow_part(1 << 26, SHALLOW_NODE_DEPTH);
    let nodes = (0..4_096_u32).map(|index| (spread(index), branch_at(3).as_ref().clone()));
    cache.put_owned(nodes);
    assert_eq!(cache.shallow_len(), 4_096);
    let demoted: Vec<_> = (0..100_u32).map(spread).collect();
    cache.demote(&demoted);
    assert_eq!(cache.shallow_len(), 3_996);
    assert!(
        demoted.iter().all(|id| cache.get(*id).is_some()),
        "demoted nodes stay in the generations"
    );
}
