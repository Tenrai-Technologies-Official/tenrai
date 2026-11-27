use crate::patricia::*;
use std::collections::BTreeMap;

const DOMAIN: &[u8] = b"TRAI_PATRICIA_TEST";
const VALUE_BYTES: usize = 4_096;
const CONFIG: PatriciaConfig = PatriciaConfig::new(DOMAIN, VALUE_BYTES as u32);

fn key(index: u64) -> Key {
    *sha384_domain_hash(DOMAIN, &[&index.to_be_bytes()]).as_bytes()
}

fn adversarial_key(index: u64) -> Key {
    let mut bytes = [0xaa_u8; KEY_BYTES];
    bytes[KEY_BYTES - 8..].copy_from_slice(&index.to_be_bytes());
    bytes
}

fn value(index: u64) -> Vec<u8> {
    vec![index as u8; 230]
}

#[test]
fn insertion_order_does_not_change_the_root() {
    let mut forward = PatriciaMap::new(CONFIG);
    let mut backward = PatriciaMap::new(CONFIG);
    for index in 0..64_u64 {
        forward.put(key(index), value(index), 1).unwrap();
    }
    for index in (0..64_u64).rev() {
        backward.put(key(index), value(index), 1).unwrap();
    }
    assert_eq!(forward.root(), backward.root());
}

#[test]
fn distinct_content_yields_distinct_roots() {
    let mut base = PatriciaMap::new(CONFIG);
    let mut changed_value = PatriciaMap::new(CONFIG);
    let mut changed_key = PatriciaMap::new(CONFIG);
    for index in 0..16_u64 {
        base.put(key(index), value(index), 1).unwrap();
        changed_value.put(key(index), value(index), 1).unwrap();
        changed_key.put(key(index), value(index), 1).unwrap();
    }
    changed_value.put(key(3), value(99), 1).unwrap();
    changed_key.put(key(1_000), value(1), 1).unwrap();

    assert_ne!(base.root(), changed_value.root());
    assert_ne!(base.root(), changed_key.root());
    assert_ne!(changed_value.root(), changed_key.root());
}

#[test]
fn node_kinds_are_domain_separated() {
    let child = Child::new(Hash384([7; 48]), 1);
    let path = key(1);
    let leaf = leaf_hash(DOMAIN, &path, &[9; 48], 1);
    let branch = branch_hash(DOMAIN, 0, child, child);
    let extension = extension_hash(DOMAIN, 0, 8, &path, child).unwrap();
    assert_ne!(leaf, branch);
    assert_ne!(leaf, extension);
    assert_ne!(branch, extension);
    assert_ne!(empty_root(DOMAIN), leaf);
}

#[test]
fn extension_binds_span_and_path() {
    let child = Child::new(Hash384([7; 48]), 1);
    let path = key(1);
    let mut other = path;
    set_key_bit(&mut other, 5, !key_bit(&path, 5));

    assert_ne!(
        extension_hash(DOMAIN, 0, 8, &path, child).unwrap(),
        extension_hash(DOMAIN, 0, 8, &other, child).unwrap()
    );
    assert_ne!(
        extension_hash(DOMAIN, 0, 8, &path, child).unwrap(),
        extension_hash(DOMAIN, 0, 9, &path, child).unwrap()
    );
    assert_ne!(
        extension_hash(DOMAIN, 1, 8, &path, child).unwrap(),
        extension_hash(DOMAIN, 0, 8, &path, child).unwrap()
    );
    assert_eq!(
        extension_hash(DOMAIN, 0, 0, &path, child),
        Err(MapError::ZeroLengthExtension)
    );
    assert_eq!(
        extension_hash(DOMAIN, 380, 8, &path, child),
        Err(MapError::DepthOutOfRange)
    );
}

#[test]
fn bits_outside_the_span_do_not_change_the_extension() {
    let child = Child::new(Hash384([7; 48]), 1);
    let path = key(1);
    let mut noisy = path;
    set_key_bit(&mut noisy, 300, !key_bit(&path, 300));
    assert_eq!(
        extension_hash(DOMAIN, 0, 16, &path, child).unwrap(),
        extension_hash(DOMAIN, 0, 16, &noisy, child).unwrap()
    );
}

fn built(indices: &[u64]) -> PatriciaMap {
    let mut map = PatriciaMap::new(CONFIG);
    for index in indices {
        map.put(key(*index), value(*index), 1).unwrap();
    }
    map
}

#[test]
fn delete_restores_the_root_of_the_smaller_map() {
    for removed in [0_u64, 1, 7, 31, 63] {
        let survivors: Vec<u64> = (0..64_u64).filter(|index| *index != removed).collect();
        let expected = built(&survivors);

        let mut map = built(&(0..64_u64).collect::<Vec<_>>());
        assert!(map.remove(key(removed)).unwrap());
        assert_eq!(
            map.root(),
            expected.root(),
            "deleting {removed} did not reproduce the canonical smaller map"
        );
    }
}

#[test]
fn deleting_every_key_returns_the_empty_root() {
    let mut map = built(&(0..48_u64).collect::<Vec<_>>());
    for index in 0..48_u64 {
        assert!(map.remove(key(index)).unwrap());
    }
    assert_eq!(map.root(), empty_root(DOMAIN));

    let mut reverse = built(&(0..48_u64).collect::<Vec<_>>());
    for index in (0..48_u64).rev() {
        assert!(reverse.remove(key(index)).unwrap());
    }
    assert_eq!(reverse.root(), empty_root(DOMAIN));
}

#[test]
fn removing_an_absent_key_changes_nothing() {
    let mut map = built(&(0..32_u64).collect::<Vec<_>>());
    let before = map.root();
    assert!(!map.remove(key(9_999)).unwrap());
    assert_eq!(map.root(), before);
    assert!(map.remove(key(5)).unwrap());
    assert!(!map.remove(key(5)).unwrap());
}

#[test]
fn mixed_histories_reach_one_canonical_root() {
    let target: Vec<u64> = (0..40_u64).filter(|index| index % 3 != 0).collect();
    let expected = built(&target).root();

    let mut churned = built(&(0..40_u64).collect::<Vec<_>>());
    for index in (0..40_u64).filter(|index| index % 3 == 0) {
        assert!(churned.remove(key(index)).unwrap());
    }
    assert_eq!(churned.root(), expected);

    let mut interleaved = PatriciaMap::new(CONFIG);
    for index in 0..40_u64 {
        interleaved.put(key(index), value(index), 1).unwrap();
        if index % 3 == 0 {
            assert!(interleaved.remove(key(index)).unwrap());
        }
    }
    assert_eq!(interleaved.root(), expected);

    let mut rewritten = built(&target);
    for index in &target {
        rewritten.put(key(*index), value(*index + 7), 1).unwrap();
        rewritten.put(key(*index), value(*index), 1).unwrap();
    }
    assert_eq!(rewritten.root(), expected);
}

#[test]
fn adversarial_prefixes_split_and_merge_canonically() {
    let build = |keys: &[u64]| {
        let mut map = PatriciaMap::new(CONFIG);
        for index in keys {
            map.put(adversarial_key(*index), value(*index), 1).unwrap();
        }
        map
    };

    let expected = build(&[1_u64, 2, 4]).root();
    let mut map = build(&[1_u64, 2, 3, 4]);
    assert!(map.remove(adversarial_key(3)).unwrap());
    assert_eq!(map.root(), expected);

    let mut reversed = build(&[4_u64, 3, 2, 1]);
    assert!(reversed.remove(adversarial_key(3)).unwrap());
    assert_eq!(reversed.root(), expected);

    let mut single = build(&[1_u64, 2]);
    assert!(single.remove(adversarial_key(2)).unwrap());
    assert_eq!(single.root(), build(&[1_u64]).root());
}

#[test]
fn no_extension_directly_parents_another_extension() {
    let mut map = built(&(0..80_u64).collect::<Vec<_>>());
    for index in (0..80_u64).step_by(3) {
        map.remove(key(index)).unwrap();
    }
    for index in 200..240_u64 {
        map.put(adversarial_key(index), value(index), 1).unwrap();
    }
    assert_eq!(map.chained_extension_count(), 0);
    assert_eq!(map.zero_length_extension_count(), 0);
}

#[test]
fn reachable_nodes_are_content_addressed_and_bounded() {
    let mut store = MemoryNodeStore::default();
    let mut map = StateMap::new(CONFIG);
    for index in 0..8_u64 {
        let update = map
            .insert(&store, key(index), MapValue::new(value(index), 1))
            .unwrap();
        let next = map.apply(&update).unwrap();
        store.apply(&map, update).unwrap();
        map = next;
    }

    let nodes = map
        .reachable_nodes(&store, WalkLimits::new(128, 128))
        .unwrap();
    assert!(!nodes.is_empty());
    assert!(nodes.windows(2).all(|pair| pair[0].0 < pair[1].0));
    for (id, bytes) in &nodes {
        assert_eq!(store.node_bytes(*id), Some(bytes.as_slice()));
    }
    assert_eq!(
        map.reachable_nodes(&store, WalkLimits::new(1, 128)),
        Err(MapError::ValidationLimit)
    );
}

#[test]
fn streaming_reachable_nodes_match_collection_and_propagate_errors() {
    let mut store = MemoryNodeStore::default();
    let mut map = StateMap::new(CONFIG);
    for index in 0..8_u64 {
        let update = map
            .insert(&store, key(index), MapValue::new(value(index), 1))
            .unwrap();
        let next = map.apply(&update).unwrap();
        store.apply(&map, update).unwrap();
        map = next;
    }

    let expected = map
        .reachable_nodes(&store, WalkLimits::new(128, 128))
        .unwrap();
    let mut streamed = BTreeMap::new();
    let stats = map
        .visit_reachable_nodes(&store, WalkLimits::new(128, 128), |id, bytes| {
            streamed.insert(id, bytes);
            Ok::<(), ()>(())
        })
        .unwrap();
    assert_eq!(expected, streamed.into_iter().collect::<Vec<_>>());
    assert_eq!(stats.node_count(), expected.len());

    assert!(matches!(
        map.visit_reachable_nodes(&store, WalkLimits::new(128, 128), |_, _| {
            Err::<(), _>("stop")
        }),
        Err(WalkError::Visitor("stop"))
    ));
    assert!(matches!(
        map.visit_reachable_nodes(&store, WalkLimits::new(1, 128), |_, _| Ok::<(), ()>(())),
        Err(WalkError::Map(MapError::ValidationLimit))
    ));
}
