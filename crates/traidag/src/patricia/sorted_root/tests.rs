use super::*;
use crate::patricia::{MapValue, MemoryNodeStore, SortedKeyRoot, StateMap, maps::CONSENSUS_MAPS};

const CONFIG: PatriciaConfig = PatriciaConfig::new(b"sorted-root-boundaries", 1);
const MARKER: [u8; 1] = [1];

fn overlay_root(config: PatriciaConfig, keys: &[Key]) -> Hash384 {
    let store = MemoryNodeStore::default();
    let map = StateMap::new(config);
    let mut overlay = map.overlay(&store);
    for key in keys {
        overlay
            .insert(*key, MapValue::new(MARKER.to_vec(), 0))
            .unwrap();
    }
    map.apply(&overlay.finish().unwrap()).unwrap().root()
}

#[test]
fn last_bit_splits_agree_with_the_actual_map_in_every_production_domain() {
    let mut last = [0; 48];
    last[47] = 1;
    let keys = [[0; 48], last];
    for config in CONSENSUS_MAPS {
        let expected = overlay_root(config, &keys);
        assert_eq!(
            root_of_sorted_keys(config, &keys, &MARKER).unwrap(),
            expected
        );
        let mut stream = SortedKeyRoot::new(config, &MARKER);
        for key in keys {
            stream.insert(key).unwrap();
        }
        assert_eq!(stream.root().unwrap(), expected);
    }
}

#[test]
fn all_last_byte_prefixes_match_the_actual_map_and_bounded_stream() {
    let mut keys = Vec::new();
    let mut stream = SortedKeyRoot::new(CONFIG, &MARKER);
    for suffix in 0..=255 {
        let mut key = [0x5a; 48];
        key[47] = suffix;
        keys.push(key);
        stream.insert(key).unwrap();
        if keys.len() < 8 || keys.len().is_multiple_of(31) || keys.len() == 256 {
            let expected = overlay_root(CONFIG, &keys);
            assert_eq!(
                root_of_sorted_keys(CONFIG, &keys, &MARKER).unwrap(),
                expected
            );
            assert_eq!(stream.root().unwrap(), expected);
        }
    }
}

#[test]
fn duplicate_or_decreasing_keys_are_errors_instead_of_ambiguous_roots_or_panics() {
    let low = [0; 48];
    let high = [255; 48];
    assert_eq!(
        root_of_sorted_keys(CONFIG, &[low, low], &MARKER),
        Err(MapError::DuplicateKey)
    );
    assert_eq!(
        root_of_sorted_keys(CONFIG, &[high, low], &MARKER),
        Err(MapError::PathMismatch)
    );
    assert_eq!(
        root_of_sorted_keys(CONFIG, &[low, high, high], &MARKER),
        Err(MapError::DuplicateKey)
    );
    assert_eq!(
        root_of_sorted_keys(CONFIG, &[], &MARKER).unwrap(),
        CONFIG.empty_root()
    );
    assert_eq!(
        root_of_sorted_keys(CONFIG, &[high], &MARKER).unwrap(),
        overlay_root(CONFIG, &[high])
    );
}

#[test]
fn internal_invalid_depth_or_empty_branches_fail_without_indexing_keys() {
    assert_eq!(
        subtree(CONFIG, &[], &MARKER, 0),
        Err(MapError::PathMismatch)
    );
    assert_eq!(
        subtree(CONFIG, &[[0; 48]], &MARKER, KEY_BITS + 1),
        Err(MapError::DepthOutOfRange)
    );
    assert_eq!(
        branch(CONFIG, &[[0; 48]], &MARKER, KEY_BITS),
        Err(MapError::DepthOutOfRange)
    );
    assert_eq!(
        branch(CONFIG, &[[0; 48]], &MARKER, 0),
        Err(MapError::PathMismatch)
    );
}
