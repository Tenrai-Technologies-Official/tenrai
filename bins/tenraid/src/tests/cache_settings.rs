use super::*;

const GIB: u64 = 1024 * MIB;

fn settings(json: &str) -> CacheSettings {
    serde_json::from_str(json).unwrap()
}

#[test]
fn without_settings_the_caches_follow_the_free_memory_and_the_preload_runs() {
    let choice = resolve(None, Some(20 * GIB)).unwrap();
    assert_eq!(choice.caches, StoreCaches::scaled_to(20 * GIB));
    assert!(!choice.configured && choice.preload);
    // Without a reading of the free memory the node keeps the base sizes.
    assert_eq!(resolve(None, None).unwrap().caches, StoreCaches::BASE);
}

#[test]
fn a_zero_shallow_cache_starts_no_preload_or_checkpoint_threads() {
    for json in [
        r#"{"shallow_trie_cache_mib": 0}"#,
        r#"{"shallow_trie_cache_mib": 0, "shallow_trie_preload": true}"#,
    ] {
        let choice = resolve(Some(&settings(json)), Some(8 * GIB)).unwrap();
        assert_eq!(choice.caches.shallow_trie_cache_bytes, 0);
        assert!(!choice.preload);
    }
}

#[test]
fn set_sizes_replace_the_defaults_and_a_shallow_size_brings_its_depth() {
    let set = settings(
        r#"{"block_cache_mib": 2048, "shallow_trie_cache_mib": 3072, "shallow_trie_preload": false}"#,
    );
    let choice = resolve(Some(&set), Some(20 * GIB)).unwrap();
    let defaults = StoreCaches::scaled_to(20 * GIB);
    assert_eq!(
        choice.caches,
        StoreCaches {
            block_cache_bytes: 2048 * MIB,
            decoded_state_cache_bytes: defaults.decoded_state_cache_bytes,
            shallow_trie_cache_bytes: 3072 * MIB,
            shallow_trie_depth: 21,
        }
    );
    assert!(choice.configured && !choice.preload);

    let depth = settings(r#"{"shallow_trie_cache_mib": 3072, "shallow_trie_depth": 19}"#);
    let choice = resolve(Some(&depth), Some(20 * GIB)).unwrap();
    assert_eq!(choice.caches.shallow_trie_depth, 19);
}

#[test]
fn settings_out_of_range_too_large_or_unknown_are_refused() {
    for json in [
        r#"{"block_cache_mib": 4}"#,
        r#"{"decoded_state_cache_mib": 0}"#,
        r#"{"shallow_trie_depth": 31}"#,
        r#"{"block_cache_mib": 16384, "decoded_state_cache_mib": 16384}"#,
    ] {
        assert!(
            resolve(Some(&settings(json)), Some(32 * GIB)).is_err(),
            "{json}"
        );
    }
    assert!(serde_json::from_str::<CacheSettings>(r#"{"block_cache": 512}"#).is_err());
    // Without a reading of the free memory only the ranges are checked.
    let large = settings(r#"{"block_cache_mib": 16384, "decoded_state_cache_mib": 16384}"#);
    assert!(resolve(Some(&large), None).is_ok());
}
