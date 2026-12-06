use super::*;

#[test]
fn a_machine_with_little_free_memory_keeps_the_base_sizes() {
    for free in [0, 2 * GIB, UNSCALED_MEMORY] {
        assert_eq!(StoreCaches::scaled_to(free), StoreCaches::BASE);
    }
    assert_eq!(StoreCaches::BASE.validate(None), Ok(StoreCaches::BASE));
}

#[test]
fn a_third_of_the_free_memory_above_eight_gib_goes_to_the_caches_up_to_seven_gib() {
    // 14 GiB free gives 2 GiB more: half to the shallow part, a quarter to each of the others.
    let caches = StoreCaches::scaled_to(14 * GIB);
    assert_eq!(caches.shallow_trie_cache_bytes, 1_408 * MIB);
    assert_eq!(caches.block_cache_bytes, 1_024 * MIB);
    assert_eq!(caches.decoded_state_cache_bytes, 576 * MIB);
    assert_eq!(caches.shallow_trie_depth, 19);
    assert_eq!(caches.validate(Some(14 * GIB)), Ok(caches));

    let most = StoreCaches::scaled_to(64 * GIB);
    assert_eq!(most, StoreCaches::scaled_to(256 * GIB));
    assert_eq!(
        most.total_bytes(),
        StoreCaches::BASE.total_bytes() + 7 * GIB
    );
    assert_eq!(most.shallow_trie_depth, 21);
    // Odd amounts give whole MiB, which the settings take as they are.
    let odd = StoreCaches::scaled_to(9 * GIB + 12_345);
    assert_eq!(odd.validate(None), Ok(odd));
}

#[test]
fn the_default_depth_grows_one_level_for_each_doubling_of_the_shallow_part() {
    for (mib, depth) in [
        (0, 18),
        (384, 18),
        (767, 18),
        (768, 19),
        (1_536, 20),
        (3_072, 21),
        (6_144, 22),
        (100 * 1024, 22),
    ] {
        assert_eq!(
            StoreCaches::depth_for_shallow(mib * MIB),
            depth,
            "{mib} MiB"
        );
    }
}

#[test]
fn sizes_out_of_range_in_parts_of_a_mib_or_too_large_for_the_free_memory_are_refused() {
    let base = StoreCaches::BASE;
    let refused = [
        StoreCaches {
            block_cache_bytes: 8 * MIB,
            ..base
        },
        StoreCaches {
            decoded_state_cache_bytes: 300 * 1024 * MIB,
            ..base
        },
        StoreCaches {
            shallow_trie_cache_bytes: 384 * MIB + 1,
            ..base
        },
        StoreCaches {
            shallow_trie_depth: 31,
            ..base
        },
    ];
    for caches in refused {
        assert!(caches.validate(None).is_err(), "{caches:?}");
    }
    let no_shallow_part = StoreCaches {
        shallow_trie_cache_bytes: 0,
        shallow_trie_depth: 0,
        ..base
    };
    assert_eq!(no_shallow_part.validate(None), Ok(no_shallow_part));

    let large = StoreCaches {
        block_cache_bytes: 4 * GIB,
        decoded_state_cache_bytes: 4 * GIB,
        shallow_trie_cache_bytes: 2 * GIB,
        shallow_trie_depth: 21,
    };
    assert_eq!(
        large.validate(Some(12 * GIB)),
        Err(StoreCachesError::TooLarge {
            total_mib: 10 * 1024,
            limit_mib: 12 * GIB / 100 * 80 / MIB,
            free_mib: 12 * 1024,
        })
    );
    assert_eq!(large.validate(Some(16 * GIB)), Ok(large));
    assert_eq!(large.validate(None), Ok(large));
}
