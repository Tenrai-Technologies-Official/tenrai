use crate::tenq::*;

const CHAIN: [u8; 48] = [0x21; 48];

fn preimage(fill: u8) -> [u8; POW_PREIMAGE_BYTES] {
    let mut pre = [fill; POW_PREIMAGE_BYTES];
    pre[0..11].copy_from_slice(b"TRAI_POW_V1");
    pre[OFF_CHAIN..OFF_CHAIN + 48].copy_from_slice(&CHAIN);
    pre[OFF_ALGO] = ALGORITHM_ID;
    pre
}

/// Ordinary preimages, saturated bytes, boundary nonces and edge flips in every bound field.
fn vectors() -> Vec<[u8; POW_PREIMAGE_BYTES]> {
    let mut out = Vec::new();
    for fill in [0x00_u8, 0xff, 0x5a, 0xa5] {
        out.push(preimage(fill));
    }
    for nonce in [0_u64, 1, u64::MAX, u64::MAX - 1, 1 << 63] {
        let mut pre = preimage(0);
        pre[OFF_NONCE..OFF_NONCE + 8].copy_from_slice(&nonce.to_le_bytes());
        out.push(pre);
    }
    for extranonce in [0_u64, 1, u64::MAX] {
        let mut pre = preimage(0xff);
        pre[OFF_EXTRANONCE..OFF_EXTRANONCE + 8].copy_from_slice(&extranonce.to_le_bytes());
        out.push(pre);
    }
    // The chain field picks the epoch seed, so it stays.
    for offset in [
        OFF_WORKREF,
        OFF_WORKREF + 47,
        OFF_NONCE,
        OFF_NONCE + 31,
        OFF_EXTRANONCE,
        OFF_EXTRANONCE + 31,
        POW_PREIMAGE_BYTES - 1,
    ] {
        let mut pre = preimage(0x3c);
        pre[offset] ^= 0x80;
        out.push(pre);
    }
    out
}

fn agrees(profile_id: u32, epoch: u32) {
    let seed = epoch_seed(profile_id, &CHAIN, epoch).expect("an epoch seed");
    let cache = make_cache(profile_id, &CHAIN, epoch).expect("a cache");
    let dataset = make_dataset(profile_id, &cache, &seed).expect("a dataset");

    let mut inputs = vectors();
    inputs.sort_unstable();
    inputs.dedup();

    let mut seen = Vec::new();
    for pre in inputs.iter() {
        let full = evaluate(profile_id, pre, &seed, &dataset).expect("the full path");
        let light = evaluate_light(profile_id, pre, &seed, &cache).expect("the light path");
        assert_eq!(full, light, "the light and full paths disagree");
        seen.push(full);
    }
    seen.sort_unstable();
    seen.dedup();
    assert_eq!(
        seen.len(),
        inputs.len(),
        "distinct inputs must have distinct values"
    );
}

#[test]
fn the_two_paths_agree_on_the_test_profile() {
    agrees(PROFILE_TEST, 7);
}

#[test]
fn the_two_paths_agree_across_epochs() {
    for epoch in [0_u32, 1, 41] {
        agrees(PROFILE_TEST, epoch);
    }
}

#[test]
#[ignore = "64 MiB dataset at 256 rounds; run with --release --ignored"]
fn the_two_paths_agree_on_the_bench_profile() {
    agrees(PROFILE_BENCH, 3);
}

#[test]
fn both_paths_refuse_the_same_malformed_preimage() {
    let seed = epoch_seed(PROFILE_TEST, &CHAIN, 7).unwrap();
    let cache = make_cache(PROFILE_TEST, &CHAIN, 7).unwrap();
    let dataset = make_dataset(PROFILE_TEST, &cache, &seed).unwrap();

    let mut pre = preimage(0);
    pre[OFF_ALGO] = ALGORITHM_ID ^ 1;
    assert!(evaluate(PROFILE_TEST, &pre, &seed, &dataset).is_none());
    assert!(evaluate_light(PROFILE_TEST, &pre, &seed, &cache).is_none());

    let mut pre = preimage(0);
    pre[0] ^= 1;
    assert!(evaluate(PROFILE_TEST, &pre, &seed, &dataset).is_none());
    assert!(evaluate_light(PROFILE_TEST, &pre, &seed, &cache).is_none());
}

#[test]
fn a_dataset_of_the_wrong_size_is_refused() {
    let seed = epoch_seed(PROFILE_TEST, &CHAIN, 7).unwrap();
    let cache = make_cache(PROFILE_TEST, &CHAIN, 7).unwrap();
    let mut dataset = make_dataset(PROFILE_TEST, &cache, &seed).unwrap();
    dataset.truncate(dataset.len() - 32);
    assert!(
        evaluate(PROFILE_TEST, &preimage(0), &seed, &dataset).is_none(),
        "a short dataset must not silently produce a value"
    );
}

#[test]
#[ignore = "builds a 2 GiB dataset; run with --release --ignored --test-threads=1"]
fn the_two_paths_agree_on_the_production_profile() {
    let seed = epoch_seed(PROFILE_PROD2G, &CHAIN, 0).expect("an epoch seed");
    let cache = make_cache(PROFILE_PROD2G, &CHAIN, 0).expect("a cache");
    let threads = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(4);
    let dataset = super::cost::parallel_dataset(&cache, &seed, threads);

    for pre in vectors() {
        let full = evaluate(PROFILE_PROD2G, &pre, &seed, &dataset).expect("the full path");
        let light = evaluate_light(PROFILE_PROD2G, &pre, &seed, &cache).expect("the light path");
        assert_eq!(full, light, "the production paths disagree");
    }
}

#[test]
fn a_dataset_in_parts_hashes_like_one_slice() {
    let seed = epoch_seed(PROFILE_TEST, &CHAIN, 0).unwrap();
    let cache = make_cache(PROFILE_TEST, &CHAIN, 0).unwrap();
    let dataset = make_dataset(PROFILE_TEST, &cache, &seed).unwrap();
    let (low, high) = dataset.split_at(dataset.len() / 2);
    for pre in vectors() {
        let parts = evaluate_nodes(PROFILE_TEST, &pre, &seed, |index, node| {
            let at = index as usize * NODE_WORDS;
            let part = if at < low.len() {
                &low[at..]
            } else {
                &high[at - low.len()..]
            };
            node.copy_from_slice(&part[..NODE_WORDS]);
        });
        assert_eq!(parts, evaluate(PROFILE_TEST, &pre, &seed, &dataset));
    }
}
