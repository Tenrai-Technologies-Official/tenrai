use crate::tenq::*;
use std::time::Instant;

const CHAIN: [u8; 48] = [0x21; 48];
const EPOCH: u32 = 0;

fn preimage(nonce: u64) -> [u8; POW_PREIMAGE_BYTES] {
    let mut pre = [0_u8; POW_PREIMAGE_BYTES];
    pre[0..11].copy_from_slice(b"TRAI_POW_V1");
    pre[OFF_CHAIN..OFF_CHAIN + 48].copy_from_slice(&CHAIN);
    pre[OFF_ALGO] = ALGORITHM_ID;
    pre[OFF_NONCE..OFF_NONCE + 8].copy_from_slice(&nonce.to_le_bytes());
    pre
}

fn percentile(sorted: &[u128], hundredths: usize) -> u128 {
    if sorted.is_empty() {
        return 0;
    }
    let at = (sorted.len() * hundredths / 100).min(sorted.len() - 1);
    sorted[at]
}

fn report(what: &str, mut micros: Vec<u128>) {
    micros.sort_unstable();
    let total: u128 = micros.iter().sum();
    let count = micros.len() as u128;
    println!(
        "{what}, {count} evaluations: mean {} us, p50 {} us, p95 {} us, {} per second",
        total / count.max(1),
        percentile(&micros, 50),
        percentile(&micros, 95),
        1_000_000 * count / total.max(1),
    );
}

#[test]
#[ignore = "measurement; run with --release --ignored --test-threads=1"]
fn production_profile_costs() {
    let p = profile(PROFILE_PROD2G).expect("the production profile");
    println!(
        "\nprofile prod2g: cache {} MiB, dataset {} MiB, {} reads per node, {} rounds",
        (1_usize << p.cache_log2_bytes) >> 20,
        (1_usize << p.dataset_log2_bytes) >> 20,
        p.node_reads,
        p.rounds,
    );

    let started = Instant::now();
    let seed = epoch_seed(PROFILE_PROD2G, &CHAIN, EPOCH).expect("an epoch seed");
    let cache = make_cache(PROFILE_PROD2G, &CHAIN, EPOCH).expect("a cache");
    println!("cache built in {} ms", started.elapsed().as_millis());

    let sample = 512_u32;
    let mut item = [0_u32; ITEM_WORDS];
    let started = Instant::now();
    for index in 0..sample {
        dataset_item(&p, &cache, &seed, index, &mut item);
    }
    let per_item = started.elapsed().as_nanos() / u128::from(sample);
    let items = (p.dataset_words() / ITEM_WORDS) as u128;
    println!(
        "dataset item {per_item} ns, the whole dataset {} s on one thread",
        per_item * items / 1_000_000_000,
    );

    let light = (0..32)
        .map(|nonce| {
            let started = Instant::now();
            let value = evaluate_light(PROFILE_PROD2G, &preimage(nonce), &seed, &cache);
            std::hint::black_box(value.expect("a work value"));
            started.elapsed().as_micros()
        })
        .collect();
    report("light path", light);
}

/// The dataset built on `threads` threads.
pub(super) fn parallel_dataset(cache: &[u32], seed: &[u8; 64], threads: usize) -> Vec<u32> {
    let p = profile(PROFILE_PROD2G).expect("the production profile");
    let mut dataset = vec![0_u32; p.dataset_words()];
    let items = p.dataset_words() / ITEM_WORDS;
    let per = items.div_ceil(threads);
    std::thread::scope(|scope| {
        for (slot, chunk) in dataset.chunks_mut(per * ITEM_WORDS).enumerate() {
            scope.spawn(move || {
                let (part, _) = chunk.as_chunks_mut::<ITEM_WORDS>();
                for (offset, item) in part.iter_mut().enumerate() {
                    dataset_item(&p, cache, seed, (slot * per + offset) as u32, item);
                }
            });
        }
    });
    dataset
}

#[test]
#[ignore = "measurement; run with --release --ignored --test-threads=1"]
fn miner_path_costs() {
    let threads = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(4);
    let seed = epoch_seed(PROFILE_PROD2G, &CHAIN, EPOCH).expect("an epoch seed");
    let cache = make_cache(PROFILE_PROD2G, &CHAIN, EPOCH).expect("a cache");

    let started = Instant::now();
    let dataset = parallel_dataset(&cache, &seed, threads);
    println!(
        "\ndataset built on {threads} threads in {} s",
        started.elapsed().as_secs(),
    );

    let full = (0..512)
        .map(|nonce| {
            let started = Instant::now();
            let value = evaluate(PROFILE_PROD2G, &preimage(nonce), &seed, &dataset);
            std::hint::black_box(value.expect("a work value"));
            started.elapsed().as_micros()
        })
        .collect();
    report("full path, one thread", full);
}
