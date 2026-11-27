use tenq::tenq as engine;
use tenrai_traidag::MAX_DATASET_BUILD_THREADS;

/// None when the memory cannot be allocated.
pub(crate) fn build(
    profile_id: u32,
    cache: &[u32],
    seed: &[u8; 64],
    threads: usize,
) -> Option<Vec<u32>> {
    build_inner(
        profile_id,
        cache,
        seed,
        threads,
        #[cfg(test)]
        &[],
    )
}

fn build_inner(
    profile_id: u32,
    cache: &[u32],
    seed: &[u8; 64],
    threads: usize,
    #[cfg(test)] failed_spawns: &[usize],
) -> Option<Vec<u32>> {
    let profile = engine::profile(profile_id)?;
    let words = profile.dataset_words();
    if cache.len() != profile.cache_words() {
        return None;
    }
    let items = words / engine::ITEM_WORDS;
    let threads = threads.clamp(1, MAX_DATASET_BUILD_THREADS).min(items);
    let mut dataset = Vec::new();
    dataset.try_reserve_exact(words).ok()?;
    dataset.resize(words, 0);
    let per_thread = items.div_ceil(threads) * engine::ITEM_WORDS;
    let mut failed = [false; MAX_DATASET_BUILD_THREADS];
    std::thread::scope(|scope| {
        for (slot, chunk) in dataset.chunks_mut(per_thread).enumerate() {
            let first = slot * per_thread / engine::ITEM_WORDS;
            if spawn_dataset_worker(
                scope,
                move || fill_dataset_chunk(&profile, cache, seed, first, chunk),
                #[cfg(test)]
                failed_spawns.contains(&slot),
            )
            .is_err()
            {
                failed[slot] = true;
            }
        }
    });
    // All started workers have joined before failed spans are borrowed again.
    for (slot, chunk) in dataset.chunks_mut(per_thread).enumerate() {
        if failed[slot] {
            let first = slot * per_thread / engine::ITEM_WORDS;
            fill_dataset_chunk(&profile, cache, seed, first, chunk);
        }
    }
    Some(dataset)
}

fn fill_dataset_chunk(
    profile: &engine::Profile,
    cache: &[u32],
    seed: &[u8; 64],
    first: usize,
    chunk: &mut [u32],
) {
    let (items, _) = chunk.as_chunks_mut::<{ engine::ITEM_WORDS }>();
    for (offset, item) in items.iter_mut().enumerate() {
        engine::dataset_item(profile, cache, seed, (first + offset) as u32, item);
    }
}

fn spawn_dataset_worker<'scope, 'env: 'scope>(
    scope: &'scope std::thread::Scope<'scope, 'env>,
    work: impl FnOnce() + Send + 'scope,
    #[cfg(test)] reject: bool,
) -> std::io::Result<std::thread::ScopedJoinHandle<'scope, ()>> {
    #[cfg(test)]
    if reject {
        return Err(std::io::ErrorKind::WouldBlock.into());
    }
    std::thread::Builder::new().spawn_scoped(scope, work)
}

#[cfg(test)]
#[path = "tests/dataset.rs"]
mod tests;
