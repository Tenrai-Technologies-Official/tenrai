use std::sync::{Mutex, PoisonError};
use tenq::tenq as engine;
use tenrai_traidag::MAX_DATASET_BUILD_THREADS;

const PROGRESS_BATCH_ITEMS: usize = 1024;
const PROGRESS_PERCENT_STEP: usize = 10;

/// None when the memory cannot be allocated.
pub(crate) fn build(
    profile_id: u32,
    cache: &[u32],
    seed: &[u8; 64],
    threads: usize,
    epoch: u32,
) -> Option<Vec<u32>> {
    build_inner(
        profile_id,
        cache,
        seed,
        threads,
        epoch,
        #[cfg(test)]
        &[],
    )
}

fn build_inner(
    profile_id: u32,
    cache: &[u32],
    seed: &[u8; 64],
    threads: usize,
    epoch: u32,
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
    let progress = &Progress {
        epoch,
        total: items,
        items_per_step: items.div_ceil(100 / PROGRESS_PERCENT_STEP),
        completed: Mutex::new(0),
    };
    let per_thread = items.div_ceil(threads) * engine::ITEM_WORDS;
    let mut failed = [false; MAX_DATASET_BUILD_THREADS];
    std::thread::scope(|scope| {
        for (slot, chunk) in dataset.chunks_mut(per_thread).enumerate() {
            let first = slot * per_thread / engine::ITEM_WORDS;
            if spawn_dataset_worker(
                scope,
                move || fill_dataset_chunk(&profile, cache, seed, first, chunk, progress),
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
            fill_dataset_chunk(&profile, cache, seed, first, chunk, progress);
        }
    }
    tracing::info!("TenQ dataset for epoch {epoch}: 100%");
    Some(dataset)
}

struct Progress {
    epoch: u32,
    total: usize,
    items_per_step: usize,
    completed: Mutex<usize>,
}

impl Progress {
    fn advance(&self, count: usize) {
        let mut completed = self
            .completed
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let previous = *completed / self.items_per_step;
        *completed += count;
        let step = *completed / self.items_per_step;
        if step > previous && *completed < self.total {
            let percent = step * PROGRESS_PERCENT_STEP;
            tracing::info!("TenQ dataset for epoch {}: {percent}%", self.epoch);
        }
    }
}

fn fill_dataset_chunk(
    profile: &engine::Profile,
    cache: &[u32],
    seed: &[u8; 64],
    first: usize,
    chunk: &mut [u32],
    progress: &Progress,
) {
    let (items, _) = chunk.as_chunks_mut::<{ engine::ITEM_WORDS }>();
    let mut index = first as u32;
    for batch in items.chunks_mut(PROGRESS_BATCH_ITEMS.min(progress.items_per_step)) {
        for item in batch.iter_mut() {
            engine::dataset_item(profile, cache, seed, index, item);
            index += 1;
        }
        progress.advance(batch.len());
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
