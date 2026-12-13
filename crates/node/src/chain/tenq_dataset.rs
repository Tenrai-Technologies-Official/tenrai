use super::{
    bootstrap::ChainStoreError,
    engine::{CutEngine, SharedCutEngine},
    work_pool::WorkPoolError,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use tenrai_primitives::params::node::TENQ_SPARE_MEMORY_BYTES;
use tenrai_traidag::{
    MAX_DATASET_BUILD_THREADS, TENQ_EPOCH_HEIGHTS, TenQCache, TenQCacheKey, TenQError, TenQVerifier,
};
use thiserror::Error;
use tokio::task::JoinHandle;
use tracing::Instrument;

mod saved;

const REFRESH_INTERVAL: Duration = Duration::from_secs(30);

/// None where the system does not tell; every dataset is tried then.
type FreeMemory = fn() -> Option<u64>;

fn free_memory() -> Option<u64> {
    tenrai_platform::available_memory_bytes().ok()
}

/// Datasets without room and whether each was only wanted ahead of time, so each is reported once.
type Short = BTreeSet<(TenQCacheKey, bool)>;

/// Local dataset settings for TenQ verification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TenQDatasetSettings {
    pub build_threads: usize,
    pub prefetch_heights: u64,
}

#[derive(Debug, Error)]
pub enum TenQDatasetServiceError {
    #[error("TenQ dataset construction needs between one and {MAX_DATASET_BUILD_THREADS} workers")]
    WorkerRange,
    #[error("TenQ dataset prefetch cannot exceed one epoch")]
    PrefetchRange,
    #[error("the TenQ epoch exceeds the supported range")]
    EpochRange,
    #[error("the cut engine lock was poisoned")]
    LockPoisoned,
    #[error("the TenQ dataset worker stopped unexpectedly")]
    WorkerStopped,
    #[error(transparent)]
    Chain(#[from] ChainStoreError),
    #[error(transparent)]
    Pool(#[from] WorkPoolError),
    #[error(transparent)]
    TenQ(#[from] TenQError),
}

impl TenQDatasetSettings {
    pub fn validate(self) -> Result<(), TenQDatasetServiceError> {
        if !(1..=MAX_DATASET_BUILD_THREADS).contains(&self.build_threads) {
            return Err(TenQDatasetServiceError::WorkerRange);
        }
        if self.prefetch_heights > TENQ_EPOCH_HEIGHTS {
            return Err(TenQDatasetServiceError::PrefetchRange);
        }
        Ok(())
    }
}

/// Starts the local dataset builder.
pub fn spawn_tenq_dataset_service(
    engine: SharedCutEngine,
    settings: TenQDatasetSettings,
) -> Result<JoinHandle<()>, TenQDatasetServiceError> {
    spawn(engine, None, settings)
}

/// Starts the dataset builder of a history check's engine. An epoch the live engine holds a
/// dataset for is shared with it; a dataset of its own is built only while the live node's next
/// one still fits beside it.
pub(crate) fn spawn_history_dataset_service(
    history: SharedCutEngine,
    live: SharedCutEngine,
    settings: TenQDatasetSettings,
) -> Result<JoinHandle<()>, TenQDatasetServiceError> {
    spawn(history, Some(live), settings)
}

fn spawn(
    engine: SharedCutEngine,
    live: Option<SharedCutEngine>,
    settings: TenQDatasetSettings,
) -> Result<JoinHandle<()>, TenQDatasetServiceError> {
    settings.validate()?;
    // Label history-check dataset builds separately from live mining.
    let span = match live {
        Some(_) => tracing::info_span!("history_check"),
        None => tracing::Span::none(),
    };
    Ok(tokio::spawn(
        async move {
            let mut short = Short::new();
            loop {
                if let Err(error) =
                    refresh(&engine, live.as_ref(), settings, free_memory, &mut short).await
                {
                    tracing::warn!(%error, "TenQ dataset refresh failed; retrying");
                }
                tokio::time::sleep(REFRESH_INTERVAL).await;
            }
        }
        .instrument(span),
    ))
}

/// Makes the light caches of the epochs in use before a node begins work admission, outside
/// the engine lock. Work is checked from them until the dataset service has built the full
/// datasets: both checks give the same answer, the light one only takes longer. A restart
/// then no longer waits minutes for a dataset before the node takes part again.
pub async fn prepare_tenq_light_caches(
    engine: SharedCutEngine,
    settings: TenQDatasetSettings,
) -> Result<(), TenQDatasetServiceError> {
    settings.validate()?;
    let missing = {
        let engine = engine
            .read()
            .map_err(|_| TenQDatasetServiceError::LockPoisoned)?;
        required_keys(&engine, settings)?
            .into_iter()
            .filter(|key| engine.pool().epoch_cache(*key).is_none())
            .collect::<Vec<_>>()
    };
    let mut caches = Vec::with_capacity(missing.len());
    for key in missing {
        caches.push(prepare(key).await?);
    }
    let mut engine = engine
        .write()
        .map_err(|_| TenQDatasetServiceError::LockPoisoned)?;
    for cache in caches {
        engine.pool_mut().adopt_epoch_cache(cache)?;
    }
    engine.pool_mut().set_verifier(TenQVerifier::Auto);
    tracing::info!("work is checked from the TenQ light caches until the full datasets are built");
    Ok(())
}

/// Builds the selected epoch datasets before a public node begins work admission.
pub async fn prepare_tenq_datasets(
    engine: SharedCutEngine,
    settings: TenQDatasetSettings,
) -> Result<(), TenQDatasetServiceError> {
    settings.validate()?;
    refresh(&engine, None, settings, free_memory, &mut Short::new()).await
}

/// Work of an epoch whose dataset has no room is checked from the light cache until it fits.
/// Beside a `live` engine that misses a dataset, only the datasets shared with it are kept, so
/// the live node gets the memory first.
async fn refresh(
    engine: &SharedCutEngine,
    live: Option<&SharedCutEngine>,
    settings: TenQDatasetSettings,
    free: FreeMemory,
    short: &mut Short,
) -> Result<(), TenQDatasetServiceError> {
    let live_short = live
        .map(|live| live_misses_dataset(live, settings))
        .transpose()?;
    let live_short = live_short.unwrap_or(false);
    // Skip persistence during replay.
    let saved = match live {
        Some(_) => None,
        None => saved::directory(
            engine
                .read()
                .map_err(|_| TenQDatasetServiceError::LockPoisoned)?
                .chain()
                .database_path(),
        ),
    };
    if live_short {
        let live_sets = live_datasets(live)?;
        let mut engine = engine
            .write()
            .map_err(|_| TenQDatasetServiceError::LockPoisoned)?;
        let shared = shared_keys(&engine, &live_sets);
        engine.pool_mut().release_epoch_datasets(&shared);
    }
    let mut tried = BTreeSet::new();
    loop {
        let (missing, ahead, cached, to_switch) = {
            let engine = engine
                .read()
                .map_err(|_| TenQDatasetServiceError::LockPoisoned)?;
            let missing = missing_datasets(&engine, settings)?;
            let cached = missing
                .iter()
                .copied()
                .filter(|key| engine.pool().epoch_cache(*key).is_some())
                .collect::<BTreeSet<_>>();
            let to_switch = heights_to_switch(&engine)?;
            (missing, ahead_key(&engine, settings)?, cached, to_switch)
        };
        let untried = missing.difference(&tried).copied().collect::<Vec<_>>();

        if untried.is_empty() {
            let mut engine = engine
                .write()
                .map_err(|_| TenQDatasetServiceError::LockPoisoned)?;
            let missing = missing_datasets(&engine, settings)?;
            if !missing.is_subset(&tried) {
                continue;
            }
            let required = required_keys(&engine, settings)?;
            short.retain(|(key, _)| required.contains(key));
            engine.pool_mut().retain_epoch_datasets(required)?;
            let ahead = ahead_key(&engine, settings)?;
            if missing.iter().any(|key| Some(*key) != ahead) {
                engine.pool_mut().set_verifier(TenQVerifier::Auto);
                return Ok(());
            }
            if short.iter().any(|(_, ahead)| !ahead) {
                tracing::info!(
                    "every TenQ dataset in use is built; work is checked with them again"
                );
            }
            short.retain(|(_, ahead)| *ahead);
            engine.pool_mut().set_verifier(TenQVerifier::Full);
            return Ok(());
        }

        {
            // Drop unused datasets before starting the next build.
            let mut engine = engine
                .write()
                .map_err(|_| TenQDatasetServiceError::LockPoisoned)?;
            let required = required_keys(&engine, settings)?;
            short.retain(|(key, _)| required.contains(key));
            engine.pool_mut().retain_epoch_datasets(required)?;
        }

        let mut built = Vec::new();
        for key in untried {
            tried.insert(key);
            if let Some(cache) = live_dataset(live, key)? {
                built.push(cache);
                continue;
            }
            if live_short {
                let reason = "the live node is still missing a dataset of its own";
                report(key, Some(key) == ahead, reason, short);
                if !cached.contains(&key) {
                    built.push(prepare(key).await?);
                }
                continue;
            }
            // The live node keeps room for a fresh cache and dataset of its planned profiles.
            let reserve = live_build_reserve(live, settings)?;
            let holds_cache = cached.contains(&key);
            if let Some(directory) = &saved
                && fits(key, Some(key) == ahead, reserve, free)
                && let Some(cache) = load_saved(directory.clone(), key).await?
            {
                built.push(cache);
                continue;
            }
            let early = Some(key) == ahead;
            if let Some(cache) = build(
                key,
                build_threads(settings, early, to_switch),
                early,
                holds_cache,
                reserve,
                free,
                short,
            )
            .await?
            {
                if let (Some(directory), Some(dataset)) = (&saved, cache.dataset()) {
                    let kept = {
                        let engine = engine
                            .read()
                            .map_err(|_| TenQDatasetServiceError::LockPoisoned)?;
                        required_keys(&engine, settings)?
                    };
                    keep_for_restart(directory.clone(), key, dataset, kept);
                }
                built.push(cache);
            }
        }

        let mut engine = engine
            .write()
            .map_err(|_| TenQDatasetServiceError::LockPoisoned)?;
        for cache in built {
            engine.pool_mut().adopt_epoch_cache(cache)?;
        }
    }
}

/// Reserve one full live build, including its fresh cache, outside the history engine lock.
fn live_build_reserve(
    live: Option<&SharedCutEngine>,
    settings: TenQDatasetSettings,
) -> Result<u64, TenQDatasetServiceError> {
    let Some(live) = live else {
        return Ok(0);
    };
    let live = live
        .read()
        .map_err(|_| TenQDatasetServiceError::LockPoisoned)?;
    let largest = planned_keys(&live, settings)?
        .into_iter()
        .map(|key| {
            key.profile()
                .cache_bytes()
                .saturating_add(key.profile().dataset_bytes())
        })
        .max()
        .unwrap_or(0);
    Ok(largest.saturating_add(TENQ_SPARE_MEMORY_BYTES))
}

fn live_misses_dataset(
    live: &SharedCutEngine,
    settings: TenQDatasetSettings,
) -> Result<bool, TenQDatasetServiceError> {
    let live = live
        .read()
        .map_err(|_| TenQDatasetServiceError::LockPoisoned)?;
    Ok(!missing_datasets(&live, settings)?.is_empty())
}

/// The datasets the live engine holds, read before this engine's lock is taken.
fn live_datasets(
    live: Option<&SharedCutEngine>,
) -> Result<BTreeMap<TenQCacheKey, Arc<Vec<u32>>>, TenQDatasetServiceError> {
    let Some(live) = live else {
        return Ok(BTreeMap::new());
    };
    let live = live
        .read()
        .map_err(|_| TenQDatasetServiceError::LockPoisoned)?;
    Ok(live
        .pool()
        .epoch_caches()
        .filter_map(|cache| Some((cache.key(), cache.dataset()?)))
        .collect())
}

/// The epochs whose dataset this engine shares with the live one.
fn shared_keys(
    engine: &CutEngine,
    live_sets: &BTreeMap<TenQCacheKey, Arc<Vec<u32>>>,
) -> BTreeSet<TenQCacheKey> {
    engine
        .pool()
        .epoch_caches()
        .filter_map(|cache| {
            let held = cache.dataset()?;
            let live = live_sets.get(&cache.key())?;
            Arc::ptr_eq(&held, live).then_some(cache.key())
        })
        .collect()
}

/// The live engine's cache of the epoch, when it holds the dataset.
fn live_dataset(
    live: Option<&SharedCutEngine>,
    key: TenQCacheKey,
) -> Result<Option<TenQCache>, TenQDatasetServiceError> {
    let Some(live) = live else {
        return Ok(None);
    };
    let live = live
        .read()
        .map_err(|_| TenQDatasetServiceError::LockPoisoned)?;
    Ok(live
        .pool()
        .epoch_cache(key)
        .filter(|cache| cache.has_dataset())
        .cloned())
}

/// The epoch's cache, and its dataset when memory allows with `reserve` bytes left over; None
/// when the pool already has it.
async fn build(
    key: TenQCacheKey,
    threads: usize,
    ahead: bool,
    holds_cache: bool,
    reserve: u64,
    free: FreeMemory,
    short: &mut Short,
) -> Result<Option<TenQCache>, TenQDatasetServiceError> {
    let bytes = key.profile().dataset_bytes();
    let needed = needed_bytes(key, ahead, reserve);
    if let Some(free) = free().filter(|free| *free < needed) {
        let reason = format!(
            "it needs {} MiB of free memory, {} MiB are free",
            needed >> 20,
            free >> 20
        );
        report(key, ahead, &reason, short);
        return Ok(if holds_cache {
            None
        } else {
            Some(prepare(key).await?)
        });
    }
    tracing::info!(
        "building the TenQ dataset for epoch {} with {threads} threads",
        key.epoch()
    );
    let started = Instant::now();
    let cache = prepare(key).await?;
    let (sent, built) = tokio::sync::oneshot::channel();
    // Built beside a running node, the dataset yields the CPU to cut and vote work; its build
    // workers inherit the lower priority of this thread of its own.
    std::thread::Builder::new()
        .name("tenq-dataset".into())
        .spawn(move || {
            tenrai_platform::step_back_this_thread();
            let built = cache.build_dataset_parallel(threads);
            let _ = sent.send((cache, built));
        })
        .map_err(|_| TenQDatasetServiceError::WorkerStopped)?;
    let (mut cache, built) = built
        .await
        .map_err(|_| TenQDatasetServiceError::WorkerStopped)?;
    match built {
        Ok(dataset) => {
            cache.attach_shared(dataset)?;
            tracing::info!(
                "TenQ dataset for epoch {} ready after {} s",
                key.epoch(),
                started.elapsed().as_secs()
            );
            Ok(Some(cache))
        }
        Err(TenQError::DatasetAllocation) => {
            let reason = format!("its {} MiB could not be allocated", bytes >> 20);
            report(key, ahead, &reason, short);
            Ok((!holds_cache).then_some(cache))
        }
        Err(error) => Err(error.into()),
    }
}

/// A build allocates a fresh light cache alongside the dataset.
fn needed_bytes(key: TenQCacheKey, ahead: bool, reserve: u64) -> u64 {
    key.profile()
        .dataset_bytes()
        .saturating_add(key.profile().cache_bytes())
        .saturating_add(if ahead { TENQ_SPARE_MEMORY_BYTES } else { 0 })
        .saturating_add(reserve)
}

fn fits(key: TenQCacheKey, ahead: bool, reserve: u64, free: FreeMemory) -> bool {
    free().is_none_or(|free| free >= needed_bytes(key, ahead, reserve))
}

/// Loads a saved dataset and checks samples against a fresh light cache.
async fn load_saved(
    directory: PathBuf,
    key: TenQCacheKey,
) -> Result<Option<TenQCache>, TenQDatasetServiceError> {
    let (sent, loaded) = tokio::sync::oneshot::channel();
    // Lowering priority on a shared blocking worker would affect its next job.
    std::thread::Builder::new()
        .name("tenq-dataset-load".into())
        .spawn(move || {
            tenrai_platform::step_back_this_thread();
            let _ = sent.send(read_saved(&directory, key));
        })
        .map_err(|_| TenQDatasetServiceError::WorkerStopped)?;
    loaded
        .await
        .map_err(|_| TenQDatasetServiceError::WorkerStopped)?
        .map_err(TenQDatasetServiceError::from)
}

fn read_saved(directory: &Path, key: TenQCacheKey) -> Result<Option<TenQCache>, TenQError> {
    let started = Instant::now();
    let words = usize::try_from(key.profile().dataset_bytes() / 4)
        .map_err(|_| TenQError::DatasetAllocation)?;
    let Some(dataset) = saved::load(directory, key, words) else {
        return Ok(None);
    };
    let mut cache = TenQCache::prepare_for_epoch(key.chain_id(), key.profile(), key.epoch())?;
    match cache.attach_dataset(dataset) {
        Ok(()) => {
            tracing::info!(
                "TenQ dataset for epoch {} loaded from {} after {} s",
                key.epoch(),
                directory.display(),
                started.elapsed().as_secs()
            );
            Ok(Some(cache))
        }
        Err(TenQError::DatasetMismatch) => {
            tracing::warn!(
                "the TenQ dataset saved for epoch {} does not match its cache; building it",
                key.epoch()
            );
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

/// Saves the dataset on a low-priority thread.
fn keep_for_restart(
    directory: PathBuf,
    key: TenQCacheKey,
    dataset: Arc<Vec<u32>>,
    kept: BTreeSet<TenQCacheKey>,
) {
    let spawned = std::thread::Builder::new()
        .name("tenq-dataset-save".into())
        .spawn(move || {
            tenrai_platform::step_back_this_thread();
            tenrai_platform::yield_disk_this_thread();
            match saved::save(&directory, key, &dataset, &kept) {
                Ok(()) => tracing::info!(
                    "TenQ dataset for epoch {} saved in {} for restarts",
                    key.epoch(),
                    directory.display()
                ),
                Err(error) => tracing::warn!(
                    %error,
                    "the TenQ dataset for epoch {} was not saved for restarts",
                    key.epoch()
                ),
            }
        });
    if let Err(error) = spawned {
        tracing::warn!(%error, "no thread to save the TenQ dataset for restarts");
    }
}

/// Makes the epoch's cache on a blocking thread, outside the engine lock.
async fn prepare(key: TenQCacheKey) -> Result<TenQCache, TenQDatasetServiceError> {
    tokio::task::spawn_blocking(move || {
        TenQCache::prepare_for_epoch(key.chain_id(), key.profile(), key.epoch())
    })
    .await
    .map_err(|_| TenQDatasetServiceError::WorkerStopped)?
    .map_err(TenQDatasetServiceError::from)
}

fn report(key: TenQCacheKey, ahead: bool, reason: &str, short: &mut Short) {
    if !short.insert((key, ahead)) {
        return;
    }
    let epoch = key.epoch();
    if ahead {
        tracing::warn!(
            "the TenQ dataset for epoch {epoch} is not built ahead of time: {reason}; it is built when the epoch starts"
        );
    } else {
        tracing::warn!(
            "the TenQ dataset for epoch {epoch} cannot be built: {reason}; its work is checked from the light cache until there is room"
        );
    }
}

fn missing_datasets(
    engine: &CutEngine,
    settings: TenQDatasetSettings,
) -> Result<BTreeSet<TenQCacheKey>, TenQDatasetServiceError> {
    Ok(required_keys(engine, settings)?
        .into_iter()
        .filter(|key| !engine.pool().has_epoch_dataset(*key))
        .collect())
}

fn required_keys(
    engine: &CutEngine,
    settings: TenQDatasetSettings,
) -> Result<BTreeSet<TenQCacheKey>, TenQDatasetServiceError> {
    let mut keys = planned_keys(engine, settings)?;
    keys.extend(engine.staged_tenq_cache_keys());
    Ok(keys)
}

fn planned_keys(
    engine: &CutEngine,
    settings: TenQDatasetSettings,
) -> Result<BTreeSet<TenQCacheKey>, TenQDatasetServiceError> {
    let height = engine.chain().finalized_head()?.height();
    // Work mined on an anchor follows the rules of the cut after it.
    let rules = engine
        .chain()
        .rules()
        .at(height.saturating_add(1))
        .execution_rules();
    let epoch = u32::try_from(height / TENQ_EPOCH_HEIGHTS)
        .map_err(|_| TenQDatasetServiceError::EpochRange)?;
    let mut keys = BTreeSet::from([TenQCacheKey::for_epoch(
        rules.chain_id(),
        rules.tenq_profile(),
        epoch,
    )]);
    keys.extend(engine.pool().active_anchor_cache_keys()?);
    keys.extend(prefetched_key(engine, settings)?);
    Ok(keys)
}

/// The next epoch once it starts within the prefetch heights.
fn prefetched_key(
    engine: &CutEngine,
    settings: TenQDatasetSettings,
) -> Result<Option<TenQCacheKey>, TenQDatasetServiceError> {
    let height = engine.chain().finalized_head()?.height();
    if settings.prefetch_heights < TENQ_EPOCH_HEIGHTS - height % TENQ_EPOCH_HEIGHTS {
        return Ok(None);
    }
    let next = u32::try_from(height / TENQ_EPOCH_HEIGHTS)
        .ok()
        .and_then(|epoch| epoch.checked_add(1))
        .ok_or(TenQDatasetServiceError::EpochRange)?;
    let first_anchor = u64::from(next) * TENQ_EPOCH_HEIGHTS;
    let rules = engine
        .chain()
        .rules()
        .at(first_anchor.saturating_add(1))
        .execution_rules();
    Ok(Some(TenQCacheKey::for_epoch(
        rules.chain_id(),
        rules.tenq_profile(),
        next,
    )))
}

/// The next epoch while nothing but the prefetch asks for its dataset.
fn ahead_key(
    engine: &CutEngine,
    settings: TenQDatasetSettings,
) -> Result<Option<TenQCacheKey>, TenQDatasetServiceError> {
    let Some(next) = prefetched_key(engine, settings)? else {
        return Ok(None);
    };
    let in_use = engine.pool().active_anchor_cache_keys()?.contains(&next)
        || engine.staged_tenq_cache_keys().contains(&next);
    Ok((!in_use).then_some(next))
}

/// Heights from the finalized head to the first anchor of the next epoch.
fn heights_to_switch(engine: &CutEngine) -> Result<u64, TenQDatasetServiceError> {
    let height = engine.chain().finalized_head()?.height();
    Ok(TENQ_EPOCH_HEIGHTS - height % TENQ_EPOCH_HEIGHTS)
}

/// A quarter of the threads for an early build while more than half the prefetch window is left.
fn build_threads(settings: TenQDatasetSettings, early: bool, to_switch: u64) -> usize {
    if early && to_switch.saturating_mul(2) > settings.prefetch_heights {
        settings.build_threads.div_ceil(4)
    } else {
        settings.build_threads
    }
}

#[cfg(test)]
#[path = "tests/execution/tenq_dataset.rs"]
mod tests;
