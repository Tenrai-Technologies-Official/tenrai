use crate::{TenQMode, dataset};
use std::{
    fmt,
    sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError},
    time::Instant,
};
use tenq::tenq as engine;
use tenrai_primitives::{
    Hash384,
    params::node::{TENQ_DATASET_RETRY, TENQ_SPARE_MEMORY_BYTES},
};

#[derive(Clone)]
pub(crate) struct Prepared {
    pub(crate) epoch: u32,
    pub(crate) seed: [u8; 64],
    pub(crate) cache: Arc<Vec<u32>>,
    pub(crate) dataset: Option<Arc<Vec<u32>>>,
}

/// None where the system does not tell; every dataset is tried then.
pub(crate) type FreeMemory = fn() -> Option<u64>;

pub(crate) fn free_memory() -> Option<u64> {
    tenrai_platform::available_memory_bytes().ok()
}

#[derive(Clone, Copy)]
pub(crate) struct Setup {
    pub(crate) profile: u32,
    pub(crate) chain: Hash384,
    pub(crate) mode: TenQMode,
    pub(crate) threads: usize,
    pub(crate) free: FreeMemory,
}

pub(crate) fn prepare_cache(profile: u32, chain: Hash384, epoch: u32) -> Option<Prepared> {
    Some(Prepared {
        epoch,
        seed: engine::epoch_seed(profile, chain.as_bytes(), epoch)?,
        cache: Arc::new(engine::make_cache(profile, chain.as_bytes(), epoch)?),
        dataset: None,
    })
}

pub(crate) enum Missing {
    Room { needed: u64, free: u64 },
    Allocation { bytes: u64 },
}

impl fmt::Display for Missing {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Room { needed, free } => write!(
                formatter,
                "it needs {} MiB of free memory, {} MiB are free",
                needed >> 20,
                free >> 20
            ),
            Self::Allocation { bytes } => {
                write!(formatter, "its {} MiB could not be allocated", bytes >> 20)
            }
        }
    }
}

/// Builds the dataset when `spare` bytes stay free beside it.
pub(crate) fn dataset_for<F>(
    prepared: &Prepared,
    setup: Setup,
    spare: u64,
    build: F,
) -> Result<Arc<Vec<u32>>, Missing>
where
    F: FnOnce(u32, &[u32], &[u8; 64], usize) -> Option<Vec<u32>>,
{
    let bytes = dataset_bytes(setup.profile);
    room(setup, bytes.saturating_add(spare))?;
    build(
        setup.profile,
        &prepared.cache,
        &prepared.seed,
        setup.threads,
    )
    .map(Arc::new)
    .ok_or(Missing::Allocation { bytes })
}

fn dataset_bytes(profile: u32) -> u64 {
    engine::dataset_words(profile).map_or(0, |words| words as u64 * 4)
}

fn room(setup: Setup, needed: u64) -> Result<(), Missing> {
    match (setup.free)() {
        Some(free) if free < needed => Err(Missing::Room { needed, free }),
        _ => Ok(()),
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum Purpose {
    /// The next epoch, before it starts.
    Next,
    /// The current epoch's dataset, which had no room when the epoch started.
    Again,
}

/// One epoch's tables, built on their own thread.
#[derive(Default)]
pub(crate) struct Background {
    state: Mutex<State>,
    finished: Condvar,
}

#[derive(Default)]
struct State {
    building: Option<u32>,
    ready: Option<Prepared>,
    prefetch_after: Option<(u32, Instant)>,
}

impl Background {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[cfg(test)]
    pub(crate) fn has(&self, epoch: u32) -> bool {
        let state = self.state();
        state.building == Some(epoch)
            || state
                .ready
                .as_ref()
                .is_some_and(|ready| ready.epoch == epoch)
    }

    #[cfg(test)]
    pub(crate) fn ready_for_test(&self, epoch: u32) -> Option<Prepared> {
        let (state, _) = self
            .finished
            .wait_timeout_while(self.state(), std::time::Duration::from_secs(10), |state| {
                state.building == Some(epoch)
            })
            .unwrap_or_else(PoisonError::into_inner);
        state
            .ready
            .as_ref()
            .filter(|ready| ready.epoch == epoch)
            .cloned()
    }

    pub(crate) fn start(
        self: &Arc<Self>,
        epoch: u32,
        purpose: Purpose,
        setup: Setup,
        now: Instant,
        current_cache: Option<Prepared>,
    ) {
        let cached = {
            let mut state = self.state();
            let ready = state.ready.as_ref().filter(|ready| ready.epoch == epoch);
            if state.building.is_some()
                || ready.is_some_and(|ready| {
                    purpose != Purpose::Next
                        || setup.mode == TenQMode::Light
                        || ready.dataset.is_some()
                })
            {
                return;
            }
            let cached = current_cache.or_else(|| ready.cloned());
            if purpose == Purpose::Next {
                if state
                    .prefetch_after
                    .is_some_and(|(pending, at)| pending == epoch && now < at)
                {
                    return;
                }
                state.prefetch_after = Some((epoch, now + TENQ_DATASET_RETRY));
                let needed = dataset_bytes(setup.profile).saturating_add(TENQ_SPARE_MEMORY_BYTES);
                if cached.is_some() && room(setup, needed).is_err() {
                    return;
                }
            }
            state.building = Some(epoch);
            cached
        };
        let background = Arc::clone(self);
        let spawned = std::thread::Builder::new()
            .name("tenq-tables".to_owned())
            .spawn(move || background.finish(build(epoch, purpose, setup, cached, &background)));
        if spawned.is_err() {
            self.state().building = None;
            self.finished.notify_all();
        }
    }

    fn finish(&self, prepared: Option<Prepared>) {
        let mut state = self.state();
        state.building = None;
        state.ready = prepared;
        self.finished.notify_all();
    }

    pub(crate) fn take_prefetched(&self, epoch: u32) -> Option<Prepared> {
        let mut state = self.state();
        while state.building == Some(epoch)
            && state
                .ready
                .as_ref()
                .is_none_or(|ready| ready.epoch != epoch)
        {
            state = self
                .finished
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
        state.ready.take().filter(|ready| ready.epoch == epoch)
    }

    pub(crate) fn take_upgrade(&self, epoch: u32) -> (Option<Prepared>, bool) {
        let mut state = self.state();
        let ready = state
            .ready
            .as_ref()
            .is_some_and(|ready| ready.epoch == epoch && ready.dataset.is_some());
        let dataset = if ready { state.ready.take() } else { None };
        (dataset, state.building == Some(epoch))
    }

    /// Never waits; tables of another epoch are dropped.
    pub(crate) fn take_ready(&self, epoch: u32) -> Option<Prepared> {
        self.state()
            .ready
            .take()
            .filter(|ready| ready.epoch == epoch)
    }
}

fn build(
    epoch: u32,
    purpose: Purpose,
    setup: Setup,
    cached: Option<Prepared>,
    background: &Background,
) -> Option<Prepared> {
    if purpose == Purpose::Again {
        let bytes = dataset_bytes(setup.profile);
        room(setup, bytes.saturating_add(TENQ_SPARE_MEMORY_BYTES)).ok()?;
    }
    let mut prepared = cached.or_else(|| prepare_cache(setup.profile, setup.chain, epoch))?;
    if setup.mode == TenQMode::Light {
        return Some(prepared);
    }
    if purpose == Purpose::Next {
        background.state().ready = Some(prepared.clone());
        background.finished.notify_all();
    }
    let started = Instant::now();
    let built = dataset_for(
        &prepared,
        setup,
        TENQ_SPARE_MEMORY_BYTES,
        |profile, cache, seed, threads| {
            match purpose {
                Purpose::Next => {
                    tracing::info!("building the TenQ dataset for epoch {epoch} ahead of time");
                }
                Purpose::Again => {
                    tracing::info!(
                        "building the TenQ dataset for epoch {epoch}, now that there is room"
                    );
                }
            }
            dataset::build(profile, cache, seed, threads, epoch)
        },
    );
    match built {
        Ok(dataset) => {
            if purpose == Purpose::Next {
                tracing::info!(
                    "TenQ epoch {epoch} ready ahead of time after {:.1}s",
                    started.elapsed().as_secs_f64()
                );
            }
            prepared.dataset = Some(dataset);
            Some(prepared)
        }
        Err(missing) if purpose == Purpose::Next => {
            tracing::warn!(
                "the TenQ dataset for epoch {epoch} is not built ahead of time: {missing}"
            );
            Some(prepared)
        }
        Err(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn a_cache_only_prefetch_retries_at_most_once_per_interval_and_reuses_the_cache() {
        let background = Arc::new(Background::default());
        let constrained = Setup {
            profile: engine::PROFILE_TEST,
            chain: Hash384([9; 48]),
            mode: TenQMode::Full,
            threads: 1,
            free: || Some(0),
        };
        let available = Setup {
            free: || Some(4 << 30),
            ..constrained
        };
        let first = Instant::now();
        background.start(1, Purpose::Next, constrained, first, None);
        let (state, _) = background
            .finished
            .wait_timeout_while(background.state(), Duration::from_secs(10), |state| {
                state.building.is_some()
            })
            .unwrap();
        let prepared = state.ready.as_ref().unwrap();
        assert!(prepared.dataset.is_none());
        let cache = Arc::clone(&prepared.cache);
        drop(state);
        let assert_cache_only = || {
            let state = background.state();
            assert!(state.building.is_none());
            assert!(state.ready.as_ref().unwrap().dataset.is_none());
        };

        background.start(1, Purpose::Next, available, first, None);
        assert_cache_only();
        let retry = first + TENQ_DATASET_RETRY;
        background.start(1, Purpose::Next, constrained, retry, None);
        assert_cache_only();
        background.start(1, Purpose::Next, available, retry, None);
        assert_cache_only();

        background.start(
            1,
            Purpose::Next,
            available,
            retry + TENQ_DATASET_RETRY,
            None,
        );
        let prepared = background.ready_for_test(1).unwrap();
        assert!(prepared.dataset.is_some());
        assert!(Arc::ptr_eq(&cache, &prepared.cache));
    }

    #[test]
    fn the_prefetched_cache_can_be_taken_while_its_dataset_is_building() {
        let background = Arc::new(Background::default());
        let prepared = prepare_cache(engine::PROFILE_TEST, Hash384([9; 48]), 1).unwrap();
        {
            let mut state = background.state();
            state.building = Some(1);
            state.ready = Some(prepared.clone());
        }

        let (sender, receiver) = std::sync::mpsc::channel();
        let reader = Arc::clone(&background);
        let read = std::thread::spawn(move || sender.send(reader.take_prefetched(1)));
        let immediate = receiver.recv_timeout(Duration::from_secs(2));
        let (pending, building) = background.take_upgrade(1);
        let mut finished = prepared.clone();
        finished.dataset = Some(Arc::new(vec![1]));
        background.finish(Some(finished));
        read.join().unwrap().unwrap();

        let cache = immediate.expect("waited for the dataset").unwrap();
        assert!(Arc::ptr_eq(&cache.cache, &prepared.cache));
        assert!(cache.dataset.is_none());
        assert!(pending.is_none() && building);
        assert!(background.take_upgrade(1).0.unwrap().dataset.is_some());
    }
}
