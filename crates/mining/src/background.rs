use crate::{TenQMode, dataset};
use std::{
    fmt,
    sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError},
    time::Instant,
};
use tenq::tenq as engine;
use tenrai_primitives::{Hash384, params::node::TENQ_SPARE_MEMORY_BYTES};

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
    let bytes = engine::dataset_words(setup.profile).map_or(0, |words| words as u64 * 4);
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
}

impl Background {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn has(&self, epoch: u32) -> bool {
        let state = self.state();
        state.building == Some(epoch)
            || state
                .ready
                .as_ref()
                .is_some_and(|ready| ready.epoch == epoch)
    }

    pub(crate) fn start(self: &Arc<Self>, epoch: u32, purpose: Purpose, setup: Setup) {
        {
            let mut state = self.state();
            if state.building.is_some()
                || state
                    .ready
                    .as_ref()
                    .is_some_and(|ready| ready.epoch == epoch)
            {
                return;
            }
            state.building = Some(epoch);
        }
        let background = Arc::clone(self);
        let spawned = std::thread::Builder::new()
            .name("tenq-tables".to_owned())
            .spawn(move || background.finish(build(epoch, purpose, setup)));
        if spawned.is_err() {
            self.finish(None);
        }
    }

    fn finish(&self, prepared: Option<Prepared>) {
        let mut state = self.state();
        state.building = None;
        state.ready = prepared;
        self.finished.notify_all();
    }

    /// Waits for a build of this very epoch that is under way rather than starting a second one.
    pub(crate) fn take(&self, epoch: u32) -> Option<Prepared> {
        let mut state = self.state();
        while state.building == Some(epoch) {
            state = self
                .finished
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
        state.ready.take().filter(|ready| ready.epoch == epoch)
    }

    /// Never waits; tables of another epoch are dropped.
    pub(crate) fn take_ready(&self, epoch: u32) -> Option<Prepared> {
        self.state()
            .ready
            .take()
            .filter(|ready| ready.epoch == epoch)
    }
}

fn build(epoch: u32, purpose: Purpose, setup: Setup) -> Option<Prepared> {
    if purpose == Purpose::Again {
        let bytes = engine::dataset_words(setup.profile).map_or(0, |words| words as u64 * 4);
        room(setup, bytes.saturating_add(TENQ_SPARE_MEMORY_BYTES)).ok()?;
    }
    let mut prepared = prepare_cache(setup.profile, setup.chain, epoch)?;
    if setup.mode == TenQMode::Light {
        return Some(prepared);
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
            dataset::build(profile, cache, seed, threads)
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
                "the TenQ dataset for epoch {epoch} is not built ahead of time: {missing}; it is built when the epoch starts"
            );
            Some(prepared)
        }
        Err(_) => None,
    }
}
