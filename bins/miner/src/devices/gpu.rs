use super::{
    Api, Context, Gpu, cuda, deliver, dropped, opencl,
    tune::{Limits, Tuner},
};
use crate::{
    cli::Tuning,
    job::{BLOCK_TRACE_TARGET, Cursor, Job, Work, gpu_unit},
};
use anyhow::{Context as _, Result, ensure};
use cudarc::driver::{DriverError, sys::CUresult::CUDA_ERROR_OUT_OF_MEMORY};
use opencl3::error_codes::{
    CL_MEM_OBJECT_ALLOCATION_FAILURE, CL_OUT_OF_HOST_MEMORY, CL_OUT_OF_RESOURCES, ClError,
};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tenrai_mining::{POW_PREIMAGE_BYTES, TenQContext};

mod finite;
use finite::FiniteTuner;

const TARGET_BATCH_TIME: Duration = Duration::from_millis(200);
const SHARE_BATCH_TIME: Duration = Duration::from_millis(32);
const AUTO_MIN_BATCH: u32 = 64;
const AUTO_BUFFER_BUDGET: u64 = 64 << 20;
const EXPECTED_FINDS_PER_BATCH: u128 = 24;
const EXPECTED_SINGLE_JOB_FINDS_PER_BATCH: u128 = 2;
const RETRY_FIRST: Duration = Duration::from_secs(30);
const RETRY_MAX: Duration = Duration::from_secs(300);
const STEADY: Duration = Duration::from_secs(600);
const DUTY_POLL: Duration = Duration::from_millis(50);
const WRONG_HASHES: u32 = 3;
/// Finds of one launch checked on the CPU; each check costs a full hash there.
const MAX_FINDS: usize = 64;

pub(super) trait Backend {
    fn load_epoch(&mut self, tenq: &TenQContext) -> Result<()>;
    fn release_attempts(&mut self);
    /// Every counter in `start..start + count` that meets `target`, with its hash, in counter order.
    fn search(
        &mut self,
        preimage: &[u8; POW_PREIMAGE_BYTES],
        target: &[u8; 32],
        start: u64,
        count: u32,
    ) -> Result<Vec<(u64, [u8; 32])>>;
    fn compute_units(&self) -> u32;
}

/// Words per attempt between the search and final kernels: seed, registers, lane digests.
pub(super) const ATTEMPT_WORDS: usize =
    ATTEMPT_SEED_WORDS + tenq::tenq::LANES * tenq::tenq::REGS + tenq::tenq::LANES * 8;
pub(super) const ATTEMPT_SEED_WORDS: usize = 16;
pub(super) const ATTEMPT_JOB_WORDS: usize = 25 + 17;
pub(super) const PREFIX_WORDS: usize = 25 * 2;
pub(super) const VALUE_WORDS: usize = 8;
const ATTEMPT_BYTES: u64 = ((ATTEMPT_SEED_WORDS + ATTEMPT_WORDS + VALUE_WORDS) * 4) as u64;
/// Attempts per search work-group, 32 lanes each.
pub(super) const HASHES_PER_SEARCH_GROUP: usize = 4;
pub(super) const FINAL_GROUP_SIZE: usize = 128;

/// Seeds, records and values of one launch, and how many attempts they hold.
pub(super) struct Launch<B> {
    pub(super) seeds: B,
    pub(super) records: B,
    pub(super) values: B,
    pub(super) room: u32,
}

/// Midstate and padded last block of the attempt seed, as the seed kernel takes them.
pub(super) fn attempt_job(preimage: &[u8; POW_PREIMAGE_BYTES]) -> [u64; ATTEMPT_JOB_WORDS] {
    let (mid, tail) = tenq::tenq::attempt_midstate(preimage);
    let mut job = [0_u64; ATTEMPT_JOB_WORDS];
    job[..25].copy_from_slice(&mid);
    job[25..].copy_from_slice(&tail);
    job
}

/// cSHAKE256 prefix states: lane digests, then the final hash.
pub(super) fn prefix_states() -> [u64; PREFIX_WORDS] {
    let [lane, final_state] = tenq::tenq::cshake_prefix_states();
    let mut states = [0_u64; PREFIX_WORDS];
    states[..25].copy_from_slice(&lane);
    states[25..].copy_from_slice(&final_state);
    states
}

/// `values` holds eight little-endian words per counter from `start`.
pub(super) fn finds_words(values: &[u32], target: &[u8; 32], start: u64) -> Vec<(u64, [u8; 32])> {
    values
        .as_chunks::<VALUE_WORDS>()
        .0
        .iter()
        .zip(0_u64..)
        .filter_map(|(words, offset)| {
            let mut value = [0_u8; 32];
            for (word, bytes) in words.iter().zip(value.as_chunks_mut::<4>().0) {
                bytes.copy_from_slice(&word.to_le_bytes());
            }
            (value <= *target).then_some((start.wrapping_add(offset), value))
        })
        .collect()
}

/// A failed GPU is opened again later, so a driver hiccup does not idle it until a restart.
pub(super) fn run(
    gpu: Gpu,
    order: Vec<Api>,
    tuning: Tuning,
    unit: usize,
    light: bool,
    duty_cycle: u8,
    context: Context,
) {
    let (work, stats) = (Arc::clone(&context.0), Arc::clone(&context.2));
    let mut delay = RETRY_FIRST;
    while !work.stopped() {
        let started = Instant::now();
        if open_and_mine(&gpu, &order, tuning, unit, light, duty_cycle, &context) {
            return;
        }
        if started.elapsed() >= STEADY {
            delay = RETRY_FIRST;
        }
        stats.unit(unit).set_failed(true);
        tracing::error!(
            "GPU{} has no working backend; trying again in {}s",
            gpu.index,
            delay.as_secs()
        );
        let until = Instant::now() + delay;
        while Instant::now() < until && !work.stopped() {
            std::thread::sleep(Duration::from_millis(500));
        }
        delay = (delay * 2).min(RETRY_MAX);
    }
}

/// Tries each API in order; true once mining ended because the miner stops.
fn open_and_mine(
    gpu: &Gpu,
    order: &[Api],
    tuning: Tuning,
    unit: usize,
    light: bool,
    duty_cycle: u8,
    context: &Context,
) -> bool {
    let device = context.2.unit(unit);
    for (attempt, &api) in order.iter().enumerate() {
        let opened = match api {
            Api::OpenCl3 | Api::OpenCl2 | Api::OpenCl12 => gpu
                .opencl
                .map(|position| opencl::OpenCl::new(position, api, light).map(boxed)),
            Api::Cuda => gpu
                .cuda
                .map(|ordinal| cuda::Cuda::new(ordinal, light).map(boxed)),
        };
        let result = match opened {
            Some(Ok(backend)) => {
                device.set_backend(&api.to_string());
                device.set_failed(false);
                mine(backend, gpu, tuning, unit, duty_cycle, context)
            }
            Some(Err(error)) => Err(error),
            None => continue,
        };
        match (result, order.get(attempt + 1)) {
            (Ok(()), _) => return true,
            (Err(error), Some(next)) => {
                tracing::warn!(
                    "GPU{} {api} failed: {error:#}; switching to {next}",
                    gpu.index
                )
            }
            (Err(error), None) => tracing::warn!("GPU{} {api} failed: {error:#}", gpu.index),
        }
    }
    false
}

fn boxed<B: Backend + 'static>(backend: B) -> Box<dyn Backend> {
    Box::new(backend)
}

#[derive(Default)]
struct GpuTimingSample {
    job_wait: Duration,
    search: Duration,
    max_search: Duration,
    hashes: u64,
    searches: u64,
    failed_searches: u64,
}

struct GpuTimings {
    started: Instant,
    sample: GpuTimingSample,
}

impl GpuTimings {
    fn new(started: Instant) -> Self {
        Self {
            started,
            sample: GpuTimingSample::default(),
        }
    }

    fn record_search(&mut self, elapsed: Duration, batch: u32, success: bool) {
        self.sample.search += elapsed;
        self.sample.max_search = self.sample.max_search.max(elapsed);
        self.sample.searches += 1;
        if success {
            self.sample.hashes += u64::from(batch);
        } else {
            self.sample.failed_searches += 1;
        }
    }

    fn completed_window(&mut self, now: Instant) -> Option<(Duration, GpuTimingSample)> {
        let elapsed = now.duration_since(self.started);
        if elapsed < Duration::from_secs(1) {
            return None;
        }
        self.started = now;
        Some((elapsed, std::mem::take(&mut self.sample)))
    }

    fn trace(&mut self, now: Instant, device: usize, duty_cycle: u8, job: Option<&Job>) {
        if let Some((elapsed, sample)) = self.completed_window(now) {
            tracing::debug!(
                target: BLOCK_TRACE_TARGET,
                device,
                duty_cycle,
                job_id = job.map(|job| job.id.as_str()),
                job_serial = job.map(|job| job.serial),
                window_us = elapsed.as_micros(),
                job_wait_us = sample.job_wait.as_micros(),
                search_us = sample.search.as_micros(),
                max_search_us = sample.max_search.as_micros(),
                hashes = sample.hashes,
                searches = sample.searches,
                failed_searches = sample.failed_searches,
                "GPU mining timings"
            );
        }
    }
}

fn mine(
    mut backend: Box<dyn Backend>,
    gpu: &Gpu,
    tuning: Tuning,
    unit: usize,
    duty_cycle: u8,
    (work, solutions, stats): &Context,
) -> Result<()> {
    let nonce_unit = gpu_unit(gpu.index);
    let device = stats.unit(unit);
    let initial = backend.compute_units() * 16;
    let fixed = matches!(tuning, Tuning::Fixed(_));
    let mut memory_max = match tuning {
        Tuning::Fixed(batch) => batch,
        _ => auto_batch_max(gpu.memory),
    };
    let min_batch = if fixed { 1 } else { AUTO_MIN_BATCH };
    let limits = Limits {
        target: TARGET_BATCH_TIME,
        min: min_batch,
        max: memory_max,
    };
    let mut tuner = match tuning {
        Tuning::Fixed(batch) => Tuner::fixed(batch),
        Tuning::Standard => Tuner::timed(initial, limits),
        Tuning::Auto => Tuner::auto(initial, limits),
    };
    let mut finite = matches!(tuning, Tuning::Auto).then(|| FiniteTuner::new(initial));
    let mut cursor = Cursor::default();
    let mut loaded_epoch = None;
    let mut wrong = 0;
    let mut timings = tracing::enabled!(target: BLOCK_TRACE_TARGET, tracing::Level::DEBUG)
        .then(|| GpuTimings::new(Instant::now()));
    while !work.stopped() {
        let job = match cursor.job(work) {
            Some(job) if !device.paused() => job,
            Some(_) => {
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
            None => {
                let wait_started = timings.as_ref().map(|_| Instant::now());
                work.wait_for_job(Duration::from_millis(100));
                if let (Some(timings), Some(wait_started)) = (&mut timings, wait_started) {
                    let now = Instant::now();
                    timings.sample.job_wait += now.duration_since(wait_started);
                    timings.trace(now, unit, duty_cycle, None);
                }
                continue;
            }
        };
        let epoch = job.tenq.epoch().context("the job has no TenQ epoch")?;
        let identity = (
            job.tenq.profile_id(),
            job.tenq.chain_id(),
            epoch,
            job.tenq.dataset().is_some(),
        );
        if loaded_epoch != Some(identity) {
            backend.load_epoch(&job.tenq)?;
            let first = backend
                .search(&job.preimage_for(nonce_unit, 0), &[u8::MAX; 32], 0, 1)?
                .pop()
                .context("the self-test launch found nothing")?;
            verify(&job, nonce_unit, first)?;
            tracing::debug!("GPU{} passed the self-test", gpu.index);
            loaded_epoch = Some(identity);
            tuner.restart();
            if let Some(finite) = &mut finite {
                *finite = FiniteTuner::new(initial);
            }
        }
        let max = if fixed {
            memory_max
        } else {
            target_batch_max(&job.block_target, memory_max, job.single_block)
        };
        let budget = batch_time(&job.target, max);
        let quota = finite.as_ref().and_then(|_| job.block_search_quota());
        let batch = if let (Some(finite), Some(quota)) = (&mut finite, quota) {
            let block_chance = target_prefix(&job.block_target) as f64 / (1_u128 << 64) as f64;
            finite.batch(max, budget, block_chance, quota)
        } else {
            tuner.set_limits(max, budget);
            tuner.batch()
        };
        let started = Instant::now();
        let start = cursor.take(u64::from(batch));
        let preimage = job.preimage_for(nonce_unit, 0);
        let search_started = timings.as_ref().map(|_| Instant::now());
        let search = backend.search(&preimage, &job.target, start, batch);
        let active = (search.is_ok() && duty_cycle < 100).then(|| started.elapsed());
        if let (Some(timings), Some(search_started)) = (&mut timings, search_started) {
            let now = Instant::now();
            timings.record_search(now.duration_since(search_started), batch, search.is_ok());
            timings.trace(now, unit, duty_cycle, Some(&job));
        }
        let found = match search {
            Ok(found) => found,
            Err(error) if batch > min_batch && memory_pressure(&error) => {
                memory_max = (batch / 2).max(min_batch);
                backend.release_attempts();
                tracing::info!(
                    "GPU{} reduced its batch from {batch} to {memory_max}: {error:#}",
                    gpu.index
                );
                continue;
            }
            Err(error) => return Err(error),
        };
        device.add_hashes(u64::from(batch));
        if tracing::enabled!(target: BLOCK_TRACE_TARGET, tracing::Level::DEBUG) {
            for (counter, value) in &found {
                if job.is_block(value) {
                    job.trace_block_find(unit, nonce_unit, *counter);
                }
            }
        }
        if found.len() > MAX_FINDS {
            let blocks = found
                .iter()
                .filter(|(_, value)| job.is_block(value))
                .count();
            let skipped = found.len() - MAX_FINDS;
            let skipped_blocks = blocks.saturating_sub(MAX_FINDS);
            dropped(skipped_blocks as u64, (skipped - skipped_blocks) as u64);
        }
        for (counter, value) in block_first(&found, &job.block_target).take(MAX_FINDS) {
            if job.consumed() {
                break;
            }
            match verify(&job, nonce_unit, (counter, value)) {
                Ok(()) => {
                    wrong = 0;
                    let solution = job.solution(unit, nonce_unit, counter, value);
                    deliver(solutions, solution);
                }
                Err(error) => {
                    device.hardware_error();
                    wrong += 1;
                    tracing::warn!("GPU{} computed a wrong hash: {error:#}", gpu.index);
                    ensure!(wrong < WRONG_HASHES, "{WRONG_HASHES} wrong hashes in a row");
                }
            }
        }
        let period = active.map(|active| batch_period(active, duty_cycle));
        let elapsed = started.elapsed();
        if quota.is_some() {
            device.set_intensity(batch);
        } else {
            if tuner.record(active.unwrap_or(elapsed)) {
                tracing::info!(
                    "GPU{} tuned to {} hashes per launch",
                    gpu.index,
                    tuner.batch()
                );
            }
            device.set_intensity(tuner.batch());
        }
        if let Some(period) = period {
            wait_for_next_batch(work, started, period);
        }
        if let (Some(finite), Some(_)) = (&mut finite, quota) {
            finite.record(batch, budget, elapsed, started.elapsed());
        }
    }
    Ok(())
}

fn auto_batch_max(memory: u64) -> u32 {
    ((memory / 64).min(AUTO_BUFFER_BUDGET) / ATTEMPT_BYTES).max(u64::from(AUTO_MIN_BATCH)) as u32
}

fn target_batch_max(block_target: &[u8; 32], memory_max: u32, single_block: bool) -> u32 {
    let finds = if single_block {
        EXPECTED_SINGLE_JOB_FINDS_PER_BATCH
    } else {
        EXPECTED_FINDS_PER_BATCH
    };
    let expected = (finds << 64) / target_prefix(block_target);
    expected.clamp(u128::from(AUTO_MIN_BATCH), u128::from(memory_max)) as u32
}

fn target_prefix(target: &[u8; 32]) -> u128 {
    u128::from(u64::from_be_bytes(*target.first_chunk::<8>().unwrap())) + 1
}

fn batch_time(share_target: &[u8; 32], max_batch: u32) -> Duration {
    if target_prefix(share_target) * u128::from(max_batch) > (MAX_FINDS as u128) << 64 {
        SHARE_BATCH_TIME
    } else {
        TARGET_BATCH_TIME
    }
}

fn block_first<'a>(
    found: &'a [(u64, [u8; 32])],
    block_target: &'a [u8; 32],
) -> impl Iterator<Item = (u64, [u8; 32])> + 'a {
    found
        .iter()
        .filter(move |(_, value)| value <= block_target)
        .chain(found.iter().filter(move |(_, value)| value > block_target))
        .copied()
}

pub(super) fn memory_pressure(error: &anyhow::Error) -> bool {
    error.downcast_ref::<ClError>().is_some_and(|error| {
        matches!(
            error.0,
            CL_MEM_OBJECT_ALLOCATION_FAILURE | CL_OUT_OF_RESOURCES | CL_OUT_OF_HOST_MEMORY
        )
    }) || error
        .downcast_ref::<DriverError>()
        .is_some_and(|error| error.0 == CUDA_ERROR_OUT_OF_MEMORY)
}

fn batch_period(active: Duration, duty_cycle: u8) -> Duration {
    active.saturating_mul(100) / u32::from(duty_cycle)
}

fn wait_for_next_batch(work: &Work, started: Instant, period: Duration) {
    while !work.stopped() {
        let remaining = period.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            break;
        }
        std::thread::sleep(remaining.min(DUTY_POLL));
    }
}

fn verify(job: &Job, unit: u32, (counter, value): (u64, [u8; 32])) -> Result<()> {
    let expected = job.value(unit, counter)?;
    ensure!(
        value == expected,
        "counter {counter} hashed to {} on the GPU but {} on the CPU",
        hex::encode(value),
        hex::encode(expected)
    );
    Ok(())
}

#[cfg(test)]
#[path = "../tests/gpu.rs"]
mod tests;
