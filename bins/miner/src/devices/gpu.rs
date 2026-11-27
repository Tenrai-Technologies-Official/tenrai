use super::{
    Api, Context, Gpu, cuda, deliver, dropped, opencl,
    tune::{Limits, Tuner},
};
use crate::{
    cli::Tuning,
    job::{Cursor, Job, gpu_unit},
};
use anyhow::{Context as _, Result, ensure};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tenrai_mining::{POW_PREIMAGE_BYTES, TenQContext};

/// 3,232 bytes per attempt on the card, 808 MiB at `max`.
const LAUNCH: Limits = Limits {
    target: Duration::from_millis(200),
    min: 64,
    max: 1 << 18,
};
const RETRY_FIRST: Duration = Duration::from_secs(30);
const RETRY_MAX: Duration = Duration::from_secs(300);
const STEADY: Duration = Duration::from_secs(600);
const WRONG_HASHES: u32 = 3;
/// Finds of one launch checked on the CPU; each check costs a full hash there.
const MAX_FINDS: usize = 64;

pub(super) trait Backend {
    fn load_epoch(&mut self, tenq: &TenQContext) -> Result<()>;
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
    context: Context,
) {
    let (work, stats) = (Arc::clone(&context.0), Arc::clone(&context.2));
    let mut delay = RETRY_FIRST;
    while !work.stopped() {
        let started = Instant::now();
        if open_and_mine(&gpu, &order, tuning, unit, light, &context) {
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
                mine(backend, gpu, tuning, unit, context)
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

fn mine(
    mut backend: Box<dyn Backend>,
    gpu: &Gpu,
    tuning: Tuning,
    unit: usize,
    (work, solutions, stats): &Context,
) -> Result<()> {
    let nonce_unit = gpu_unit(gpu.index);
    let device = stats.unit(unit);
    let initial = backend.compute_units() * 16;
    let mut tuner = match tuning {
        Tuning::Fixed(batch) => Tuner::fixed(batch),
        Tuning::Standard => Tuner::timed(initial, LAUNCH),
        Tuning::Auto => Tuner::auto(initial, LAUNCH),
    };
    let mut cursor = Cursor::default();
    let mut loaded_epoch = None;
    let mut wrong = 0;
    while !work.stopped() {
        let job = match cursor.job(work) {
            Some(job) if !device.paused() => job,
            Some(_) => {
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
            None => {
                work.wait_for_job(Duration::from_millis(100));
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
        }
        let batch = tuner.batch();
        let started = Instant::now();
        let start = cursor.take(u64::from(batch));
        let found = backend.search(&job.preimage_for(nonce_unit, 0), &job.target, start, batch)?;
        device.add_hashes(u64::from(batch));
        for _ in MAX_FINDS..found.len() {
            dropped(device.name());
        }
        for (counter, value) in found.into_iter().take(MAX_FINDS) {
            match verify(&job, nonce_unit, (counter, value)) {
                Ok(()) => {
                    wrong = 0;
                    let solution = job.solution(unit, nonce_unit, counter, value);
                    deliver(solutions, solution, device.name());
                }
                Err(error) => {
                    device.hardware_error();
                    wrong += 1;
                    tracing::warn!("GPU{} computed a wrong hash: {error:#}", gpu.index);
                    ensure!(wrong < WRONG_HASHES, "{WRONG_HASHES} wrong hashes in a row");
                }
            }
        }
        if tuner.record(started.elapsed()) {
            tracing::info!(
                "GPU{} tuned to {} hashes per launch",
                gpu.index,
                tuner.batch()
            );
        }
        device.set_intensity(tuner.batch());
    }
    Ok(())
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
