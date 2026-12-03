use super::{
    Context, deliver,
    tune::{Limits, Tuner},
};
use crate::{
    cli::Tuning,
    job::{BLOCK_TRACE_TARGET, Cursor},
};
use std::time::{Duration, Instant};

const BATCH: u32 = 32;
const TUNED: Limits = Limits {
    target: Duration::from_millis(100),
    min: 1,
    max: 1 << 16,
};

pub(super) fn run(thread: u32, unit: usize, tuning: Tuning, (work, solutions, stats): Context) {
    let mut tuner = match tuning {
        Tuning::Fixed(batch) => Tuner::fixed(batch),
        Tuning::Standard => Tuner::fixed(BATCH),
        Tuning::Auto => Tuner::auto(BATCH, TUNED),
    };
    let mut cursor = Cursor::default();
    while !work.stopped() {
        let Some(job) = cursor.job(&work) else {
            work.wait_for_job(Duration::from_millis(100));
            continue;
        };
        let batch = u64::from(tuner.batch());
        let started = Instant::now();
        let start = cursor.take(batch);
        let mut failed = false;
        let mut hashed = 0;
        for counter in start..start + batch {
            // Cancel stale batches before they can fill the result queue.
            if !work.is_current(&job) {
                break;
            }
            hashed += 1;
            match job.value(thread, counter) {
                Ok(value) if value <= job.target => {
                    if job.is_block(&value)
                        && tracing::enabled!(target: BLOCK_TRACE_TARGET, tracing::Level::DEBUG)
                    {
                        job.trace_block_find(unit, thread, counter);
                    }
                    deliver(&solutions, job.solution(unit, thread, counter, value));
                }
                Ok(_) => {}
                Err(error) => {
                    tracing::error!("CPU thread {thread}: {error}");
                    std::thread::sleep(Duration::from_secs(1));
                    failed = true;
                    break;
                }
            }
        }
        stats.unit(unit).add_hashes(hashed);
        if !failed && hashed == batch && tuner.record(started.elapsed()) {
            tracing::debug!(
                "CPU thread {thread} tuned to {} hashes per batch",
                tuner.batch()
            );
        }
    }
}

pub(super) fn model() -> Option<String> {
    let name = tidy(&brand()?);
    (!name.is_empty()).then_some(name)
}

/// "Intel(R) Core(TM) i9-9900K CPU @ 3.60GHz" becomes "Intel Core i9-9900K".
fn tidy(brand: &str) -> String {
    let brand = brand.split(" @ ").next().unwrap_or(brand);
    brand
        .replace("(R)", "")
        .replace("(TM)", "")
        .replace("(tm)", "")
        .split_whitespace()
        .filter(|word| {
            !matches!(*word, "CPU" | "Processor")
                && !word.ends_with("-Core")
                && !word.ends_with("-Cores")
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(target_arch = "x86_64")]
fn brand() -> Option<String> {
    use std::arch::x86_64::__cpuid;
    if __cpuid(0x8000_0000).eax < 0x8000_0004 {
        return None;
    }
    let bytes: Vec<u8> = (0x8000_0002..=0x8000_0004)
        .map(__cpuid)
        .flat_map(|leaf| [leaf.eax, leaf.ebx, leaf.ecx, leaf.edx])
        .flat_map(u32::to_le_bytes)
        .collect();
    Some(
        String::from_utf8_lossy(&bytes)
            .trim_matches(['\0', ' '])
            .to_owned(),
    )
}

#[cfg(not(target_arch = "x86_64"))]
fn brand() -> Option<String> {
    let info = std::fs::read_to_string("/proc/cpuinfo").ok()?;
    info.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        (key.trim() == "model name").then(|| value.trim().to_owned())
    })
}

#[cfg(test)]
#[path = "../tests/cpu.rs"]
mod tests;
