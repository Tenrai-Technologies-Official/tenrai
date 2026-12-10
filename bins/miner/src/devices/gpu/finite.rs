use std::time::Duration;

use super::{AUTO_MIN_BATCH, SHARE_BATCH_TIME};

const STEPS: usize = 4;
const LEVELS: usize = STEPS * (u32::BITS - AUTO_MIN_BATCH.ilog2()) as usize;
const SAMPLE_BATCHES: u8 = 12;
const GAIN: f64 = 1.02;

#[derive(Clone, Copy, Default)]
struct Sample {
    latency: f64,
    period: f64,
    batches: u8,
}

impl Sample {
    fn ready(self) -> bool {
        self.batches > SAMPLE_BATCHES
    }

    fn record(&mut self, latency: Duration, period: Duration) {
        self.batches = (self.batches + 1).min(SAMPLE_BATCHES + 1);
        if self.batches == 1 {
            // The first launch can allocate its buffers.
            return;
        }
        let weight = f64::from(self.batches - 1).recip();
        self.latency += weight * (latency.as_secs_f64() - self.latency);
        self.period += weight * (period.as_secs_f64() - self.period);
    }
}

pub(super) struct FiniteTuner {
    initial: usize,
    samples: [[Sample; LEVELS]; 2],
    preferred: [[Option<usize>; 2]; 2],
}

impl FiniteTuner {
    pub(super) fn new(initial: u32) -> Self {
        Self {
            initial: batch_level(initial.max(AUTO_MIN_BATCH)),
            samples: [[Sample::default(); LEVELS]; 2],
            preferred: [[None; 2]; 2],
        }
    }

    pub(super) fn batch(&mut self, max: u32, budget: Duration, chance: f64, quota: u8) -> u32 {
        let profile = usize::from(budget == SHARE_BATCH_TIME);
        let samples = &self.samples[profile];
        let preferred = &mut self.preferred[profile][usize::from(quota == 2)];
        let budget = budget.as_secs_f64();
        let limit = batch_level(max);
        let admissible = |level: usize| {
            samples[level].ready() && (level == 0 || samples[level].latency <= budget)
        };
        let score = |level: usize| {
            expected_blocks(batch_size(level), chance, quota) / samples[level].period.max(1e-9)
        };
        let mut best = preferred
            .filter(|&level| level <= limit && admissible(level))
            .map(|level| (level, score(level)));
        for level in (0..=limit).filter(|&level| admissible(level)) {
            let rate = score(level);
            if best.is_none_or(|(_, current)| rate > current * GAIN) {
                best = Some((level, rate));
            }
        }
        let Some((best, _)) = best else {
            let first_slow = (0..=limit).find(|&level| samples[level].ready());
            let first = first_slow.map_or(limit, |level| level.saturating_sub(1));
            return batch_size(first.min(self.initial));
        };
        if preferred.is_none_or(|level| level <= limit) {
            *preferred = Some(best);
        }
        let size = batch_size(best);
        for trial in [best.saturating_sub(1), best + 1] {
            if trial <= limit && !samples[trial].ready() {
                let batch = batch_size(trial);
                let scale = (f64::from(batch) / f64::from(size)).max(1.0);
                if trial < best || samples[best].latency * scale <= budget {
                    return batch;
                }
            }
        }
        size
    }

    pub(super) fn record(
        &mut self,
        batch: u32,
        budget: Duration,
        latency: Duration,
        period: Duration,
    ) {
        let profile = usize::from(budget == SHARE_BATCH_TIME);
        self.samples[profile][batch_level(batch)].record(latency, period);
    }
}

fn batch_size(level: usize) -> u32 {
    let power = AUTO_MIN_BATCH << (level / STEPS);
    power + (power / STEPS as u32) * (level % STEPS) as u32
}

fn batch_level(max: u32) -> usize {
    let shift = max.ilog2();
    let power = 1 << shift;
    STEPS * (shift - AUTO_MIN_BATCH.ilog2()) as usize
        + ((max - power) / (power / STEPS as u32)) as usize
}

fn expected_blocks(batch: u32, chance: f64, quota: u8) -> f64 {
    if batch == 0 || chance == 0.0 {
        return 0.0;
    }
    if chance == 1.0 {
        return f64::from(batch.min(u32::from(quota)));
    }
    let batch = f64::from(batch);
    // E[min(hits, quota)] = P(hits >= 1) + P(hits >= 2) when quota is two.
    let miss = (-chance).ln_1p();
    let any = -(batch * miss).exp_m1();
    if quota == 1 {
        return any;
    }
    let one = batch * chance * ((batch - 1.0) * miss).exp();
    any + (any - one).max(0.0)
}

#[cfg(test)]
#[path = "../../tests/gpu_finite.rs"]
mod tests;
