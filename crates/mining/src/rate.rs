use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};

/// Work per second over a sliding window of fixed-width buckets.
pub struct RateWindow {
    width: Duration,
    buckets: u64,
    start: Instant,
    floor: Duration,
    recent: VecDeque<(u64, f64)>,
}

impl RateWindow {
    pub fn new(width: Duration, buckets: u64, now: Instant) -> Self {
        Self {
            width,
            buckets: buckets.max(1),
            start: now,
            floor: width,
            recent: VecDeque::new(),
        }
    }

    /// Divides by at least `floor`; the bucket width by default, since single shares are lumpy.
    pub fn with_floor(mut self, floor: Duration) -> Self {
        self.floor = floor.max(Duration::from_millis(1));
        self
    }

    pub fn add(&mut self, now: Instant, work: f64) {
        let slot = self.slot(now);
        match self.recent.back_mut() {
            Some((last, total)) if *last == slot => *total += work,
            _ => self.recent.push_back((slot, work)),
        }
        let oldest = self.oldest(slot);
        while self.recent.front().is_some_and(|(slot, _)| *slot < oldest) {
            self.recent.pop_front();
        }
    }

    /// Divides by the time covered so far, so a new worker is not averaged against idle history.
    pub fn rate(&self, now: Instant) -> f64 {
        let slot = self.slot(now);
        let oldest = self.oldest(slot);
        let work: f64 = self
            .recent
            .iter()
            .filter(|(slot, _)| *slot >= oldest)
            .map(|(_, work)| work)
            .sum();
        let skipped = self
            .width
            .saturating_mul(u32::try_from(oldest).unwrap_or(u32::MAX));
        let covered = now
            .saturating_duration_since(self.start)
            .saturating_sub(skipped)
            .max(self.floor);
        work / covered.as_secs_f64()
    }

    fn slot(&self, now: Instant) -> u64 {
        let elapsed = now.saturating_duration_since(self.start).as_nanos();
        u64::try_from(elapsed / self.width.as_nanos().max(1)).unwrap_or(u64::MAX)
    }

    fn oldest(&self, slot: u64) -> u64 {
        slot.saturating_sub(self.buckets - 1)
    }
}

#[cfg(test)]
#[path = "tests/rate.rs"]
mod tests;
