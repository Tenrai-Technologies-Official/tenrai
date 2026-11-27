use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Burst capacity in seconds of sustained deletion.
const FULL_SECONDS: f64 = 2.5;
/// Bound the delay before checking for cancellation.
const LONGEST_WAIT: Duration = Duration::from_millis(100);

/// Optional token bucket for measuring deferred deletion at a fixed rate.
pub(super) struct Pace {
    bucket: Mutex<Bucket>,
}

struct Bucket {
    /// No limit at 0.
    per_second: u64,
    available: f64,
    filled: Instant,
}

impl Bucket {
    fn full(&self) -> f64 {
        self.per_second as f64 * FULL_SECONDS
    }

    fn fill(&mut self) {
        let now = Instant::now();
        let gained = now.duration_since(self.filled).as_secs_f64() * self.per_second as f64;
        self.available = (self.available + gained).min(self.full());
        self.filled = now;
    }
}

impl Pace {
    pub(super) fn new(per_second: u64) -> Self {
        let bucket = Bucket {
            per_second,
            available: 0.0,
            filled: Instant::now(),
        };
        let available = bucket.full();
        Self {
            bucket: Mutex::new(Bucket {
                available,
                ..bucket
            }),
        }
    }

    /// From now on `per_second` deletes a second, the bucket full; no limit at 0.
    pub(super) fn set(&self, per_second: u64) {
        if let Ok(mut bucket) = self.bucket.lock() {
            *bucket = Bucket {
                per_second,
                available: per_second as f64 * FULL_SECONDS,
                filled: Instant::now(),
            };
        }
    }

    /// Takes `deletes` from the bucket, waiting while it holds fewer, and says how long it waited.
    /// It stops waiting once `stop` is set. The rate only spreads work out, so a poisoned bucket
    /// lets everything through.
    pub(super) fn take(&self, deletes: usize, stop: &AtomicBool) -> Duration {
        let started = Instant::now();
        loop {
            let wait = {
                let Ok(mut bucket) = self.bucket.lock() else {
                    return started.elapsed();
                };
                if bucket.per_second == 0 {
                    return started.elapsed();
                }
                bucket.fill();
                // A part larger than a full bucket waits for a full one.
                let needed = (deletes as f64).min(bucket.full());
                if bucket.available >= needed {
                    bucket.available -= deletes as f64;
                    return started.elapsed();
                }
                Duration::from_secs_f64((needed - bucket.available) / bucket.per_second as f64)
                    .min(LONGEST_WAIT)
            };
            if stop.load(Ordering::Acquire) {
                return started.elapsed();
            }
            std::thread::sleep(wait);
        }
    }
}

#[cfg(test)]
#[path = "../../tests/retention/expiry_pace.rs"]
mod tests;
