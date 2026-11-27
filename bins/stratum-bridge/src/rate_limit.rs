use std::{
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tenrai_mining::stratum::ShareDifficulty;

const FRACTION_BITS: u32 = 32;
const TOKEN: u128 = 1_u128 << FRACTION_BITS;
const NANOS_PER_MINUTE: u128 = 60_000_000_000;
/// Part of the verify threads that checks of sessions without shown work may take.
const UNPROVEN_PART: u64 = 4;
/// A slower check waited on something other than TenQ.
const SLOWEST_CHECK_MICROS: u64 = 250_000;

pub(crate) struct TokenBucket {
    tokens: u128,
    per_minute: u64,
    burst: u128,
    remainder: u128,
    refilled: Instant,
}

impl TokenBucket {
    pub(crate) fn per_minute(shares: &ShareDifficulty, burst: u32) -> Option<Self> {
        let per_minute = shares.scaled_u64()?;
        if per_minute == 0 || burst == 0 {
            return None;
        }
        let burst = u128::from(burst) * TOKEN;
        Some(Self {
            tokens: burst,
            per_minute,
            burst,
            remainder: 0,
            refilled: Instant::now(),
        })
    }

    pub(crate) fn per_minute_count(count: u64, burst: u32) -> Option<Self> {
        Self::per_minute(&ShareDifficulty::from_u64(count), burst)
    }

    pub(crate) fn allow(&mut self) -> bool {
        self.allow_at(Instant::now())
    }

    pub(crate) fn refund(&mut self) {
        self.tokens = self.tokens.saturating_add(TOKEN).min(self.burst);
    }

    /// The receiver did not read for `stalled`. What queued up meanwhile at the allowed rate is no
    /// burst, so its tokens come on top of the burst until they are spent.
    pub(crate) fn stalled(&mut self, stalled: Duration) {
        self.refill(Instant::now());
        let earned = stalled.as_nanos() * u128::from(self.per_minute) / NANOS_PER_MINUTE;
        self.tokens = self.tokens.saturating_add(earned);
    }

    pub(crate) fn allow_at(&mut self, now: Instant) -> bool {
        self.refill(now);
        if self.tokens < TOKEN {
            return false;
        }
        self.tokens -= TOKEN;
        true
    }

    fn refill(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.refilled).as_nanos();
        self.refilled = now;
        let missing = self.burst.saturating_sub(self.tokens);
        if elapsed == 0 || missing == 0 {
            return;
        }
        let needed = (missing * NANOS_PER_MINUTE)
            .saturating_sub(self.remainder)
            .div_ceil(u128::from(self.per_minute));
        if elapsed >= needed {
            self.tokens = self.burst;
            self.remainder = 0;
            return;
        }
        let accrued = elapsed * u128::from(self.per_minute) + self.remainder;
        let earned = accrued / NANOS_PER_MINUTE;
        self.remainder = accrued % NANOS_PER_MINUTE;
        self.tokens = self.tokens.saturating_add(earned).min(self.burst);
    }

    #[cfg(test)]
    pub(crate) fn rewind(&mut self, elapsed: std::time::Duration) {
        self.refilled -= elapsed;
    }
}

/// The bridge-wide budget for share checks of sessions that have not shown work. Its rate drops
/// while one check is slow, as in light mode, so failed checks never take the verify threads.
pub(crate) struct CheckBudget {
    bucket: Mutex<TokenBucket>,
    per_minute: u64,
    threads: u64,
    micros: AtomicU64,
}

impl CheckBudget {
    pub(crate) fn new(shares: &ShareDifficulty, burst: u32, threads: usize) -> Option<Self> {
        let bucket = TokenBucket::per_minute(shares, burst)?;
        Some(Self {
            per_minute: bucket.per_minute,
            bucket: Mutex::new(bucket),
            threads: threads as u64,
            micros: AtomicU64::new(0),
        })
    }

    pub(crate) fn take(&self) -> bool {
        let rate = scaled_rate(
            self.per_minute,
            self.threads,
            self.micros.load(Ordering::Relaxed),
        );
        self.bucket.lock().is_ok_and(|mut bucket| {
            bucket.per_minute = rate;
            bucket.allow()
        })
    }

    pub(crate) fn refund(&self) {
        if let Ok(mut bucket) = self.bucket.lock() {
            bucket.refund();
        }
    }

    /// One finished check; the average follows a change of mode within a few checks.
    pub(crate) fn checked(&self, took: Duration) {
        let sample = u64::try_from(took.as_micros())
            .unwrap_or(u64::MAX)
            .clamp(1, SLOWEST_CHECK_MICROS);
        let _ = self
            .micros
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |known| {
                Some(if known == 0 {
                    sample
                } else {
                    (known * 7).saturating_add(sample) / 8
                })
            });
    }
}

/// The bucket rate for checks that fit into the unproven part of the verify threads: at least one a
/// second per thread, at most `per_minute`.
fn scaled_rate(per_minute: u64, threads: u64, micros: u64) -> u64 {
    if micros == 0 {
        return per_minute;
    }
    let micros = micros.min(SLOWEST_CHECK_MICROS);
    let checks = (threads.max(1).saturating_mul(60_000_000) / UNPROVEN_PART / micros).max(1);
    u64::try_from(u128::from(checks) << FRACTION_BITS)
        .unwrap_or(u64::MAX)
        .min(per_minute)
}

#[cfg(test)]
#[path = "tests/rate_limit.rs"]
mod tests;
