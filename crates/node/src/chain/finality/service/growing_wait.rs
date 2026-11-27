//! Logical round waits grow without turning a distant view into a native timer overflow.

use std::time::Duration;
use tokio::time::Instant;

const TIMER_SLICE: Duration = Duration::from_secs(60);
const NANOS_PER_SECOND: u128 = 1_000_000_000;

#[derive(Clone, Copy, Debug)]
pub(super) struct GrowingWait {
    started: Instant,
    duration: Duration,
}

impl GrowingWait {
    pub(super) fn new(started: Instant, duration: Duration) -> Self {
        Self { started, duration }
    }

    /// Linear growth preserves the base wait at view zero and has no operational latency cap.
    pub(super) fn for_view(started: Instant, base: Duration, view: u64) -> Self {
        let nanos = base.as_nanos().saturating_mul(u128::from(view) + 1);
        let duration = match u64::try_from(nanos / NANOS_PER_SECOND) {
            Ok(seconds) => Duration::new(seconds, (nanos % NANOS_PER_SECOND) as u32),
            Err(_) => Duration::MAX,
        };
        Self::new(started, duration)
    }

    #[cfg(test)]
    pub(super) fn duration(self) -> Duration {
        self.duration
    }

    pub(super) fn remaining(self, now: Instant) -> Duration {
        self.duration
            .saturating_sub(now.saturating_duration_since(self.started))
    }

    pub(super) fn is_due(self, now: Instant) -> bool {
        self.remaining(now).is_zero()
    }

    /// Only a short slice enters the runtime timer. Waking does not itself expire the wait.
    pub(super) fn next_wake(self, now: Instant) -> Instant {
        let mut slice = self.remaining(now).min(TIMER_SLICE);
        loop {
            if let Some(wake) = now.checked_add(slice) {
                return wake;
            }
            // Even an artificial Instant near its native endpoint must not panic.
            slice /= 2;
        }
    }

    pub(super) fn end_early(&mut self, now: Instant) {
        *self = Self::new(now, Duration::ZERO);
    }
}

#[cfg(test)]
mod tests;
