use std::time::{Duration, Instant};

pub(super) const REFILL_WINDOW: Duration = Duration::from_secs(60);

/// A spent burst throttles instead of blocking.
pub(super) struct ByteBudget {
    capacity: u64,
    refill_per_window: u64,
    credit: u128,
    reserved: u64,
    refilled_at: Instant,
}

impl ByteBudget {
    pub(super) fn new(capacity: usize) -> Self {
        Self::with_refill(capacity, capacity)
    }

    pub(super) fn with_refill(capacity: usize, refill_per_window: usize) -> Self {
        Self::with_refill_at(capacity, refill_per_window, Instant::now())
    }

    pub(super) fn with_refill_at(capacity: usize, refill_per_window: usize, now: Instant) -> Self {
        let capacity = capacity as u64;
        Self {
            capacity,
            refill_per_window: refill_per_window as u64,
            credit: Self::cost(capacity),
            reserved: 0,
            refilled_at: now,
        }
    }

    pub(super) fn can_take_at(&self, now: Instant, bytes: usize) -> bool {
        Self::cost(bytes as u64) <= self.credit_at(now)
    }

    pub(super) fn take_at(&mut self, now: Instant, bytes: usize) -> bool {
        let Some(left) = self.credit_at(now).checked_sub(Self::cost(bytes as u64)) else {
            return false;
        };
        self.credit = left;
        self.refilled_at = now.max(self.refilled_at);
        true
    }

    /// Returns bytes taken for something that turned out not to count.
    pub(super) fn give_back_at(&mut self, now: Instant, bytes: usize) {
        self.credit = (self.credit_at(now) + Self::cost(bytes as u64))
            .min(Self::cost(self.capacity - self.reserved));
        self.refilled_at = now.max(self.refilled_at);
    }

    /// Holds bytes for work that has not built its response yet.
    pub(super) fn reserve_at(&mut self, now: Instant, bytes: usize) -> bool {
        let Some(reserved) = self.reserved.checked_add(bytes as u64) else {
            return false;
        };
        if reserved > self.capacity {
            return false;
        }
        if !self.take_at(now, bytes) {
            return false;
        }
        self.reserved = reserved;
        true
    }

    /// Cancels an unfinished response reservation.
    pub(super) fn release_at(&mut self, now: Instant, bytes: usize) -> bool {
        let bytes = bytes as u64;
        if bytes > self.reserved {
            return false;
        }
        let credit = self.credit_at(now);
        self.reserved -= bytes;
        self.credit = credit + Self::cost(bytes);
        self.refilled_at = now.max(self.refilled_at);
        true
    }

    /// Charges the encoded response and releases the unused reservation.
    pub(super) fn settle_at(&mut self, now: Instant, reserved: usize, actual: usize) -> bool {
        if actual > reserved {
            let released = self.release_at(now, reserved);
            debug_assert!(released, "response settlement must own its reservation");
            return false;
        }
        self.release_at(now, reserved) && self.take_at(now, actual)
    }

    fn cost(bytes: u64) -> u128 {
        u128::from(bytes) * REFILL_WINDOW.as_nanos()
    }

    fn credit_at(&self, now: Instant) -> u128 {
        let elapsed = now.saturating_duration_since(self.refilled_at);
        let gained = u128::from(self.refill_per_window).saturating_mul(elapsed.as_nanos());
        self.credit
            .saturating_add(gained)
            .min(Self::cost(self.capacity - self.reserved))
    }
}

#[cfg(test)]
#[path = "tests/sync/serve_budget.rs"]
mod tests;
