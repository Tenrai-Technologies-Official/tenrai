use std::time::{Duration, Instant};

pub(super) const REFILL_WINDOW: Duration = Duration::from_secs(60);

/// A spent burst throttles instead of blocking.
pub(super) struct ByteBudget {
    capacity: u64,
    refill_per_window: u64,
    available: u64,
    reserved: u64,
    refilled_at: Instant,
}

impl ByteBudget {
    pub(super) fn new(capacity: usize) -> Self {
        Self::with_refill(capacity, capacity)
    }

    pub(super) fn with_refill(capacity: usize, refill_per_window: usize) -> Self {
        let capacity = capacity as u64;
        Self {
            capacity,
            refill_per_window: refill_per_window as u64,
            available: capacity,
            reserved: 0,
            refilled_at: Instant::now(),
        }
    }

    pub(super) fn can_take_at(&self, now: Instant, bytes: usize) -> bool {
        bytes as u64 <= self.capacity && bytes as u64 <= self.available_at(now)
    }

    pub(super) fn take_at(&mut self, now: Instant, bytes: usize) -> bool {
        if !self.can_take_at(now, bytes) {
            return false;
        }
        self.available = self.available_at(now) - bytes as u64;
        self.refilled_at = now;
        true
    }

    /// Returns bytes taken for something that turned out not to count.
    pub(super) fn give_back_at(&mut self, now: Instant, bytes: usize) {
        self.available = self
            .available_at(now)
            .saturating_add(bytes as u64)
            .min(self.capacity.saturating_sub(self.reserved));
        self.refilled_at = now;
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
        let available = self.available_at(now);
        self.reserved -= bytes;
        self.available = available
            .saturating_add(bytes)
            .min(self.capacity.saturating_sub(self.reserved));
        self.refilled_at = now;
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

    fn available_at(&self, now: Instant) -> u64 {
        let elapsed = now.saturating_duration_since(self.refilled_at);
        let gained = u128::from(self.refill_per_window).saturating_mul(elapsed.as_nanos())
            / REFILL_WINDOW.as_nanos();
        self.available
            .saturating_add(u64::try_from(gained).unwrap_or(u64::MAX))
            .min(self.capacity.saturating_sub(self.reserved))
    }
}

#[cfg(test)]
#[path = "tests/sync/serve_budget.rs"]
mod tests;
