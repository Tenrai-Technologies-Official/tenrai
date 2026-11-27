use super::{
    MISCONDUCT_RETRY_BASE, MISCONDUCT_RETRY_MAX, RETRY_BASE, RETRY_JITTER_MIN_PERCENT, RETRY_MAX,
};
use libp2p::PeerId;
use rand_core::{OsRng, RngCore};
use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

static JITTER_FALLBACK_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Per-process reconnect jitter, neither persisted nor advertised.
#[derive(Clone, Copy)]
pub(super) struct RetryJitter {
    seed: u64,
}

impl RetryJitter {
    pub(super) fn local() -> Self {
        let mut bytes = [0_u8; 8];
        let mut rng = OsRng;
        if rng.try_fill_bytes(&mut bytes).is_ok() {
            return Self::with_seed(u64::from_le_bytes(bytes));
        }

        let sequence = JITTER_FALLBACK_COUNTER.fetch_add(1, Ordering::Relaxed);
        let clock = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos() as u64);
        Self::with_seed(clock ^ sequence.rotate_left(17) ^ u64::from(std::process::id()))
    }

    pub(super) const fn with_seed(seed: u64) -> Self {
        Self { seed }
    }

    pub(super) fn delay(self, peer_id: PeerId, failures: u8, sequence: u64) -> Duration {
        let ceiling = retry_delay(failures);
        let ceiling_millis = ceiling.as_millis();
        let floor_millis = ceiling_millis * u128::from(RETRY_JITTER_MIN_PERCENT) / 100;
        let width = ceiling_millis - floor_millis + 1;
        let offset = u128::from(self.sample(peer_id, failures, sequence)) % width;
        Duration::from_millis((floor_millis + offset) as u64)
    }

    pub(super) fn sample(self, peer_id: PeerId, failures: u8, sequence: u64) -> u64 {
        let mut value = self.seed ^ sequence.rotate_left(23) ^ u64::from(failures);
        for byte in peer_id.to_bytes() {
            value = value.rotate_left(7) ^ u64::from(byte);
            value = value.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        }
        mix_u64(value)
    }
}

fn mix_u64(mut value: u64) -> u64 {
    value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

pub(super) fn retry_delay(failures: u8) -> Duration {
    let exponent = u32::from(failures.saturating_sub(1).min(10));
    let seconds = RETRY_BASE
        .as_secs()
        .saturating_mul(1_u64 << exponent)
        .min(RETRY_MAX.as_secs());
    Duration::from_secs(seconds)
}

pub(super) fn misconduct_retry_delay(violations: u8) -> Duration {
    let exponent = u32::from(violations.saturating_sub(1).min(8));
    let seconds = MISCONDUCT_RETRY_BASE
        .as_secs()
        .saturating_mul(1_u64 << exponent)
        .min(MISCONDUCT_RETRY_MAX.as_secs());
    Duration::from_secs(seconds)
}

pub(super) fn deadline_after(now: Instant, delay: Duration) -> Instant {
    now.checked_add(delay).unwrap_or(now)
}
