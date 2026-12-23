use std::time::{Duration, Instant};
use tenrai_mining::stratum::{ShareDifficulty, difficulty_of, target_for};
use tenrai_primitives::params::mining::{
    VARDIFF_CONFIDENCE, VARDIFF_HISTORY_SHARES, VARDIFF_MAX_STEP, VARDIFF_MIN_SHARES,
    VARDIFF_TOLERANCE_PERCENT,
};

#[derive(Clone, Debug)]
pub struct VardiffSettings {
    pub public: bool,
    pub start: ShareDifficulty,
    pub min: ShareDifficulty,
    pub max: Option<ShareDifficulty>,
    pub share_interval: Duration,
    pub allow_above_network: bool,
}

/// Per-worker share difficulty: the shares since the last change measure the hashrate, and the
/// difficulty moves once the rate is off the aim by more than the tolerance and than chance explains.
pub(crate) struct Vardiff {
    settings: VardiffSettings,
    difficulty: ShareDifficulty,
    wanted: ShareDifficulty,
    ceiling: ShareDifficulty,
    fixed: bool,
    since: Instant,
    shares: f64,
    work: f64,
}

impl VardiffSettings {
    pub(crate) fn limit_share_checks(&self, share: [u8; 32], block: [u8; 32]) -> bool {
        self.public && share > block
    }

    pub(crate) fn clamp(&self, difficulty: &ShareDifficulty) -> ShareDifficulty {
        let ceiling = self.max.clone().unwrap_or_else(ShareDifficulty::maximum);
        difficulty.clamp(&self.min, &ceiling)
    }

    /// The aimed share rate, for the share budgets.
    pub(crate) fn shares_per_minute(&self) -> ShareDifficulty {
        let seconds = self.share_interval.as_secs().max(1);
        ShareDifficulty::from_ratio(60, seconds).expect("a positive share interval")
    }
}

impl Vardiff {
    pub(crate) fn new(settings: VardiffSettings, now: Instant) -> Self {
        Self {
            difficulty: settings.start.clone(),
            wanted: settings.start.clone(),
            ceiling: ShareDifficulty::maximum(),
            settings,
            fixed: false,
            since: now,
            shares: 0.0,
            work: 0.0,
        }
    }

    pub(crate) fn difficulty(&self) -> &ShareDifficulty {
        &self.difficulty
    }

    pub(crate) const fn is_fixed(&self) -> bool {
        self.fixed
    }

    /// Apply a fixed request within the session's limits.
    pub(crate) fn fix(&mut self, difficulty: &ShareDifficulty) {
        self.fixed = true;
        let requested = self.settings.clamp(difficulty);
        self.wanted = if self.settings.public {
            requested.max(self.settings.start.clone())
        } else {
            requested
        };
        self.difficulty = self.wanted.clone().min(self.ceiling.clone());
    }

    pub(crate) fn target_for_job(&mut self, block_target: [u8; 32]) -> [u8; 32] {
        if self.settings.allow_above_network {
            return target_for(self.difficulty());
        }
        self.set_ceiling(&difficulty_of(&block_target));
        target_for(self.difficulty()).max(block_target)
    }

    fn set_ceiling(&mut self, network: &ShareDifficulty) {
        let limit = self
            .settings
            .max
            .clone()
            .map_or_else(|| network.clone(), |max| max.min(network.clone()));
        self.ceiling = limit.max(self.settings.min.clone());
        self.difficulty = self.wanted.clone().min(self.ceiling.clone());
    }

    /// Count a verified share at its assigned difficulty.
    pub(crate) fn record(
        &mut self,
        now: Instant,
        weight: &ShareDifficulty,
    ) -> Option<ShareDifficulty> {
        self.shares += 1.0;
        self.work += weight.as_f64();
        self.retarget(now)
    }

    pub(crate) fn retarget(&mut self, now: Instant) -> Option<ShareDifficulty> {
        if self.fixed && !self.settings.public {
            return None;
        }
        let elapsed = now.saturating_duration_since(self.since).as_secs_f64();
        let aim = self.settings.share_interval.as_secs_f64();
        let found = self.work / self.difficulty.as_f64();
        let ratio = if self.shares >= VARDIFF_MIN_SHARES {
            found * aim / elapsed.max(1.0)
        } else if elapsed >= VARDIFF_MIN_SHARES * aim {
            (found + 1.0) * aim / elapsed
        } else {
            return None;
        };
        if self.fixed && (self.shares < VARDIFF_MIN_SHARES || ratio <= VARDIFF_MAX_STEP) {
            self.forget(now, elapsed);
            return None;
        }
        let tolerance = f64::from(VARDIFF_TOLERANCE_PERCENT) / 100.0;
        let doubt = VARDIFF_CONFIDENCE / self.shares.max(1.0).sqrt();
        if ratio.ln().abs() <= (1.0 + tolerance.max(doubt)).ln() {
            self.forget(now, elapsed);
            return None;
        }
        let step = ratio.clamp(1.0 / VARDIFF_MAX_STEP, VARDIFF_MAX_STEP);
        let factor = ShareDifficulty::from_ratio((step * 1e6).round() as u64, 1_000_000)
            .expect("a fixed denominator");
        let next = self
            .settings
            .clamp(&self.difficulty.scale_by(&factor))
            .min(self.ceiling.clone());
        self.restart(now);
        if next == self.difficulty {
            return None;
        }
        if self.fixed && next <= self.wanted {
            return None;
        }
        self.wanted = next.clone();
        self.difficulty = next.clone();
        Some(next)
    }

    /// Halves old evidence once it holds more than the history allows, so a later change in
    /// hashrate still shows.
    fn forget(&mut self, now: Instant, elapsed: f64) {
        if self.shares > VARDIFF_HISTORY_SHARES {
            self.shares /= 2.0;
            self.work /= 2.0;
            self.since = now - Duration::from_secs_f64(elapsed / 2.0);
        }
    }

    fn restart(&mut self, now: Instant) {
        self.since = now;
        self.shares = 0.0;
        self.work = 0.0;
    }
}

#[cfg(test)]
#[path = "tests/vardiff.rs"]
mod tests;
