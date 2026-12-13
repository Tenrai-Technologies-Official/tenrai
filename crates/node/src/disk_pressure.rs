use std::{
    io,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU8, Ordering},
    },
    time::{Duration, Instant},
};

use serde::Deserialize;
use thiserror::Error;

/// Lowest supported interval for free-space checks.
pub const MIN_DISK_PRESSURE_POLL_INTERVAL: Duration = Duration::from_secs(1);

/// Longest supported interval for free-space checks.
pub const MAX_DISK_PRESSURE_POLL_INTERVAL: Duration = Duration::from_secs(300);

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum DiskPressureMode {
    #[default]
    Observe,
    Enforce,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DiskPressure {
    Healthy,
    Soft,
    Hard,
    Unknown,
}

impl DiskPressure {
    const HEALTHY: u8 = 0;
    const SOFT: u8 = 1;
    const HARD: u8 = 2;
    const UNKNOWN: u8 = 3;

    const fn as_u8(self) -> u8 {
        match self {
            Self::Healthy => Self::HEALTHY,
            Self::Soft => Self::SOFT,
            Self::Hard => Self::HARD,
            Self::Unknown => Self::UNKNOWN,
        }
    }

    const fn from_u8(value: u8) -> Self {
        match value {
            Self::HEALTHY => Self::Healthy,
            Self::SOFT => Self::Soft,
            Self::HARD => Self::Hard,
            _ => Self::Unknown,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DiskPressureConfig {
    mode: DiskPressureMode,
    hard_free_bytes: u64,
    soft_free_bytes: u64,
    recovery_free_bytes: u64,
    poll_interval: Duration,
}

impl DiskPressureConfig {
    pub fn new(
        mode: DiskPressureMode,
        hard_free_bytes: u64,
        soft_free_bytes: u64,
        recovery_free_bytes: u64,
        poll_interval: Duration,
    ) -> Result<Self, DiskPressureConfigError> {
        if hard_free_bytes == 0 || soft_free_bytes == 0 || recovery_free_bytes == 0 {
            return Err(DiskPressureConfigError::ZeroThreshold);
        }
        if hard_free_bytes >= soft_free_bytes || soft_free_bytes >= recovery_free_bytes {
            return Err(DiskPressureConfigError::ThresholdOrder);
        }
        if poll_interval < MIN_DISK_PRESSURE_POLL_INTERVAL {
            return Err(DiskPressureConfigError::PollIntervalTooShort);
        }
        if poll_interval > MAX_DISK_PRESSURE_POLL_INTERVAL {
            return Err(DiskPressureConfigError::PollIntervalTooLong);
        }
        Ok(Self {
            mode,
            hard_free_bytes,
            soft_free_bytes,
            recovery_free_bytes,
            poll_interval,
        })
    }

    pub const fn mode(self) -> DiskPressureMode {
        self.mode
    }

    pub const fn hard_free_bytes(self) -> u64 {
        self.hard_free_bytes
    }

    pub const fn soft_free_bytes(self) -> u64 {
        self.soft_free_bytes
    }

    pub const fn recovery_free_bytes(self) -> u64 {
        self.recovery_free_bytes
    }

    pub const fn poll_interval(self) -> Duration {
        self.poll_interval
    }
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum DiskPressureConfigError {
    #[error("disk-pressure free-space thresholds must be nonzero")]
    ZeroThreshold,
    #[error("disk-pressure thresholds must satisfy hard < soft < recovery")]
    ThresholdOrder,
    #[error("disk-pressure poll interval is below the supported minimum")]
    PollIntervalTooShort,
    #[error("disk-pressure poll interval exceeds the supported maximum")]
    PollIntervalTooLong,
}

/// Applies the free-space hysteresis rules to one successful probe.
pub const fn transition_disk_pressure(
    previous: DiskPressure,
    available_bytes: u64,
    config: DiskPressureConfig,
) -> DiskPressure {
    if available_bytes <= config.hard_free_bytes {
        return DiskPressure::Hard;
    }
    match previous {
        DiskPressure::Hard if available_bytes < config.soft_free_bytes => DiskPressure::Hard,
        DiskPressure::Hard if available_bytes < config.recovery_free_bytes => DiskPressure::Soft,
        DiskPressure::Soft if available_bytes < config.recovery_free_bytes => DiskPressure::Soft,
        DiskPressure::Healthy if available_bytes <= config.soft_free_bytes => DiskPressure::Soft,
        DiskPressure::Unknown if available_bytes <= config.soft_free_bytes => DiskPressure::Soft,
        _ => DiskPressure::Healthy,
    }
}

#[derive(Clone)]
pub struct DiskPressureMonitor {
    inner: Arc<DiskPressureMonitorInner>,
}

struct DiskPressureMonitorInner {
    path: PathBuf,
    config: DiskPressureConfig,
    pressure: AtomicU8,
    available_bytes: Mutex<Option<u64>>,
    schedule: Mutex<PollSchedule>,
}

#[derive(Default)]
struct PollSchedule {
    last_attempt: Option<Instant>,
}

impl DiskPressureMonitor {
    pub fn new(path: impl Into<PathBuf>, config: DiskPressureConfig) -> Self {
        Self {
            inner: Arc::new(DiskPressureMonitorInner {
                path: path.into(),
                config,
                pressure: AtomicU8::new(DiskPressure::Unknown.as_u8()),
                available_bytes: Mutex::new(None),
                schedule: Mutex::new(PollSchedule::default()),
            }),
        }
    }

    pub fn path(&self) -> &Path {
        &self.inner.path
    }

    pub fn config(&self) -> DiskPressureConfig {
        self.inner.config
    }

    pub fn pressure(&self) -> DiskPressure {
        DiskPressure::from_u8(self.inner.pressure.load(Ordering::Acquire))
    }

    pub(crate) fn sampled_available_bytes(&self) -> Option<u64> {
        *self
            .inner
            .available_bytes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Whether a new canonical-state commit may start on this node.
    pub fn allows_durable_commit(&self) -> bool {
        matches!(self.inner.config.mode(), DiskPressureMode::Observe)
            || !matches!(self.pressure(), DiskPressure::Hard | DiskPressure::Unknown)
    }

    /// Whether optional ingress may add more local data.
    pub fn allows_optional_ingress(&self) -> bool {
        matches!(self.inner.config.mode(), DiskPressureMode::Observe)
            || matches!(self.pressure(), DiskPressure::Healthy)
    }

    pub fn pauses_optional_background_work(&self) -> bool {
        matches!(self.inner.config.mode(), DiskPressureMode::Enforce)
            && matches!(
                self.pressure(),
                DiskPressure::Soft | DiskPressure::Hard | DiskPressure::Unknown
            )
    }

    /// Whether a snapshot export has to stop: it keeps a quarter of the band up to the recovery
    /// level free above the soft one, so its own growth never makes the node turn ingress away.
    pub fn export_short_of_room(&self) -> bool {
        let config = self.inner.config;
        let floor = config.soft_free_bytes()
            + (config.recovery_free_bytes() - config.soft_free_bytes()) / 4;
        self.pauses_optional_background_work()
            || (matches!(config.mode(), DiskPressureMode::Enforce)
                && self
                    .sampled_available_bytes()
                    .is_some_and(|free| free < floor))
    }

    pub fn poll(&self) -> DiskPressure {
        self.poll_with(tenrai_platform::available_disk_bytes)
    }

    pub fn poll_if_due(&self) -> Option<DiskPressure> {
        let now = Instant::now();
        let mut schedule = self
            .inner
            .schedule
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if schedule.last_attempt.is_some_and(|last| {
            now.saturating_duration_since(last) < self.inner.config.poll_interval
        }) {
            return None;
        }
        schedule.last_attempt = Some(now);
        drop(schedule);
        Some(self.poll())
    }

    pub fn poll_with<F>(&self, probe: F) -> DiskPressure
    where
        F: FnOnce(&Path) -> io::Result<u64>,
    {
        self.observe_probe_result(probe(&self.inner.path))
    }

    pub fn observe_probe_result(&self, result: io::Result<u64>) -> DiskPressure {
        let available_bytes = result.ok();
        let mut sampled = self
            .inner
            .available_bytes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let next = match available_bytes {
            Some(available_bytes) => {
                transition_disk_pressure(self.pressure(), available_bytes, self.inner.config)
            }
            None => DiskPressure::Unknown,
        };
        *sampled = available_bytes;
        self.inner.pressure.store(next.as_u8(), Ordering::Release);
        next
    }
}

#[cfg(test)]
mod tests;
