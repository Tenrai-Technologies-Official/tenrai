use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Duration;
use tenrai_metrics::Histogram;

const BOUNDS: [f64; 12] = [
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0,
];

/// A step of producing or following a cut, as the metrics endpoint labels it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CutStep {
    /// Waiting for the engine lock, summed over one cut.
    LockWait,
    Copy,
    Build,
    Certify,
    Prepare,
    /// A follower re-running a received cut on a copy.
    Replay,
    Install,
}

impl CutStep {
    pub const ALL: [Self; 7] = [
        Self::LockWait,
        Self::Copy,
        Self::Build,
        Self::Certify,
        Self::Prepare,
        Self::Replay,
        Self::Install,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::LockWait => "lock_wait",
            Self::Copy => "copy",
            Self::Build => "build",
            Self::Certify => "certify",
            Self::Prepare => "prepare",
            Self::Replay => "replay",
            Self::Install => "install",
        }
    }
}

/// Events recorded for the proposal grace period.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProposalGrace {
    /// The proposal timer was extended.
    Given,
    /// The extension expired before a proposal arrived.
    InVain,
}

impl ProposalGrace {
    pub const ALL: [Self; 2] = [Self::Given, Self::InVain];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Given => "given",
            Self::InVain => "in_vain",
        }
    }
}

/// Timings for cut processing and metrics for proposal grace.
pub struct CutTimings {
    steps: [Histogram; 7],
    graces: [AtomicU64; 2],
}

impl Default for CutTimings {
    fn default() -> Self {
        Self {
            steps: std::array::from_fn(|_| Histogram::new(&BOUNDS)),
            graces: Default::default(),
        }
    }
}

impl CutTimings {
    pub fn record(&self, step: CutStep, took: Duration) {
        self.histogram(step).observe(took);
    }

    pub fn histogram(&self, step: CutStep) -> &Histogram {
        &self.steps[step as usize]
    }

    pub fn note_grace(&self, grace: ProposalGrace) {
        self.graces[grace as usize].fetch_add(1, Relaxed);
    }

    pub fn graces(&self, grace: ProposalGrace) -> u64 {
        self.graces[grace as usize].load(Relaxed)
    }
}
