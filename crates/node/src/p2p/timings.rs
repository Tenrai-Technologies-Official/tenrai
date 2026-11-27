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

/// How long the steps of the cuts this node produced or followed took.
pub struct CutTimings {
    steps: [Histogram; 7],
}

impl Default for CutTimings {
    fn default() -> Self {
        Self {
            steps: std::array::from_fn(|_| Histogram::new(&BOUNDS)),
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
}
