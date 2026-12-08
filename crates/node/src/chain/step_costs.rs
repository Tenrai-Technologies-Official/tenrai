//! Calls, wall time and CPU time of the calling thread for the checks of the node, since the start.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Step {
    /// A transaction checked for the pool.
    PoolCheck,
    /// The payment check inside it.
    PoolPayment,
    /// A block's work and transactions checked before it enters the work pool.
    BlockCheck,
    /// One payment checked inside a block.
    BlockPayment,
    /// A block payment the pool or an earlier block had checked under the same rules and anchor,
    /// which it therefore does not check again.
    BlockPaymentRepeat,
}

impl Step {
    pub const ALL: [Self; 5] = [
        Self::PoolCheck,
        Self::PoolPayment,
        Self::BlockCheck,
        Self::BlockPayment,
        Self::BlockPaymentRepeat,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::PoolCheck => "pool_check",
            Self::PoolPayment => "pool_payment",
            Self::BlockCheck => "block_check",
            Self::BlockPayment => "block_payment",
            Self::BlockPaymentRepeat => "block_payment_repeat",
        }
    }
}

struct Totals {
    calls: AtomicU64,
    wall_nanos: AtomicU64,
    cpu_nanos: AtomicU64,
}

static TOTALS: [Totals; 5] = [const {
    Totals {
        calls: AtomicU64::new(0),
        wall_nanos: AtomicU64::new(0),
        cpu_nanos: AtomicU64::new(0),
    }
}; 5];

fn nanos(duration: Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

/// Runs `work` and adds its call, wall time and CPU time on this thread to `step`.
pub(crate) fn timed<T>(step: Step, work: impl FnOnce() -> T) -> T {
    let wall = Instant::now();
    let cpu = tenrai_platform::thread_cpu_time();
    let result = work();
    let totals = &TOTALS[step as usize];
    totals.calls.fetch_add(1, Ordering::Relaxed);
    totals
        .wall_nanos
        .fetch_add(nanos(wall.elapsed()), Ordering::Relaxed);
    if let (Some(before), Some(after)) = (cpu, tenrai_platform::thread_cpu_time()) {
        totals
            .cpu_nanos
            .fetch_add(nanos(after.saturating_sub(before)), Ordering::Relaxed);
    }
    result
}

/// What one step cost since the start.
#[derive(Clone, Copy, Debug)]
pub struct StepCost {
    pub step: Step,
    pub calls: u64,
    pub wall: Duration,
    pub cpu: Duration,
}

pub fn step_costs() -> [StepCost; 5] {
    Step::ALL.map(|step| {
        let totals = &TOTALS[step as usize];
        StepCost {
            step,
            calls: totals.calls.load(Ordering::Relaxed),
            wall: Duration::from_nanos(totals.wall_nanos.load(Ordering::Relaxed)),
            cpu: Duration::from_nanos(totals.cpu_nanos.load(Ordering::Relaxed)),
        }
    })
}
