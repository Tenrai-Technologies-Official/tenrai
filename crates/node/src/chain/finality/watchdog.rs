//! Watches the finality service from a thread of its own and stops the process for a supervised
//! restart when the service cannot go on: when proposal checks hang on two threads at once, or
//! when the service's loop stops turning. The stop needs nothing from the stuck threads: no
//! return of the service, no destructor, no join and no finished log write. Every vote the node
//! signed was synced before it was sent, so the restarted node finds them all.

use super::proposal_checks::ChecksHealth;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

/// The exit that asks the supervisor for a restart, as the service unit's `RestartForceExitStatus`.
pub const RESTART_EXIT_CODE: i32 = 75;

/// How often the watchdog looks.
#[cfg(not(test))]
const LOOK_EVERY: Duration = Duration::from_secs(1);
#[cfg(test)]
const LOOK_EVERY: Duration = Duration::from_millis(20);

/// When the watchdog stops the process.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    /// How long proposal checks may hang on a second thread while the one given up on hangs too:
    /// both wait for the same store then.
    pub(crate) stall: Duration,
    /// How long the service's loop may stand still. It turns at least at every round timer, a few
    /// seconds apart, and runs no step that takes minutes.
    pub(crate) loop_stuck: Duration,
}

impl Limits {
    /// The limits of a running node, also under test: only the watchdog's own tests shorten them.
    pub(crate) const SERVICE: Self = Self {
        stall: Duration::from_secs(60),
        loop_stuck: Duration::from_secs(600),
    };
}

/// How long the stop waits for its log line before it leaves without it.
const LOG_WAIT: Duration = Duration::from_secs(2);

/// Milliseconds on the watchdog's clock, never 0, so 0 can mean "not set".
pub(crate) fn millis_now() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    let elapsed = START.get_or_init(Instant::now).elapsed().as_millis();
    u64::try_from(elapsed).unwrap_or(u64::MAX).saturating_add(1)
}

const PAUSED: u64 = u64::MAX;

/// The time of the last service heartbeat, or its pause state.
#[derive(Default)]
pub(crate) struct Heartbeat(AtomicU64);

impl Heartbeat {
    pub(crate) fn beat(&self) {
        self.0.store(millis_now(), Ordering::Release);
    }

    /// Stops watching the loop, as while it waits for nothing on purpose.
    pub(crate) fn pause(&self) {
        self.0.store(PAUSED, Ordering::Release);
    }

    fn is_paused(&self) -> bool {
        self.0.load(Ordering::Acquire) == PAUSED
    }

    fn stuck_for(&self) -> Option<Duration> {
        match self.0.load(Ordering::Acquire) {
            0 | PAUSED => None,
            last => Some(Duration::from_millis(millis_now().saturating_sub(last))),
        }
    }
}

/// Why the service cannot go on, if it cannot.
fn reason_to_restart(
    checks: &ChecksHealth,
    heartbeat: &Heartbeat,
    limits: Limits,
) -> Option<&'static str> {
    if heartbeat.is_paused() {
        return None;
    }
    if checks
        .stalled_for()
        .is_some_and(|stalled| stalled >= limits.stall)
    {
        return Some("proposal checks hang on two threads that wait for the store");
    }
    if heartbeat
        .stuck_for()
        .is_some_and(|stuck| stuck >= limits.loop_stuck)
    {
        return Some("the finality service's loop stopped turning");
    }
    None
}

/// The watchdog's thread; it stops watching once this is dropped, as when the service ends.
pub(crate) struct Watchdog {
    disarmed: Arc<AtomicBool>,
}

impl Watchdog {
    /// Starts watching `checks` and `heartbeat` until dropped or until `stopping` says the node
    /// stops; past `Limits::SERVICE` the process exits with `RESTART_EXIT_CODE`.
    pub(crate) fn start(
        checks: Arc<ChecksHealth>,
        heartbeat: Arc<Heartbeat>,
        stopping: impl Fn() -> bool + Send + 'static,
    ) -> Self {
        Self::start_with(
            checks,
            heartbeat,
            Limits::SERVICE,
            stopping,
            stop_for_restart,
        )
    }

    fn start_with(
        checks: Arc<ChecksHealth>,
        heartbeat: Arc<Heartbeat>,
        limits: Limits,
        stopping: impl Fn() -> bool + Send + 'static,
        stop: impl FnOnce(&'static str) + Send + 'static,
    ) -> Self {
        let disarmed = Arc::new(AtomicBool::new(false));
        let watching = Arc::clone(&disarmed);
        let started = std::thread::Builder::new()
            .name("finality-watchdog".into())
            .spawn(move || {
                loop {
                    std::thread::sleep(LOOK_EVERY);
                    if watching.load(Ordering::Acquire) || stopping() {
                        return;
                    }
                    if let Some(reason) = reason_to_restart(&checks, &heartbeat, limits) {
                        stop(reason);
                        return;
                    }
                }
            });
        if let Err(error) = started {
            tracing::warn!(%error, "no thread to watch the finality service");
        }
        Self { disarmed }
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        self.disarmed.store(true, Ordering::Release);
    }
}

/// Ends the process for its supervisor to start it again. A thread that leaves after `LOG_WAIT`
/// is armed first, so a log write that hangs on a full pipe or journal cannot hold the exit up.
fn stop_for_restart(reason: &'static str) {
    let armed = std::thread::Builder::new()
        .name("restart".into())
        .spawn(|| {
            std::thread::sleep(LOG_WAIT);
            tenrai_platform::exit_now(RESTART_EXIT_CODE);
        })
        .is_ok();
    if armed {
        tracing::error!(reason, "the node stops for a supervised restart");
    }
    tenrai_platform::exit_now(RESTART_EXIT_CODE);
}

#[cfg(test)]
#[path = "watchdog_tests.rs"]
mod tests;
