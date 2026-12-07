//! The steps of one admission check, timed while a client traces.

use super::{Stage, note, on};
use std::{
    cell::Cell,
    fmt::Write as _,
    time::{Duration, Instant},
};
use tenrai_primitives::Hash384;

thread_local! {
    /// How long this thread last waited for the engine lock and held it, while a client traces.
    static LAST_LOCK: Cell<(Duration, Duration)> = const { Cell::new((Duration::ZERO, Duration::ZERO)) };
}

/// Notes one use of the engine lock by this thread for the steps a trace times.
pub(crate) fn note_lock(waited: Duration, held: Duration) {
    if on() {
        LAST_LOCK.set((waited, held));
    }
}

/// Times the steps of one check of a block and writes them, in microseconds, as one `checked`
/// event when dropped, also when the check ends early.
pub(crate) struct Steps {
    block: Hash384,
    last: Instant,
    parts: String,
}

impl Steps {
    /// Nothing, at no cost, while nobody traces.
    pub(crate) fn start(block: impl FnOnce() -> Hash384) -> Option<Self> {
        on().then(|| {
            LAST_LOCK.set((Duration::ZERO, Duration::ZERO));
            Self {
                block: block(),
                last: Instant::now(),
                parts: String::new(),
            }
        })
    }

    /// Ends step `name`. A step that took the engine lock adds how long it waited for the lock
    /// and held it; one that gave up waiting shows a wait of 0 and its whole time.
    fn mark(&mut self, name: &str, locked: bool) {
        let now = Instant::now();
        let took = now.saturating_duration_since(self.last);
        let _ = write!(self.parts, "{name}={} ", took.as_micros());
        if locked {
            let (waited, held) = LAST_LOCK.replace((Duration::ZERO, Duration::ZERO));
            let _ = write!(
                self.parts,
                "{name}_wait={} {name}_held={} ",
                waited.as_micros(),
                held.as_micros()
            );
        }
        self.last = now;
    }

    fn add(&mut self, name: &str, value: impl std::fmt::Display) {
        let _ = write!(self.parts, "{name}={value} ");
    }
}

impl Drop for Steps {
    fn drop(&mut self) {
        note(
            &self.block,
            Stage::Checked,
            format_args!("{}", self.parts.trim_end()),
        );
    }
}

/// Ends step `name` of a check that may not be traced.
pub(crate) fn mark(steps: &mut Option<Steps>, name: &str, locked: bool) {
    if let Some(steps) = steps {
        steps.mark(name, locked);
    }
}

/// Adds a value, such as how many transactions were missing, to a check that may not be traced.
pub(crate) fn add(steps: &mut Option<Steps>, name: &str, value: impl std::fmt::Display) {
    if let Some(steps) = steps {
        steps.add(name, value);
    }
}
