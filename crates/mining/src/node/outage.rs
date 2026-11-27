use std::time::{Duration, Instant};

/// Effect of a failed node request on the current mining job.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outage {
    /// Short enough to keep the current work.
    Brief,
    /// Work pauses now.
    Paused,
    /// Work stays paused and a reminder is due; the node has failed this long.
    Lasting(Duration),
    /// Work stays paused with nothing new to say.
    Quiet,
}

/// Tracks a failing node: work pauses after `patience`, with a reminder at most every `reminder`.
#[derive(Clone, Debug)]
pub struct NodeOutage {
    patience: Duration,
    reminder: Duration,
    since: Option<Instant>,
    paused: bool,
    reported: Option<Instant>,
}

impl NodeOutage {
    pub const fn new(patience: Duration, reminder: Duration) -> Self {
        Self {
            patience,
            reminder,
            since: None,
            paused: false,
            reported: None,
        }
    }

    pub fn failed(&mut self) -> Outage {
        self.failed_at(Instant::now())
    }

    pub fn failed_at(&mut self, now: Instant) -> Outage {
        let since = *self.since.get_or_insert(now);
        if !self.paused {
            if now.saturating_duration_since(since) < self.patience {
                return Outage::Brief;
            }
            self.paused = true;
            self.reported = Some(now);
            return Outage::Paused;
        }
        if self
            .reported
            .is_some_and(|at| now.saturating_duration_since(at) < self.reminder)
        {
            return Outage::Quiet;
        }
        self.reported = Some(now);
        Outage::Lasting(now.saturating_duration_since(since))
    }

    /// The node answered again: how long it failed, when work had paused for it.
    pub fn recovered(&mut self) -> Option<Duration> {
        self.recovered_at(Instant::now())
    }

    pub fn recovered_at(&mut self, now: Instant) -> Option<Duration> {
        let since = self.since.take();
        self.reported = None;
        std::mem::take(&mut self.paused)
            .then(|| since.map_or(Duration::ZERO, |since| now.saturating_duration_since(since)))
    }

    pub const fn is_paused(&self) -> bool {
        self.paused
    }
}

/// `40 s`, `3 min`, `2 h 5 min`.
pub fn waited(duration: Duration) -> String {
    let seconds = duration.as_secs();
    match seconds {
        0..=59 => format!("{seconds} s"),
        60..=3_599 => format!("{} min", seconds / 60),
        _ => format!("{} h {} min", seconds / 3_600, seconds % 3_600 / 60),
    }
}

#[cfg(test)]
#[path = "tests/outage.rs"]
mod tests;
