//! Progress of long local jobs, worded like the node's status line.

use std::time::{Duration, Instant};

/// How often a long job tells how far it came while the node waits for it.
pub const PROGRESS_EVERY: Duration = Duration::from_secs(30);

/// How often a long job tells how far it came while the node goes on beside it.
pub const BACKGROUND_PROGRESS_EVERY: Duration = Duration::from_secs(300);

/// For example "26.4 GB".
pub fn size_text(bytes: u64) -> String {
    format!("{} GB", gigabytes(bytes))
}

/// For example "12.0 GB in 45 min at 4.4 MB/s".
pub fn amount_in(bytes: u64, elapsed: Duration) -> String {
    let mut line = format!("{} GB in {}", gigabytes(bytes), duration(elapsed.as_secs()));
    let seconds = elapsed.as_secs_f64();
    if seconds >= 1.0 && bytes > 0 {
        line.push_str(&format!(
            " at {}",
            rate_text((bytes as f64 / seconds) as u64)
        ));
    }
    line
}

/// The bytes a long job has done, and the words for how far it came.
pub struct JobProgress {
    total: u64,
    done: u64,
    before: u64,
    started: Instant,
    told: Instant,
    every: Duration,
}

impl JobProgress {
    /// A job of `total` bytes of which `done` were there before it started; a line is due every
    /// `every`.
    pub fn new(total: u64, done: u64, every: Duration) -> Self {
        let now = Instant::now();
        let done = done.min(total);
        Self {
            total,
            done,
            before: done,
            started: now,
            told: now,
            every,
        }
    }

    pub fn add(&mut self, bytes: u64) {
        self.done = self.done.saturating_add(bytes).min(self.total);
    }

    /// Whether the next progress line is due; true at most once per interval.
    pub fn due(&mut self) -> bool {
        if self.told.elapsed() < self.every {
            return false;
        }
        self.told = Instant::now();
        true
    }

    pub const fn done(&self) -> u64 {
        self.done
    }

    pub const fn total(&self) -> u64 {
        self.total
    }

    /// For example "30.1 GB".
    pub fn size(&self) -> String {
        format!("{} GB", gigabytes(self.total))
    }

    /// For example "8.0 of 30.1 GB": what was there before the job started.
    pub fn there_before(&self) -> String {
        format!("{} of {} GB", gigabytes(self.before), gigabytes(self.total))
    }

    /// For example "10.0 of 30.1 GB (33%) at 4.7 MB/s, about 1 h 11 min left".
    pub fn line(&self) -> String {
        let mut line = format!(
            "{} of {} GB ({}%)",
            gigabytes(self.done),
            gigabytes(self.total),
            percent(self.done, self.total)
        );
        let rate = self.bytes_per_second();
        if rate > 0 {
            line.push_str(&format!(
                " at {}, about {} left",
                rate_text(rate),
                duration((self.total - self.done).div_ceil(rate))
            ));
        }
        line
    }

    /// For example "22.1 GB in 1 h 18 min at 4.7 MB/s": what this run did, not what was there.
    pub fn finished(&self) -> String {
        let mut line = format!(
            "{} GB in {}",
            gigabytes(self.done - self.before),
            duration(self.started.elapsed().as_secs())
        );
        let rate = self.bytes_per_second();
        if rate > 0 {
            line.push_str(&format!(" at {}", rate_text(rate)));
        }
        line
    }

    fn bytes_per_second(&self) -> u64 {
        let seconds = self.started.elapsed().as_secs_f64();
        if seconds < 1.0 {
            return 0;
        }
        ((self.done - self.before) as f64 / seconds) as u64
    }
}

fn percent(done: u64, total: u64) -> u64 {
    if total == 0 {
        return 100;
    }
    u64::try_from(u128::from(done) * 100 / u128::from(total)).unwrap_or(100)
}

fn gigabytes(bytes: u64) -> String {
    format!("{:.1}", bytes as f64 / 1_000_000_000.0)
}

fn rate_text(bytes_per_second: u64) -> String {
    match bytes_per_second {
        0..=999_999 => format!("{} kB/s", bytes_per_second.div_ceil(1_000)),
        _ => format!("{:.1} MB/s", bytes_per_second as f64 / 1_000_000.0),
    }
}

/// For example "12 min".
pub(crate) fn duration_text(elapsed: Duration) -> String {
    duration(elapsed.as_secs())
}

fn duration(seconds: u64) -> String {
    match seconds {
        0..=59 => format!("{seconds} s"),
        60..=3_599 => format!("{} min", seconds.div_ceil(60)),
        _ => format!("{} h {} min", seconds / 3_600, seconds % 3_600 / 60),
    }
}

#[cfg(test)]
#[path = "tests/progress.rs"]
mod tests;
