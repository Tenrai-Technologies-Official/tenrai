use std::time::Duration;

/// Speed-up a new batch size has to show.
const GAIN: f64 = 1.02;
/// One measurement; the best of `WINDOWS` counts.
const WINDOW: Duration = Duration::from_secs(2);
const WINDOW_BATCHES: u32 = 4;
const WINDOWS: u32 = 2;
/// A batch may take the target time divided or multiplied by this.
const SPAN: f64 = 4.0;
/// Not measured: a GPU clocks up in its first seconds.
const WARM_UP: Duration = Duration::from_secs(5);
const CALIBRATION_BATCHES: u32 = 32;
const OFF_RANGE_BATCHES: u32 = 3;

#[derive(Clone, Copy)]
pub(super) struct Limits {
    pub target: Duration,
    pub min: u32,
    pub max: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Direction {
    Up,
    Down,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Fixed,
    Timed,
    Calibrate,
    Measure,
    Try(Direction),
    /// Measures the old size again, as a device can speed up by itself while it warms up.
    Confirm(Direction),
    Settled,
}

#[derive(Default)]
struct Sample {
    skip: bool,
    hashes: u64,
    time: Duration,
    batches: u32,
    windows: u32,
    rate: f64,
}

/// Batch size of one device: fixed, held at the target time, or tuned for hashrate.
pub(super) struct Tuner {
    limits: Limits,
    phase: Phase,
    batch: u32,
    count: u32,
    warm: Duration,
    best: (u32, f64),
    trial: (u32, f64),
    moved: bool,
    sample: Sample,
}

impl Sample {
    /// True once every window of this batch size is measured.
    fn add(&mut self, batch: u32, elapsed: Duration) -> bool {
        // The first batch of a new size can include a buffer reallocation.
        if self.skip {
            self.skip = false;
            return false;
        }
        self.hashes += u64::from(batch);
        self.time += elapsed;
        self.batches += 1;
        if self.time < WINDOW || self.batches < WINDOW_BATCHES {
            return false;
        }
        self.rate = self.rate.max(self.hashes as f64 / self.time.as_secs_f64());
        self.windows += 1;
        (self.hashes, self.time, self.batches) = (0, Duration::ZERO, 0);
        self.windows == WINDOWS
    }
}

impl Tuner {
    pub(super) fn fixed(batch: u32) -> Self {
        let limits = Limits {
            target: Duration::ZERO,
            min: 1,
            max: u32::MAX,
        };
        Self::new(Phase::Fixed, batch, limits)
    }

    pub(super) fn timed(start: u32, limits: Limits) -> Self {
        Self::new(Phase::Timed, start, limits)
    }

    pub(super) fn auto(start: u32, limits: Limits) -> Self {
        Self::new(Phase::Calibrate, start, limits)
    }

    fn new(phase: Phase, start: u32, limits: Limits) -> Self {
        Self {
            phase,
            batch: start.clamp(limits.min, limits.max),
            limits,
            count: 0,
            warm: Duration::ZERO,
            best: (0, 0.0),
            trial: (0, 0.0),
            moved: false,
            sample: Sample::default(),
        }
    }

    pub(super) const fn batch(&self) -> u32 {
        self.batch
    }

    pub(super) fn set_limits(&mut self, max: u32, target: Duration) {
        if self.limits.max != max || self.limits.target != target {
            self.limits.max = max;
            self.limits.target = target;
            self.batch = self.batch.min(max);
            self.restart();
        }
    }

    /// `elapsed` is the time of the last batch; true when a tuning run settled.
    pub(super) fn record(&mut self, elapsed: Duration) -> bool {
        match self.phase {
            Phase::Fixed => false,
            Phase::Timed => {
                self.batch = self.scaled(elapsed);
                false
            }
            Phase::Calibrate => {
                self.calibrate(elapsed);
                false
            }
            Phase::Settled => {
                self.watch(elapsed);
                false
            }
            Phase::Measure | Phase::Try(_) | Phase::Confirm(_) => {
                self.sample.add(self.batch, elapsed) && self.decide()
            }
        }
    }

    pub(super) fn restart(&mut self) {
        if !matches!(self.phase, Phase::Fixed | Phase::Timed) {
            self.phase = Phase::Calibrate;
            self.count = 0;
            self.warm = Duration::ZERO;
            self.moved = false;
        }
    }

    fn scaled(&self, elapsed: Duration) -> u32 {
        let scale = self.limits.target.as_secs_f64() / elapsed.as_secs_f64().max(1e-4);
        (f64::from(self.batch) * scale.clamp(0.5, 2.0))
            .clamp(f64::from(self.limits.min), f64::from(self.limits.max)) as u32
    }

    fn off_target(&self, elapsed: Duration) -> f64 {
        elapsed.as_secs_f64() / self.limits.target.as_secs_f64().max(1e-4)
    }

    fn calibrate(&mut self, elapsed: Duration) {
        let next = self.scaled(elapsed);
        let near = (0.75..=1.33).contains(&self.off_target(elapsed));
        self.count += 1;
        self.warm += elapsed;
        if ((near || next == self.batch) && self.warm >= WARM_UP)
            || self.count >= CALIBRATION_BATCHES
        {
            self.begin(Phase::Measure, self.batch);
        } else if !near {
            self.batch = next;
        }
    }

    /// Tunes again when settled batches stay far off the target time.
    fn watch(&mut self, elapsed: Duration) {
        let range = 1.0 / (SPAN * 2.0)..=SPAN * 2.0;
        if range.contains(&self.off_target(elapsed)) {
            self.count = 0;
            return;
        }
        self.count += 1;
        if self.count >= OFF_RANGE_BATCHES {
            self.restart();
        }
    }

    fn begin(&mut self, phase: Phase, batch: u32) {
        self.phase = phase;
        self.batch = batch;
        self.sample = Sample {
            skip: true,
            ..Sample::default()
        };
    }

    fn decide(&mut self) -> bool {
        let rate = self.sample.rate;
        match self.phase {
            Phase::Measure => {
                self.best = (self.batch, rate);
                self.step(Direction::Up)
            }
            Phase::Try(direction) if rate >= self.best.1 * GAIN => {
                self.trial = (self.batch, rate);
                self.begin(Phase::Confirm(direction), self.best.0);
                false
            }
            Phase::Confirm(direction) if self.trial.1 >= rate * GAIN => {
                self.best = self.trial;
                self.moved = true;
                self.step(direction)
            }
            Phase::Confirm(direction) => {
                self.best.1 = rate;
                self.give_up(direction)
            }
            Phase::Try(direction) => self.give_up(direction),
            _ => self.settle(),
        }
    }

    fn step(&mut self, direction: Direction) -> bool {
        let (batch, rate) = self.best;
        let next = match direction {
            Direction::Up => batch.saturating_mul(2).min(self.limits.max),
            Direction::Down => (batch / 2).max(self.limits.min),
        };
        let target = self.limits.target.as_secs_f64();
        if next != batch && (target / SPAN..=target * SPAN).contains(&(f64::from(next) / rate)) {
            self.begin(Phase::Try(direction), next);
            return false;
        }
        self.give_up(direction)
    }

    /// Smaller sizes are only tried if no larger one won.
    fn give_up(&mut self, direction: Direction) -> bool {
        if direction == Direction::Up && !self.moved {
            return self.step(Direction::Down);
        }
        self.settle()
    }

    fn settle(&mut self) -> bool {
        self.batch = self.best.0;
        self.phase = Phase::Settled;
        self.count = 0;
        true
    }
}

#[cfg(test)]
#[path = "../tests/tune.rs"]
mod tests;
