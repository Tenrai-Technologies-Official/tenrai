use serde::Serialize;
use std::collections::{BTreeMap, VecDeque};

const STEP_SECONDS: u64 = 60;
const POINTS: usize = 1_440;

/// A day of figures, one point a minute, for the dashboard charts.
pub struct History {
    names: &'static [&'static str],
    points: VecDeque<(u64, Vec<Option<f64>>)>,
}

/// `times` are Unix seconds at minute boundaries. Missing samples are `null`.
#[derive(Clone, Debug, Serialize)]
pub struct HistoryView {
    pub step_seconds: u64,
    pub times: Vec<u64>,
    pub series: BTreeMap<&'static str, Vec<Option<f64>>>,
}

impl History {
    pub fn new(names: &'static [&'static str]) -> Self {
        Self {
            names,
            points: VecDeque::with_capacity(POINTS),
        }
    }

    /// `values` in the order of the names; a later reading in the same minute replaces the earlier one.
    pub fn record(&mut self, unix_seconds: u64, values: &[Option<f64>]) {
        let minute = unix_seconds - unix_seconds % STEP_SECONDS;
        let values: Vec<_> = (0..self.names.len())
            .map(|index| {
                values
                    .get(index)
                    .copied()
                    .flatten()
                    .filter(|value| value.is_finite())
                    // An empty sum is -0.0; adding 0.0 makes it a plain 0.
                    .map(|value| value + 0.0)
            })
            .collect();
        match self.points.back_mut() {
            Some((last, kept)) if *last == minute => *kept = values,
            Some((last, _)) if *last > minute => {}
            _ => self.points.push_back((minute, values)),
        }
        let oldest = minute.saturating_sub(STEP_SECONDS * (POINTS as u64 - 1));
        while self.points.len() > POINTS
            || self.points.front().is_some_and(|(time, _)| *time < oldest)
        {
            self.points.pop_front();
        }
    }

    pub fn view(&self) -> HistoryView {
        HistoryView {
            step_seconds: STEP_SECONDS,
            times: self.points.iter().map(|(time, _)| *time).collect(),
            series: self
                .names
                .iter()
                .enumerate()
                .map(|(index, name)| {
                    let values = self.points.iter().map(|(_, values)| values[index]);
                    (*name, values.collect())
                })
                .collect(),
        }
    }
}

/// One figure a minute for a day in eight bytes a point, for many small charts.
#[derive(Default)]
pub struct Series {
    points: VecDeque<(u32, f32)>,
}

impl Series {
    pub fn record(&mut self, unix_seconds: u64, value: f64) {
        if !value.is_finite() {
            return;
        }
        let minute = u32::try_from(unix_seconds / STEP_SECONDS).unwrap_or(u32::MAX);
        let value = value as f32 + 0.0;
        match self.points.back_mut() {
            Some((last, kept)) if *last == minute => *kept = value,
            Some((last, _)) if *last > minute => {}
            _ => self.points.push_back((minute, value)),
        }
        let oldest = minute.saturating_sub(POINTS as u32 - 1);
        while self.points.front().is_some_and(|(time, _)| *time < oldest) {
            self.points.pop_front();
        }
    }

    /// Unix seconds of the newest point.
    pub fn latest(&self) -> Option<u64> {
        self.points
            .back()
            .map(|(minute, _)| u64::from(*minute) * STEP_SECONDS)
    }

    pub fn view(&self, name: &'static str) -> HistoryView {
        HistoryView {
            step_seconds: STEP_SECONDS,
            times: self
                .points
                .iter()
                .map(|(minute, _)| u64::from(*minute) * STEP_SECONDS)
                .collect(),
            series: BTreeMap::from([(
                name,
                self.points
                    .iter()
                    .map(|(_, value)| Some(f64::from(*value)))
                    .collect(),
            )]),
        }
    }
}

#[cfg(test)]
#[path = "tests/history.rs"]
mod tests;
