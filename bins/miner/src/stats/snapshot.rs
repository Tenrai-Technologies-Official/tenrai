use super::{Link, Stats, Unit, reading};
use serde::Serialize;
use std::{
    sync::atomic::Ordering,
    time::{Duration, Instant},
};
use tenrai_mining::TenQMode;

#[derive(Clone, Debug, Default, Serialize)]
pub(crate) struct Snapshot {
    pub version: &'static str,
    pub algorithm: &'static str,
    pub tenq_mode: &'static str,
    pub uptime_seconds: u64,
    pub hashrate: f64,
    pub hashrate_1m: f64,
    pub hashrate_15m: f64,
    pub accepted: u64,
    pub rejected: u64,
    pub stale: u64,
    pub blocks: u64,
    pub hardware_errors: u64,
    pub last_find_seconds: Option<u64>,
    pub connection: Link,
    pub devices: Vec<DeviceSnapshot>,
    pub recent: Vec<Find>,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct DeviceSnapshot {
    pub index: usize,
    pub name: String,
    pub kind: &'static str,
    pub backend: String,
    pub pci_bus: Option<u32>,
    pub intensity: Option<u32>,
    pub hashrate: f64,
    pub hashrate_1m: f64,
    pub hashrate_15m: f64,
    pub temperature: Option<u32>,
    pub fan: Option<u32>,
    pub power: Option<u32>,
    pub efficiency: Option<f64>,
    pub accepted: u64,
    pub rejected: u64,
    pub stale: u64,
    pub blocks: u64,
    pub hardware_errors: u64,
    pub state: &'static str,
}

/// One answered share or block; `time` in Unix seconds.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct Find {
    pub time: u64,
    pub device: String,
    pub block: bool,
    pub result: &'static str,
    pub reason: Option<String>,
    pub height: Option<u64>,
}

impl Stats {
    /// `working` is false while there is no job, so idle devices are not taken for stalled ones.
    pub(crate) fn measure(&self, elapsed: Duration, working: bool) -> Snapshot {
        self.measure_at(Instant::now(), elapsed, working)
    }

    pub(crate) fn measure_at(&self, now: Instant, elapsed: Duration, working: bool) -> Snapshot {
        let devices: Vec<_> = self
            .units
            .iter()
            .enumerate()
            .map(|(index, unit)| {
                unit.observe(now, elapsed, working);
                unit.snapshot(index, now, working)
            })
            .collect();
        let total = |field: fn(&DeviceSnapshot) -> u64| devices.iter().map(field).sum();
        let rate = |field: fn(&DeviceSnapshot) -> f64| devices.iter().map(field).sum();
        let mut connection = self
            .link
            .lock()
            .map(|link| link.clone())
            .unwrap_or_default();
        connection.connected_seconds = connection
            .since
            .map(|since| now.saturating_duration_since(since).as_secs());
        Snapshot {
            version: env!("CARGO_PKG_VERSION"),
            algorithm: "tenq",
            tenq_mode: match (self.tenq_mode, connection.light) {
                (TenQMode::Full, false) => "full",
                _ => "light",
            },
            uptime_seconds: now.saturating_duration_since(self.started).as_secs(),
            hashrate: rate(|device| device.hashrate),
            hashrate_1m: rate(|device| device.hashrate_1m),
            hashrate_15m: rate(|device| device.hashrate_15m),
            accepted: total(|device| device.accepted),
            rejected: total(|device| device.rejected),
            stale: total(|device| device.stale),
            blocks: total(|device| device.blocks),
            hardware_errors: total(|device| device.hardware_errors),
            last_find_seconds: self
                .last_find
                .lock()
                .ok()
                .and_then(|last| *last)
                .map(|at| now.saturating_duration_since(at).as_secs()),
            connection,
            devices,
            recent: self
                .recent
                .lock()
                .map(|recent| recent.iter().cloned().collect())
                .unwrap_or_default(),
        }
    }
}

impl Unit {
    fn snapshot(&self, index: usize, now: Instant, working: bool) -> DeviceSnapshot {
        let (hashrate, hashrate_1m, hashrate_15m) =
            self.rates.lock().map_or((0.0, 0.0, 0.0), |r| {
                (r.current, r.minute.rate(now), r.quarter.rate(now))
            });
        let power = reading(&self.power);
        DeviceSnapshot {
            index,
            name: self.name.clone(),
            kind: if self.gpu { "gpu" } else { "cpu" },
            backend: self.backend.lock().map(|b| b.clone()).unwrap_or_default(),
            pci_bus: self.pci.map(|pci| pci.bus),
            intensity: Some(self.intensity.load(Ordering::Relaxed)).filter(|value| *value > 0),
            hashrate,
            hashrate_1m,
            hashrate_15m,
            temperature: reading(&self.temperature),
            fan: reading(&self.fan),
            power,
            efficiency: power
                .filter(|watts| *watts > 0)
                .map(|watts| hashrate_1m / f64::from(watts)),
            accepted: self.accepted.load(Ordering::Relaxed),
            rejected: self.rejected.load(Ordering::Relaxed),
            stale: self.stale.load(Ordering::Relaxed),
            blocks: self.blocks.load(Ordering::Relaxed),
            hardware_errors: self.hardware_errors.load(Ordering::Relaxed),
            state: self.state(working),
        }
    }
}
