mod snapshot;

pub(crate) use snapshot::{DeviceSnapshot, Find, Snapshot};

use crate::devices::Pci;
use serde::Serialize;
use std::{
    collections::VecDeque,
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tenrai_mining::{
    TenQMode,
    console::{Finds, Tally},
    history::{History, HistoryView},
    rate::RateWindow,
};

const NO_READING: u32 = u32::MAX;
const RECENT_FINDS: usize = 100;
const STALL_AFTER: Duration = Duration::from_secs(90);
const SECOND: Duration = Duration::from_secs(1);
const CHARTS: &[&str] = &["hashrate", "network_difficulty"];

pub(crate) struct Stats {
    started: Instant,
    tenq_mode: TenQMode,
    units: Vec<Unit>,
    found: Tally,
    link: Mutex<Link>,
    recent: Mutex<VecDeque<Find>>,
    last_find: Mutex<Option<Instant>>,
    snapshot: Mutex<Snapshot>,
    history: Mutex<History>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Outcome {
    Accepted {
        block: bool,
        height: Option<u64>,
    },
    Rejected(String),
    Stale,
    /// Lost with the node: stale in the counts, while the outage is said where work stops.
    Lost,
}

/// Current work source.
#[derive(Clone, Debug, Default, Serialize)]
pub(crate) struct Link {
    pub mode: &'static str,
    pub url: Option<String>,
    pub protocol: Option<&'static str>,
    pub connected: bool,
    #[serde(skip)]
    pub since: Option<Instant>,
    pub connected_seconds: Option<u64>,
    pub address: Option<String>,
    pub verification_words: Option<String>,
    pub worker: Option<String>,
    pub network: Option<String>,
    pub height: Option<u64>,
    pub epoch: Option<u32>,
    #[serde(skip)]
    pub light: bool,
    pub share_difficulty: Option<f64>,
    pub network_difficulty: Option<f64>,
}

pub(crate) struct Unit {
    name: String,
    gpu: bool,
    pci: Option<Pci>,
    backend: Mutex<String>,
    intensity: AtomicU32,
    hashes: AtomicU64,
    temperature: AtomicU32,
    fan: AtomicU32,
    power: AtomicU32,
    paused: AtomicBool,
    failed: AtomicBool,
    stalled: AtomicBool,
    accepted: AtomicU64,
    rejected: AtomicU64,
    stale: AtomicU64,
    blocks: AtomicU64,
    hardware_errors: AtomicU64,
    rates: Mutex<Rates>,
}

struct Rates {
    counted: u64,
    moved: Instant,
    current: f64,
    minute: RateWindow,
    quarter: RateWindow,
}

impl Stats {
    pub(crate) fn new(
        units: Vec<(String, Option<Pci>, bool)>,
        finds: Finds,
        tenq_mode: TenQMode,
    ) -> Self {
        let now = Instant::now();
        Self {
            started: now,
            tenq_mode,
            found: Tally::new(finds),
            units: units
                .into_iter()
                .map(|(name, pci, gpu)| Unit::new(name, pci, gpu, now))
                .collect(),
            link: Mutex::new(Link::default()),
            recent: Mutex::new(VecDeque::new()),
            last_find: Mutex::new(None),
            snapshot: Mutex::new(Snapshot::default()),
            history: Mutex::new(History::new(CHARTS)),
        }
    }

    pub(crate) fn unit(&self, index: usize) -> &Unit {
        &self.units[index]
    }

    pub(crate) fn units(&self) -> &[Unit] {
        &self.units
    }

    pub(crate) fn found(&self) -> &Tally {
        &self.found
    }

    pub(crate) fn record(&self, unit: usize, block: bool, outcome: Outcome) {
        let device = &self.units[unit];
        let (result, reason, height) = match &outcome {
            Outcome::Accepted { block, height } => {
                device.accepted.fetch_add(1, Ordering::Relaxed);
                device
                    .blocks
                    .fetch_add(u64::from(*block), Ordering::Relaxed);
                self.found.accepted(*block, *height);
                ("accepted", None, *height)
            }
            Outcome::Rejected(reason) => {
                device.rejected.fetch_add(1, Ordering::Relaxed);
                self.found.rejected(reason.clone());
                ("rejected", Some(reason.clone()), None)
            }
            Outcome::Stale => {
                device.stale.fetch_add(1, Ordering::Relaxed);
                self.found.stale();
                ("stale", None, None)
            }
            Outcome::Lost => {
                device.stale.fetch_add(1, Ordering::Relaxed);
                ("stale", None, None)
            }
        };
        if let Ok(mut last) = self.last_find.lock() {
            *last = Some(Instant::now());
        }
        let find = Find {
            time: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |since| since.as_secs()),
            device: device.name.clone(),
            block,
            result,
            reason,
            height,
        };
        if let Ok(mut recent) = self.recent.lock() {
            if recent.len() == RECENT_FINDS {
                recent.pop_back();
            }
            recent.push_front(find);
        }
    }

    pub(crate) fn link(&self, change: impl FnOnce(&mut Link)) {
        if let Ok(mut link) = self.link.lock() {
            change(&mut link);
        }
    }

    pub(crate) fn snapshot(&self) -> Snapshot {
        self.snapshot
            .lock()
            .map(|snapshot| snapshot.clone())
            .unwrap_or_default()
    }

    /// Keeps the snapshot for the API and its hashrate and network difficulty for the charts.
    pub(crate) fn store(&self, snapshot: Snapshot) {
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_secs());
        if let Ok(mut history) = self.history.lock() {
            history.record(
                time,
                &[
                    Some(snapshot.hashrate_1m),
                    snapshot.connection.network_difficulty,
                ],
            );
        }
        if let Ok(mut current) = self.snapshot.lock() {
            *current = snapshot;
        }
    }

    pub(crate) fn history(&self) -> Option<HistoryView> {
        self.history.lock().ok().map(|history| history.view())
    }
}

impl Link {
    pub(crate) fn connect(&mut self, url: &str) {
        self.url = Some(url.to_owned());
        self.connected = true;
        self.since = Some(Instant::now());
    }

    pub(crate) fn disconnect(&mut self) {
        self.connected = false;
        self.since = None;
        self.share_difficulty = None;
    }
}

impl Unit {
    fn new(name: String, pci: Option<Pci>, gpu: bool, now: Instant) -> Self {
        Self {
            name,
            gpu,
            pci,
            backend: Mutex::new(String::new()),
            intensity: AtomicU32::new(0),
            hashes: AtomicU64::new(0),
            temperature: AtomicU32::new(NO_READING),
            fan: AtomicU32::new(NO_READING),
            power: AtomicU32::new(NO_READING),
            paused: AtomicBool::new(false),
            failed: AtomicBool::new(false),
            stalled: AtomicBool::new(false),
            accepted: AtomicU64::new(0),
            rejected: AtomicU64::new(0),
            stale: AtomicU64::new(0),
            blocks: AtomicU64::new(0),
            hardware_errors: AtomicU64::new(0),
            rates: Mutex::new(Rates {
                counted: 0,
                moved: now,
                current: 0.0,
                minute: RateWindow::new(Duration::from_secs(5), 12, now).with_floor(SECOND),
                quarter: RateWindow::new(Duration::from_secs(60), 15, now).with_floor(SECOND),
            }),
        }
    }

    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    pub(crate) fn pci(&self) -> Option<Pci> {
        self.pci
    }

    pub(crate) fn gpu(&self) -> bool {
        self.gpu
    }

    pub(crate) fn add_hashes(&self, count: u64) {
        self.hashes.fetch_add(count, Ordering::Relaxed);
    }

    pub(crate) fn set_backend(&self, backend: &str) {
        if let Ok(mut current) = self.backend.lock() {
            backend.clone_into(&mut current);
        }
    }

    pub(crate) fn set_intensity(&self, intensity: u32) {
        self.intensity.store(intensity, Ordering::Relaxed);
    }

    pub(crate) fn set_sensors(
        &self,
        temperature: Option<u32>,
        fan: Option<u32>,
        power: Option<u32>,
    ) {
        for (slot, value) in [
            (&self.temperature, temperature),
            (&self.fan, fan),
            (&self.power, power),
        ] {
            slot.store(value.unwrap_or(NO_READING), Ordering::Relaxed);
        }
    }

    pub(crate) fn set_paused(&self, paused: bool) {
        self.paused.store(paused, Ordering::Relaxed);
    }

    pub(crate) fn paused(&self) -> bool {
        self.paused.load(Ordering::Relaxed)
    }

    pub(crate) fn set_failed(&self, failed: bool) {
        self.failed.store(failed, Ordering::Relaxed);
    }

    pub(crate) fn hardware_error(&self) {
        self.hardware_errors.fetch_add(1, Ordering::Relaxed);
    }

    /// Folds the hashes since the last call into the rates and flags a device that stopped hashing.
    fn observe(&self, now: Instant, elapsed: Duration, working: bool) {
        let Ok(mut rates) = self.rates.lock() else {
            return;
        };
        let hashes = self.hashes.load(Ordering::Relaxed);
        let fresh = hashes.saturating_sub(rates.counted);
        rates.counted = hashes;
        rates.current = fresh as f64 / elapsed.as_secs_f64().max(0.001);
        rates.minute.add(now, fresh as f64);
        rates.quarter.add(now, fresh as f64);
        let expected = working && !self.paused() && !self.failed.load(Ordering::Relaxed);
        if fresh > 0 || !expected {
            rates.moved = now;
            if self.stalled.swap(false, Ordering::Relaxed) && fresh > 0 {
                tracing::info!("{} is hashing again", self.name);
            }
        } else if now.saturating_duration_since(rates.moved) >= STALL_AFTER
            && !self.stalled.swap(true, Ordering::Relaxed)
        {
            tracing::error!(
                "{} has not hashed for {}s",
                self.name,
                STALL_AFTER.as_secs()
            );
        }
    }

    fn state(&self, working: bool) -> &'static str {
        if self.failed.load(Ordering::Relaxed) {
            "failed"
        } else if self.stalled.load(Ordering::Relaxed) {
            "stalled"
        } else if self.paused() {
            "paused"
        } else if !working {
            "waiting"
        } else {
            "mining"
        }
    }
}

fn reading(slot: &AtomicU32) -> Option<u32> {
    Some(slot.load(Ordering::Relaxed)).filter(|value| *value != NO_READING)
}

#[cfg(test)]
#[path = "tests/stats.rs"]
mod tests;
