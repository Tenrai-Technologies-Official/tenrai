use std::time::{Duration, Instant};
use tenrai_mining::console::TALLY_EVERY;
use tenrai_node::{EpochRules, NodeEvent, NodeHost, SharedCutEngine, Submitted, sync_status};
use tenrai_primitives::params::node::STATUS_LOG_INTERVAL;
use tokio::{
    sync::broadcast::{Receiver, error::RecvError},
    time::{Interval, MissedTickBehavior, interval},
};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Sample {
    pub(crate) height: u64,
    pub(crate) new_cuts: u64,
    pub(crate) blocks: u64,
    pub(crate) waiting_transactions: Option<usize>,
    pub(crate) peers: Option<Peers>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Peers {
    pub(crate) connected: u32,
    pub(crate) outbound: usize,
    pub(crate) synced: bool,
    pub(crate) best_height: Option<u64>,
    pub(crate) received_bytes: u64,
    pub(crate) queued_cuts: u64,
    pub(crate) queued_blocks: u64,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Line {
    Info(String),
    Warn(String),
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Progress {
    pub(crate) percent: u64,
    pub(crate) seconds_left: Option<u64>,
    pub(crate) bytes_per_second: u64,
}

/// Peers name a newer target about once a minute, so the closing speed is averaged this long.
const SPEED_WINDOW: Duration = Duration::from_secs(60);

struct Sync {
    from: u64,
    elapsed: Duration,
    cuts_per_second: Option<f64>,
}

pub(crate) struct Monitor {
    epochs: EpochRules,
    previous: Option<Sample>,
    sync: Option<Sync>,
}

impl Monitor {
    pub(crate) fn new(epochs: EpochRules) -> Self {
        Self {
            epochs,
            previous: None,
            sync: None,
        }
    }

    pub(crate) fn observe(&mut self, mut sample: Sample, elapsed: Duration) -> Vec<Line> {
        let mut lines = Vec::new();
        if let Some(previous) = self.previous {
            sample.new_cuts = sample.height.saturating_sub(previous.height);
            let epoch = self.epochs.epoch_at_finalized_height(sample.height);
            if epoch > self.epochs.epoch_at_finalized_height(previous.height)
                && let Ok(start) = self.epochs.epoch_start_height(epoch)
            {
                lines.push(Line::Info(format!(
                    "epoch {epoch} started at height {start}"
                )));
            }
        }
        let progress = match (self.sync.take(), behind(sample)) {
            (None, Some(best)) => {
                lines.push(match self.previous {
                    None => Line::Info(format!(
                        "syncing from height {} to verified cut {best}",
                        sample.height
                    )),
                    Some(_) => Line::Info(format!(
                        "syncing again from height {} to verified cut {best}",
                        sample.height
                    )),
                });
                self.sync = Some(Sync {
                    from: sample.height,
                    elapsed: Duration::ZERO,
                    cuts_per_second: None,
                });
                Some(Progress::default())
            }
            (Some(mut sync), Some(best)) => {
                let progress = sync.advance(sample, self.previous, elapsed, best);
                self.sync = Some(sync);
                Some(progress)
            }
            (Some(sync), None) if connected(sample) => {
                let elapsed = sync.elapsed + elapsed;
                lines.push(Line::Info(format!(
                    "applied verified cuts through height {}, {} in {}",
                    sample.height,
                    count(sample.height.saturating_sub(sync.from), "cut"),
                    duration(elapsed.as_secs())
                )));
                None
            }
            (Some(mut sync), None) => {
                sync.elapsed += elapsed;
                self.sync = Some(sync);
                None
            }
            (None, None) => None,
        };
        let status = line(sample, progress, elapsed);
        lines.push(match sample.peers {
            Some(peers) if peers.connected == 0 => Line::Warn(status),
            _ => Line::Info(status),
        });
        self.previous = Some(sample);
        lines
    }
}

impl Sync {
    /// The estimate follows how fast the gap closes, since peers keep adding cuts meanwhile.
    fn advance(
        &mut self,
        sample: Sample,
        previous: Option<Sample>,
        elapsed: Duration,
        best: u64,
    ) -> Progress {
        self.elapsed += elapsed;
        let seconds = elapsed.as_secs_f64();
        let previous_peers = previous.and_then(|previous| previous.peers);
        let received = match (sample.peers, previous_peers) {
            (Some(now), Some(before)) => now.received_bytes.saturating_sub(before.received_bytes),
            _ => 0,
        };
        if seconds > 0.0 {
            let grown = previous_peers
                .and_then(|before| before.best_height)
                .map_or(0, |before| best.saturating_sub(before));
            let closing = (sample.new_cuts as f64 - grown as f64) / seconds;
            let weight = seconds / (seconds + SPEED_WINDOW.as_secs_f64());
            self.cuts_per_second = Some(match self.cuts_per_second {
                Some(earlier) => earlier + (closing - earlier) * weight,
                None => closing,
            });
        }
        let total = best.saturating_sub(self.from).max(1);
        let done = sample.height.saturating_sub(self.from);
        let remaining = best.saturating_sub(sample.height);
        Progress {
            percent: (done * 100 / total).min(99),
            seconds_left: self
                .cuts_per_second
                .filter(|rate| *rate > 0.0)
                .map(|rate| (remaining as f64 / rate).ceil() as u64),
            bytes_per_second: if seconds > 0.0 {
                (received as f64 / seconds) as u64
            } else {
                0
            },
        }
    }
}

pub(crate) async fn log_status(node: NodeHost, engine: SharedCutEngine, epochs: EpochRules) {
    let mut events = engine
        .read()
        .ok()
        .and_then(|engine| engine.subscribe_events().ok())
        .map(|(_, receiver)| receiver);
    let mut status = ticker(STATUS_LOG_INTERVAL).await;
    let mut submissions = ticker(TALLY_EVERY).await;
    let mut monitor = Monitor::new(epochs);
    let mut blocks = 0;
    let mut last = Instant::now();
    let mut last_tally = last;
    loop {
        tokio::select! {
            _ = status.tick() => {
                let (host, cuts) = (node.clone(), engine.clone());
                let Ok(Some(mut sample)) =
                    tokio::task::spawn_blocking(move || take_sample(&host, &cuts)).await
                else {
                    continue;
                };
                sample.blocks = std::mem::take(&mut blocks);
                let now = Instant::now();
                log(monitor.observe(sample, now - last));
                last = now;
            }
            _ = submissions.tick() => {
                let counts = node.submissions();
                let (transactions, blocks) = counts.take();
                let now = Instant::now();
                let elapsed = now - last_tally;
                last_tally = now;
                log(submitted("transaction", &transactions, elapsed)
                    .into_iter()
                    .chain(submitted("block", &blocks, elapsed))
                    .collect());
                counts.log_mining_busy();
            }
            event = next_event(&mut events) => {
                if let Some(NodeEvent::CutFinalized(cut)) = event {
                    blocks += u64::from(cut.registered_work);
                }
            }
        }
    }
}

async fn ticker(every: Duration) -> Interval {
    let mut ticker = interval(every);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    ticker.tick().await;
    ticker
}

fn log(lines: Vec<Line>) {
    for line in lines {
        match line {
            Line::Info(text) => tracing::info!("{text}"),
            Line::Warn(text) => tracing::warn!("{text}"),
        }
    }
}

async fn next_event(events: &mut Option<Receiver<NodeEvent>>) -> Option<NodeEvent> {
    loop {
        let received = match events.as_mut() {
            Some(receiver) => receiver.recv().await,
            None => return std::future::pending().await,
        };
        match received {
            Ok(event) => return Some(event),
            Err(RecvError::Lagged(_)) => {}
            Err(RecvError::Closed) => *events = None,
        }
    }
}

fn take_sample(node: &NodeHost, engine: &SharedCutEngine) -> Option<Sample> {
    let height = node.head().ok()?.height();
    let network = node.network_status();
    let peers = network.swarm_running.then(|| {
        let sync = sync_status(node, height);
        let metrics = node.metrics();
        let pressure = metrics.pressure();
        Peers {
            connected: sync.peers,
            outbound: network
                .peers
                .iter()
                .filter(|peer| peer.authenticated && peer.outbound == Some(true))
                .count(),
            synced: sync.synced,
            best_height: sync.best_peer_height,
            received_bytes: metrics.ingress_bytes(),
            queued_cuts: pressure.pending_cuts,
            queued_blocks: pressure.queued_work + pressure.inflight_work,
        }
    });
    Some(Sample {
        height,
        waiting_transactions: engine.try_read().ok().map(|engine| engine.mempool().len()),
        peers,
        ..Sample::default()
    })
}

/// Within this many cuts of its peers a node follows them; only a larger gap is a sync.
const FOLLOWING_CUTS: u64 = 8;

fn behind(sample: Sample) -> Option<u64> {
    match sample.peers {
        Some(Peers {
            synced: false,
            best_height: Some(best),
            ..
        }) if best > sample.height.saturating_add(FOLLOWING_CUTS) => Some(best),
        _ => None,
    }
}

fn connected(sample: Sample) -> bool {
    sample.peers.is_some_and(|peers| peers.connected > 0)
}

fn interval_seconds(elapsed: Duration) -> u64 {
    (elapsed.as_secs_f64().round() as u64).max(1)
}

fn line(sample: Sample, progress: Option<Progress>, elapsed: Duration) -> String {
    let mut parts = vec![match (behind(sample), progress) {
        (Some(best), Some(progress)) => {
            let mut head = format!(
                "syncing to verified cut {best}, height {}, {}% of verified range",
                sample.height, progress.percent
            );
            if let Some(seconds) = progress.seconds_left {
                head.push_str(&format!(", about {} to this cut", duration(seconds)));
            }
            head
        }
        (Some(best), None) => format!("syncing to verified cut {best}, height {}", sample.height),
        (None, _) => format!("height {}", sample.height),
    }];
    parts.push(format!(
        "{} and {} in the last {}s",
        count(sample.new_cuts, "new cut"),
        count(sample.blocks, "block"),
        interval_seconds(elapsed)
    ));
    if let Some(progress) = progress.filter(|progress| progress.bytes_per_second > 0) {
        parts.push(format!(
            "downloading at {}",
            rate(progress.bytes_per_second)
        ));
    }
    if let Some(peers) = sample.peers.filter(|_| progress.is_some())
        && peers.queued_cuts + peers.queued_blocks > 0
    {
        parts.push(format!(
            "{} and {} queued",
            count(peers.queued_cuts, "cut"),
            count(peers.queued_blocks, "block")
        ));
    }
    if let Some(waiting) = sample.waiting_transactions {
        parts.push(format!("{} waiting", count(waiting as u64, "transaction")));
    }
    if let Some(peers) = sample.peers {
        parts.push(match peers.connected {
            0 => "no peers connected".to_owned(),
            connected => format!(
                "{} ({} outbound)",
                count(u64::from(connected), "peer"),
                peers.outbound
            ),
        });
    }
    parts.join(", ")
}

/// Silent when nothing came in; a warning when something was turned away.
fn submitted(noun: &str, counts: &Submitted, elapsed: Duration) -> Option<Line> {
    let total = counts.accepted + counts.known + counts.rejected;
    if total == 0 {
        return None;
    }
    let mut parts = vec![format!("{} accepted", counts.accepted)];
    if counts.known > 0 {
        parts.push(format!("{} already known", counts.known));
    }
    if counts.rejected > 0 {
        parts.push(format!(
            "{} rejected ({})",
            counts.rejected,
            counts.last_rejection.unwrap_or("no reason given")
        ));
    }
    let text = format!(
        "{} submitted in the last {}s: {}",
        count(total, noun),
        interval_seconds(elapsed),
        parts.join(", ")
    );
    Some(match counts.rejected {
        0 => Line::Info(text),
        _ => Line::Warn(text),
    })
}

pub(crate) fn count(value: u64, noun: &str) -> String {
    match value {
        1 => format!("1 {noun}"),
        value => format!("{value} {noun}s"),
    }
}

fn duration(seconds: u64) -> String {
    match seconds {
        0..=59 => format!("{seconds} s"),
        60..=3_599 => format!("{} min", seconds.div_ceil(60)),
        _ => format!("{} h {} min", seconds / 3_600, seconds % 3_600 / 60),
    }
}

fn rate(bytes_per_second: u64) -> String {
    match bytes_per_second {
        0..=999_999 => format!("{} kB/s", bytes_per_second.div_ceil(1_000)),
        _ => format!("{:.1} MB/s", bytes_per_second as f64 / 1_000_000.0),
    }
}

#[cfg(test)]
#[path = "tests/status.rs"]
mod tests;
