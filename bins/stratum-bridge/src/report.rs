use crate::{
    bans::Bans,
    clients::ClientAdmission,
    jobs::Job,
    stats::{NetworkView, ProtocolView, Stats, Summary, WorkerView},
};
use std::{sync::Arc, time::Duration};
use tenrai_mining::{
    node::NodeClient,
    stratum::{difficulty_of, format_scaled},
};
use tokio::{
    sync::RwLock,
    time::{Instant, MissedTickBehavior, interval, interval_at},
};

const NETWORK_REFRESH: Duration = Duration::from_secs(10);
const TABLE_ROWS: usize = 25;
const HEADER: &str = "  worker          address                    hashrate    difficulty   valid  invalid  stale  limited  blocks";

pub(crate) async fn follow_network(
    stats: Arc<Stats>,
    latest: Arc<RwLock<Option<Job>>>,
    node: NodeClient,
) {
    let mut ticker = interval(NETWORK_REFRESH);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        let work = latest
            .read()
            .await
            .as_ref()
            .map(|job| (job.anchor_height(), difficulty_of(&job.target()).as_f64()));
        let hashrate = node
            .rates()
            .await
            .ok()
            .map(|rates| rates.network_hashes_per_second);
        stats.set_network(NetworkView {
            height: work.map(|(height, _)| height),
            difficulty: work.map(|(_, difficulty)| difficulty),
            hashrate,
        });
        stats.chart();
        stats.prune();
    }
}

pub(crate) async fn log_every(
    every: Duration,
    stats: Arc<Stats>,
    admission: Arc<ClientAdmission>,
    bans: Arc<Bans>,
) {
    let mut ticker = interval_at(Instant::now() + every, every);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        let summary = stats.summary(admission.connections(), bans.active());
        for line in lines(&summary, &stats.workers()) {
            tracing::info!("{line}");
        }
    }
}

pub(crate) fn lines(summary: &Summary, workers: &[WorkerView]) -> Vec<String> {
    let optional = |value: Option<f64>, unit: &str| {
        value.map_or("unknown".to_owned(), |value| {
            format!("{}{unit}", format_scaled(value))
        })
    };
    let height = summary.height.map_or("no work yet".to_owned(), |height| {
        format!("height {height}")
    });
    let mut first = format!(
        "{height} | network {}, difficulty {} | {} workers, {}H/s | shares {}/{}/{}/{} | {} blocks",
        optional(summary.network_hashrate, "H/s"),
        optional(summary.network_difficulty, ""),
        summary.workers,
        format_scaled(summary.hashrate),
        summary.shares.valid,
        summary.shares.invalid,
        summary.shares.stale,
        summary.shares.limited,
        summary.blocks.accepted
    );
    if summary.blocks.stale + summary.blocks.rejected > 0 {
        first.push_str(&format!(
            " ({} stale, {} rejected)",
            summary.blocks.stale, summary.blocks.rejected
        ));
    }
    if summary.banned > 0 {
        first.push_str(&format!(" | {} banned", summary.banned));
    }
    if let Some(connections) = connections(&summary.protocols) {
        first.push_str(&format!(" | connections {connections}"));
    }
    let active: Vec<_> = workers
        .iter()
        .filter(|worker| worker.online || worker.hashrate > 0.0)
        .collect();
    let mut lines = vec![first];
    if !active.is_empty() {
        lines.push(HEADER.to_owned());
        lines.extend(active.iter().take(TABLE_ROWS).map(|worker| row(worker)));
    }
    if active.len() > TABLE_ROWS {
        lines.push(format!("  and {} more workers", active.len() - TABLE_ROWS));
    }
    lines
}

/// Connections per protocol, or `None` on a bridge without V2.
fn connections(protocols: &[ProtocolView]) -> Option<String> {
    if protocols.iter().all(|protocol| protocol.protocol == "v1") {
        return None;
    }
    let counts: Vec<_> = protocols
        .iter()
        .map(|protocol| {
            format!(
                "{} {}",
                protocol.protocol.to_uppercase(),
                protocol.connections
            )
        })
        .collect();
    Some(counts.join(", "))
}

fn row(worker: &WorkerView) -> String {
    let address = match worker.address.len() {
        0..=20 => worker.address.clone(),
        _ => format!("{}..", &worker.address[..20]),
    };
    let offline = if worker.online { "" } else { "  offline" };
    format!(
        "  {:<15} {:<22} {:>9}H/s {:>13} {:>7} {:>8} {:>6} {:>8} {:>7}{offline}",
        worker.worker,
        address,
        format_scaled(worker.hashrate),
        format_scaled(worker.difficulty),
        worker.shares.valid,
        worker.shares.invalid,
        worker.shares.stale,
        worker.shares.limited,
        worker.blocks.accepted
    )
}

#[cfg(test)]
#[path = "tests/report.rs"]
mod tests;
