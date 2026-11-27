use crate::stats::{BlockCounts, ShareCounts, Summary, WorkerView};
use std::collections::BTreeSet;
use tenrai_metrics::{Exposition, Kind};

/// Workers beyond this many, slowest first, are left out so a large farm cannot flood Prometheus.
pub(crate) const MAX_WORKER_SERIES: usize = 1_000;

const HASHRATE: &str = "tenrai_bridge_hashrate_hashes_per_second";
const CONNECTIONS: &str = "tenrai_bridge_connections";
const SHARES: &str = "tenrai_bridge_shares_total";
const BLOCKS: &str = "tenrai_bridge_blocks_total";
const WORKER_HASHRATE: &str = "tenrai_bridge_worker_hashrate_hashes_per_second";
const WORKER_SHARES: &str = "tenrai_bridge_worker_shares_total";
const WORKER_BLOCKS: &str = "tenrai_bridge_worker_blocks_total";

/// The bridge's statistics in the Prometheus text format.
pub(crate) fn render(summary: &Summary, workers: &[WorkerView]) -> String {
    let mut out = Exposition::new();
    out.family(
        "tenrai_bridge_info",
        Kind::Gauge,
        "Bridge build and network",
    )
    .sample(
        "tenrai_bridge_info",
        &[("version", summary.version), ("network", &summary.network)],
        1_u64,
    )
    .gauge(
        "tenrai_bridge_uptime_seconds",
        "Seconds since the bridge started",
        summary.uptime_seconds,
    );
    if let Some(height) = summary.height {
        out.gauge(
            "tenrai_bridge_height",
            "Height of the newest template",
            height,
        );
    }
    if let Some(hashrate) = summary.network_hashrate {
        out.gauge(
            "tenrai_bridge_network_hashrate_hashes_per_second",
            "Network hashes per second the node reports",
            hashrate,
        );
    }
    if let Some(difficulty) = summary.network_difficulty {
        out.gauge(
            "tenrai_bridge_network_difficulty",
            "Network difficulty of the newest template",
            difficulty,
        );
    }
    out.family(
        HASHRATE,
        Kind::Gauge,
        "Hashes per second of all workers over five minutes and one hour",
    )
    .sample(HASHRATE, &[("window", "5m")], summary.hashrate)
    .sample(HASHRATE, &[("window", "1h")], summary.hashrate_1h)
    .gauge(
        "tenrai_bridge_workers",
        "Workers with an open connection",
        summary.workers,
    )
    .gauge(
        "tenrai_bridge_miners",
        "Payout addresses with an open connection",
        summary.miners,
    )
    .family(
        CONNECTIONS,
        Kind::Gauge,
        "Open stratum connections by protocol",
    );
    for protocol in &summary.protocols {
        out.sample(
            CONNECTIONS,
            &[("protocol", protocol.protocol)],
            protocol.connections,
        );
    }
    out.family(SHARES, Kind::Counter, "Shares by protocol and outcome");
    for protocol in &summary.protocols {
        shares(
            &mut out,
            SHARES,
            &[("protocol", protocol.protocol)],
            protocol.shares,
        );
    }
    out.family(
        BLOCKS,
        Kind::Counter,
        "Work blocks sent to the node, by its answer",
    );
    blocks(&mut out, BLOCKS, &[], summary.blocks);
    if let Some(seconds) = summary.last_block_seconds {
        out.gauge(
            "tenrai_bridge_last_block_age_seconds",
            "Seconds since the last block the node accepted",
            seconds,
        );
    }
    out.gauge(
        "tenrai_bridge_banned",
        "Addresses banned right now",
        summary.banned,
    )
    .counter(
        "tenrai_bridge_refused_total",
        "Connections refused by the client limits",
        summary.refused,
    );
    per_worker(&mut out, workers);
    out.finish()
}

fn per_worker(out: &mut Exposition, workers: &[WorkerView]) {
    let mut seen = BTreeSet::new();
    let listed: Vec<_> = workers
        .iter()
        .filter(|worker| seen.insert((worker.address.as_str(), worker.worker.as_str())))
        .take(MAX_WORKER_SERIES)
        .map(|worker| {
            let labels = [
                ("address", worker.address.as_str()),
                ("worker", worker.worker.as_str()),
            ];
            (worker, labels)
        })
        .collect();
    out.family(
        WORKER_HASHRATE,
        Kind::Gauge,
        "Hashes per second of one worker over five minutes and one hour",
    );
    for (worker, labels) in &listed {
        for (window, value) in [("5m", worker.hashrate), ("1h", worker.hashrate_1h)] {
            out.sample(WORKER_HASHRATE, &with(labels, ("window", window)), value);
        }
    }
    out.family(
        "tenrai_bridge_worker_online",
        Kind::Gauge,
        "1 while the worker has an open connection",
    );
    for (worker, labels) in &listed {
        out.sample("tenrai_bridge_worker_online", labels, worker.online);
    }
    out.family(
        "tenrai_bridge_worker_difficulty",
        Kind::Gauge,
        "Share difficulty of one worker",
    );
    for (worker, labels) in &listed {
        out.sample("tenrai_bridge_worker_difficulty", labels, worker.difficulty);
    }
    out.family(
        WORKER_SHARES,
        Kind::Counter,
        "Shares of one worker by outcome",
    );
    for (worker, labels) in &listed {
        shares(out, WORKER_SHARES, labels, worker.shares);
    }
    out.family(
        WORKER_BLOCKS,
        Kind::Counter,
        "Work blocks of one worker by the node's answer",
    );
    for (worker, labels) in &listed {
        blocks(out, WORKER_BLOCKS, labels, worker.blocks);
    }
}

fn shares(out: &mut Exposition, name: &str, labels: &[(&str, &str)], counts: ShareCounts) {
    for (result, value) in [
        ("valid", counts.valid),
        ("invalid", counts.invalid),
        ("stale", counts.stale),
        ("limited", counts.limited),
    ] {
        out.sample(name, &with(labels, ("result", result)), value);
    }
}

fn blocks(out: &mut Exposition, name: &str, labels: &[(&str, &str)], counts: BlockCounts) {
    for (result, value) in [
        ("accepted", counts.accepted),
        ("stale", counts.stale),
        ("rejected", counts.rejected),
    ] {
        out.sample(name, &with(labels, ("result", result)), value);
    }
}

fn with<'a>(base: &[(&'a str, &'a str)], extra: (&'a str, &'a str)) -> Vec<(&'a str, &'a str)> {
    let mut labels = base.to_vec();
    labels.push(extra);
    labels
}

#[cfg(test)]
#[path = "tests/metrics.rs"]
mod tests;
