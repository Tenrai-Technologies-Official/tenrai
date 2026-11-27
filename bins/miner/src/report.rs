use crate::{
    job::Work,
    stats::{DeviceSnapshot, Snapshot, Stats},
};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tenrai_mining::{
    console::{Finds, TALLY_EVERY},
    stratum::format_scaled,
};

const HEADER: &str = "  device                           api          hashrate  temp   fan  power   acc/rej/stale  blocks";

/// Refreshes the API and logs new finds every five seconds, the device table every `every`.
pub(crate) async fn run(stats: Arc<Stats>, work: Arc<Work>, every: Duration) {
    let mut last = Instant::now();
    let mut logged = Instant::now();
    let start = tokio::time::Instant::now() + TALLY_EVERY;
    let mut ticker = tokio::time::interval_at(start, TALLY_EVERY);
    loop {
        ticker.tick().await;
        let working = work.current().is_some();
        let snapshot = stats.measure(last.elapsed(), working);
        last = Instant::now();
        stats.store(snapshot.clone());
        stats.found().log();
        if idle(&snapshot, working) || logged.elapsed() + TALLY_EVERY / 2 < every {
            continue;
        }
        logged = Instant::now();
        for line in lines(&snapshot, stats.found().finds()) {
            tracing::info!("{line}");
        }
    }
}

/// Suppress unchanged reports while waiting for work.
fn idle(snapshot: &Snapshot, working: bool) -> bool {
    !working && snapshot.hashrate_1m < 1.0
}

pub(crate) fn lines(snapshot: &Snapshot, finds: Finds) -> Vec<String> {
    let counts = format!(
        "{} accepted, {} rejected, {} stale",
        snapshot.accepted, snapshot.rejected, snapshot.stale
    );
    let found = match finds {
        Finds::Blocks => format!("blocks {counts}"),
        Finds::Shares => format!("shares {counts} | {} blocks", snapshot.blocks),
    };
    let mut summary = format!(
        "{}H/s, 15m {}H/s | {found} | up {}",
        format_scaled(snapshot.hashrate_1m),
        format_scaled(snapshot.hashrate_15m),
        uptime(snapshot.uptime_seconds)
    );
    if snapshot.hardware_errors > 0 {
        summary.push_str(&format!(" | {} hardware errors", snapshot.hardware_errors));
    }
    let mut lines = vec![summary, HEADER.to_owned()];
    lines.extend(snapshot.devices.iter().map(device_line));
    lines
}

fn device_line(device: &DeviceSnapshot) -> String {
    let reading =
        |value: Option<u32>, unit: &str| value.map_or(String::new(), |v| format!("{v}{unit}"));
    let shares = format!("{}/{}/{}", device.accepted, device.rejected, device.stale);
    let state = match device.state {
        "mining" => String::new(),
        other => format!("  {other}"),
    };
    format!(
        "  {:<32} {:<6} {:>11}H/s {:>5} {:>5} {:>6} {:>15} {:>7}{state}",
        truncate(&device.name, 32),
        device.backend,
        format_scaled(device.hashrate_1m),
        reading(device.temperature, "C"),
        reading(device.fan, "%"),
        reading(device.power, "W"),
        shares,
        device.blocks
    )
}

fn truncate(text: &str, width: usize) -> String {
    if text.chars().count() <= width {
        return text.to_owned();
    }
    let mut short: String = text.chars().take(width - 2).collect();
    short.push_str("..");
    short
}

fn uptime(seconds: u64) -> String {
    format!("{}h{:02}m", seconds / 3600, seconds / 60 % 60)
}

#[cfg(test)]
#[path = "tests/report.rs"]
mod tests;
