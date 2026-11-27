use crate::stats::{DeviceSnapshot, Snapshot};
use tenrai_metrics::{Exposition, Kind};

const WINDOWS: [&str; 3] = ["now", "1m", "15m"];
const RESULTS: [&str; 3] = ["accepted", "rejected", "stale"];
const STATES: [&str; 5] = ["mining", "waiting", "paused", "stalled", "failed"];
const HASHRATE: &str = "tenrai_miner_hashrate_hashes_per_second";
const SUBMISSIONS: &str = "tenrai_miner_submissions_total";
const DEVICE_HASHRATE: &str = "tenrai_miner_device_hashrate_hashes_per_second";
const DEVICE_SUBMISSIONS: &str = "tenrai_miner_device_submissions_total";
const DEVICE_STATE: &str = "tenrai_miner_device_state";

/// Metric name, help text and the device field it reads.
type Series<T> = (&'static str, &'static str, fn(&DeviceSnapshot) -> T);

/// The miner's statistics in the Prometheus text format.
pub(crate) fn render(snapshot: &Snapshot) -> String {
    let mut out = Exposition::new();
    out.family("tenrai_miner_info", Kind::Gauge, "Miner build and mode")
        .sample(
            "tenrai_miner_info",
            &[
                ("version", snapshot.version),
                ("algorithm", snapshot.algorithm),
                ("tenq_mode", snapshot.tenq_mode),
                ("mode", snapshot.connection.mode),
                ("protocol", snapshot.connection.protocol.unwrap_or("")),
            ],
            1_u64,
        )
        .gauge(
            "tenrai_miner_uptime_seconds",
            "Seconds since the miner started",
            snapshot.uptime_seconds,
        )
        .family(
            HASHRATE,
            Kind::Gauge,
            "Hashes per second, now and over one and fifteen minutes",
        );
    let rates = [
        snapshot.hashrate,
        snapshot.hashrate_1m,
        snapshot.hashrate_15m,
    ];
    for (window, value) in WINDOWS.into_iter().zip(rates) {
        out.sample(HASHRATE, &[("window", window)], value);
    }
    out.family(
        SUBMISSIONS,
        Kind::Counter,
        "Shares sent to a stratum server or blocks sent to a node, by the answer",
    );
    let answers = [snapshot.accepted, snapshot.rejected, snapshot.stale];
    for (result, value) in RESULTS.into_iter().zip(answers) {
        out.sample(SUBMISSIONS, &[("result", result)], value);
    }
    out.counter(
        "tenrai_miner_blocks_total",
        "Work blocks found",
        snapshot.blocks,
    )
    .counter(
        "tenrai_miner_hardware_errors_total",
        "Results a device got wrong",
        snapshot.hardware_errors,
    )
    .gauge(
        "tenrai_miner_connected",
        "1 while the node or stratum server is connected",
        snapshot.connection.connected,
    );
    if let Some(seconds) = snapshot.last_find_seconds {
        out.gauge(
            "tenrai_miner_last_find_age_seconds",
            "Seconds since the last accepted share or block",
            seconds,
        );
    }
    if let Some(height) = snapshot.connection.height {
        out.gauge("tenrai_miner_height", "Height of the current job", height);
    }
    if let Some(difficulty) = snapshot.connection.share_difficulty {
        out.gauge(
            "tenrai_miner_share_difficulty",
            "Share difficulty the stratum server set",
            difficulty,
        );
    }
    devices(&mut out, &snapshot.devices);
    out.finish()
}

fn devices(out: &mut Exposition, devices: &[DeviceSnapshot]) {
    let indexes: Vec<String> = devices
        .iter()
        .map(|device| device.index.to_string())
        .collect();
    let labels: Vec<[(&str, &str); 4]> = devices
        .iter()
        .zip(&indexes)
        .map(|(device, index)| {
            [
                ("device", index.as_str()),
                ("name", device.name.as_str()),
                ("kind", device.kind),
                ("backend", device.backend.as_str()),
            ]
        })
        .collect();
    let series = || devices.iter().zip(&labels);

    out.family(
        DEVICE_HASHRATE,
        Kind::Gauge,
        "Hashes per second of one device, now and over one and fifteen minutes",
    );
    for (device, base) in series() {
        let rates = [device.hashrate, device.hashrate_1m, device.hashrate_15m];
        for (window, value) in WINDOWS.into_iter().zip(rates) {
            out.sample(DEVICE_HASHRATE, &with(base, ("window", window)), value);
        }
    }
    let readings: [Series<Option<u32>>; 3] = [
        (
            "tenrai_miner_device_temperature_celsius",
            "Device temperature",
            |device| device.temperature,
        ),
        (
            "tenrai_miner_device_fan_percent",
            "Device fan speed",
            |device| device.fan,
        ),
        (
            "tenrai_miner_device_power_watts",
            "Device power draw",
            |device| device.power,
        ),
    ];
    for (name, help, pick) in readings {
        out.family(name, Kind::Gauge, help);
        for (device, base) in series() {
            if let Some(value) = pick(device) {
                out.sample(name, base, value);
            }
        }
    }
    out.family(
        DEVICE_SUBMISSIONS,
        Kind::Counter,
        "Shares or blocks one device found, by the answer",
    );
    for (device, base) in series() {
        let answers = [device.accepted, device.rejected, device.stale];
        for (result, value) in RESULTS.into_iter().zip(answers) {
            out.sample(DEVICE_SUBMISSIONS, &with(base, ("result", result)), value);
        }
    }
    let totals: [Series<u64>; 2] = [
        (
            "tenrai_miner_device_blocks_total",
            "Work blocks one device found",
            |device| device.blocks,
        ),
        (
            "tenrai_miner_device_hardware_errors_total",
            "Results one device got wrong",
            |device| device.hardware_errors,
        ),
    ];
    for (name, help, pick) in totals {
        out.family(name, Kind::Counter, help);
        for (device, base) in series() {
            out.sample(name, base, pick(device));
        }
    }
    out.family(
        DEVICE_STATE,
        Kind::Gauge,
        "1 for the state one device is in, 0 for the others",
    );
    for (device, base) in series() {
        for state in STATES {
            out.sample(
                DEVICE_STATE,
                &with(base, ("state", state)),
                device.state == state,
            );
        }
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
