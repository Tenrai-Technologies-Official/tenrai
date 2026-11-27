use super::*;

fn device(index: usize, state: &'static str) -> DeviceSnapshot {
    DeviceSnapshot {
        index,
        name: "NVIDIA GeForce \"GTX\" 1080 Ti".to_owned(),
        kind: "gpu",
        backend: "cuda".to_owned(),
        pci_bus: Some(1),
        intensity: None,
        hashrate: 1.5e6,
        hashrate_1m: 1.4e6,
        hashrate_15m: 1.3e6,
        temperature: Some(61),
        fan: None,
        power: Some(180),
        efficiency: Some(7_800.0),
        accepted: 10,
        rejected: 1,
        stale: 2,
        blocks: 3,
        hardware_errors: 0,
        state,
    }
}

fn has(text: &str, line: &str) {
    assert!(
        text.lines().any(|candidate| candidate == line),
        "missing {line}\n{text}"
    );
}

#[test]
fn the_snapshot_reads_as_valid_prometheus_text() {
    let mut snapshot = Snapshot {
        version: "0.1.0",
        algorithm: "TenQ",
        tenq_mode: "full",
        uptime_seconds: 90,
        hashrate: 3.0e6,
        accepted: 20,
        rejected: 2,
        stale: 4,
        blocks: 6,
        ..Snapshot::default()
    };
    snapshot.connection.mode = "stratum";
    snapshot.connection.connected = true;
    snapshot.connection.height = Some(42);
    snapshot.devices = vec![device(0, "mining"), device(1, "failed")];

    let text = render(&snapshot);
    let samples = tenrai_metrics::validate(&text).unwrap();
    assert!(samples > 30, "{samples}");
    has(
        &text,
        "tenrai_miner_submissions_total{result=\"accepted\"} 20",
    );
    has(&text, "tenrai_miner_connected 1");
    has(&text, "tenrai_miner_height 42");
    let gpu =
        "device=\"0\",name=\"NVIDIA GeForce \\\"GTX\\\" 1080 Ti\",kind=\"gpu\",backend=\"cuda\"";
    has(
        &text,
        &format!("tenrai_miner_device_temperature_celsius{{{gpu}}} 61"),
    );
    has(
        &text,
        &format!("tenrai_miner_device_power_watts{{{gpu}}} 180"),
    );
    has(
        &text,
        "tenrai_miner_device_state{device=\"1\",name=\"NVIDIA GeForce \\\"GTX\\\" 1080 Ti\",kind=\"gpu\",backend=\"cuda\",state=\"failed\"} 1",
    );
    assert!(
        !text.contains("tenrai_miner_device_fan_percent{"),
        "no reading, no sample"
    );
    assert!(
        !text.contains("tenrai_miner_share_difficulty"),
        "no difficulty, no family"
    );
}
