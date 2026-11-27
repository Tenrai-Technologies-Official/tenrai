use super::*;
use crate::stats::Snapshot;

fn device(name: &str) -> DeviceSnapshot {
    DeviceSnapshot {
        index: 0,
        name: name.into(),
        kind: "gpu",
        backend: "CUDA".into(),
        pci_bus: Some(10),
        intensity: Some(4_096),
        hashrate: 60_000.0,
        hashrate_1m: 60_100.0,
        hashrate_15m: 59_900.0,
        temperature: Some(61),
        fan: Some(34),
        power: Some(180),
        efficiency: Some(333.9),
        accepted: 38,
        rejected: 0,
        stale: 1,
        blocks: 3,
        hardware_errors: 0,
        state: "mining",
    }
}

fn snapshot() -> Snapshot {
    Snapshot {
        hashrate: 61_000.0,
        hashrate_1m: 61_293.9,
        hashrate_15m: 60_800.0,
        accepted: 40,
        rejected: 0,
        stale: 1,
        blocks: 3,
        uptime_seconds: 3_725,
        devices: vec![device("GPU0 NVIDIA GeForce GTX 1080 Ti")],
        ..Snapshot::default()
    }
}

#[test]
fn the_report_is_a_summary_and_one_row_per_device() {
    assert_eq!(
        lines(&snapshot(), Finds::Blocks)[0],
        "61.29kH/s, 15m 60.80kH/s | blocks 40 accepted, 0 rejected, 1 stale | up 1h02m"
    );
    let lines = lines(&snapshot(), Finds::Shares);
    assert_eq!(
        lines[0],
        "61.29kH/s, 15m 60.80kH/s | shares 40 accepted, 0 rejected, 1 stale | 3 blocks | up 1h02m"
    );
    assert_eq!(lines[1], HEADER);
    let row = &lines[2];
    for part in [
        "GPU0 NVIDIA GeForce GTX 1080 Ti",
        "CUDA",
        "60.10kH/s",
        "61C",
        "34%",
        "180W",
        "38/0/1",
    ] {
        assert!(row.contains(part), "{row} lacks {part}");
    }
    assert!(row.ends_with(" 3"), "{row}");
}

#[test]
fn hardware_errors_are_mentioned_once_they_happen() {
    let mut snapshot = snapshot();
    snapshot.hardware_errors = 2;
    assert!(lines(&snapshot, Finds::Shares)[0].ends_with("| 2 hardware errors"));
}

#[test]
fn long_names_are_shortened_and_other_states_marked() {
    let mut stalled = device("A very long graphics card name that goes on");
    stalled.state = "stalled";
    stalled.temperature = None;
    let row = device_line(&stalled);
    assert!(row.contains("A very long graphics card name.."), "{row}");
    assert!(row.ends_with("stalled"), "{row}");
}

#[test]
fn a_miner_without_work_stops_repeating_its_report_once_the_rate_is_zero() {
    let mut waiting = snapshot();
    assert!(!idle(&waiting, true));
    assert!(!idle(&waiting, false), "the rate still falls");
    waiting.hashrate_1m = 0.0;
    assert!(idle(&waiting, false));
    assert!(!idle(&waiting, true));
}
