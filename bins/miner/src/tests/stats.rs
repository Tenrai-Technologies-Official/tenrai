use super::*;

fn stats() -> Stats {
    Stats::new(
        vec![
            ("GPU0 Test".into(), Some(Pci { bus: 10, device: 0 }), true),
            ("CPU Test".into(), None, false),
        ],
        Finds::Shares,
        TenQMode::Full,
    )
}

fn accepted(block: bool) -> Outcome {
    Outcome::Accepted {
        block,
        height: Some(550),
    }
}

#[test]
fn rates_are_per_window_and_shares_are_per_device() {
    let stats = stats();
    stats.unit(0).add_hashes(5_000);
    stats.unit(0).set_backend("CUDA");
    stats.unit(0).set_sensors(Some(61), Some(40), Some(250));
    stats.record(0, true, accepted(true));
    stats.record(0, false, Outcome::Stale);
    stats.unit(1).add_hashes(1_000);
    stats.record(1, false, accepted(false));
    stats.record(1, false, Outcome::Rejected("above target".into()));
    stats.unit(0).hardware_error();
    let snapshot = stats.measure(Duration::from_secs(10), true);
    assert_eq!(snapshot.hashrate, 600.0);
    assert_eq!(
        (
            snapshot.accepted,
            snapshot.rejected,
            snapshot.stale,
            snapshot.blocks,
            snapshot.hardware_errors
        ),
        (2, 1, 1, 1, 1)
    );
    let gpu = &snapshot.devices[0];
    assert_eq!(
        (gpu.kind, gpu.accepted, gpu.stale, gpu.blocks),
        ("gpu", 1, 1, 1)
    );
    assert_eq!(
        (gpu.pci_bus, gpu.temperature, gpu.power),
        (Some(10), Some(61), Some(250))
    );
    assert!(gpu.efficiency.is_some_and(|efficiency| efficiency > 0.0));
    assert_eq!(snapshot.devices[1].rejected, 1);
    assert_eq!(snapshot.devices[1].efficiency, None);
    assert_eq!(snapshot.recent.len(), 4);
    assert_eq!(snapshot.recent[0].result, "rejected");
    assert!(snapshot.recent[3].block && snapshot.recent[3].height == Some(550));
    assert_eq!(snapshot.last_find_seconds, Some(0));
    let next = stats.measure(Duration::from_secs(10), true);
    assert_eq!(next.hashrate, 0.0);
    assert_eq!(next.accepted, 2);
}

#[test]
fn the_recent_list_keeps_the_newest_finds() {
    let stats = stats();
    for _ in 0..RECENT_FINDS + 5 {
        stats.record(1, false, accepted(false));
    }
    assert_eq!(
        stats.measure(Duration::from_secs(5), true).recent.len(),
        RECENT_FINDS
    );
}

#[test]
fn devices_report_paused_failed_and_waiting() {
    let stats = stats();
    let state = |working| stats.measure(Duration::from_secs(1), working).devices[0].state;
    assert_eq!(state(false), "waiting");
    stats.unit(0).set_paused(true);
    assert_eq!(state(true), "paused");
    stats.unit(0).set_failed(true);
    assert_eq!(state(true), "failed");
    stats.unit(0).set_failed(false);
    stats.unit(0).set_paused(false);
    stats.unit(0).add_hashes(1);
    assert_eq!(state(true), "mining");
}

#[test]
fn a_device_that_stops_hashing_is_flagged_and_recovers() {
    let stats = stats();
    let start = Instant::now();
    stats.unit(1).add_hashes(100);
    stats.measure_at(start, Duration::from_secs(5), true);
    let later = start + STALL_AFTER + Duration::from_secs(1);
    let stalled = stats.measure_at(later, Duration::from_secs(5), true);
    assert_eq!(stalled.devices[1].state, "stalled");
    let idle = stats.measure_at(later, Duration::from_secs(5), false);
    assert_eq!(idle.devices[1].state, "waiting");
    stats.unit(1).add_hashes(100);
    let back = stats.measure_at(later + Duration::from_secs(5), Duration::from_secs(5), true);
    assert_eq!(back.devices[1].state, "mining");
}

#[test]
fn the_connection_says_since_when_it_is_up() {
    let stats = stats();
    stats.link(|link| {
        link.mode = "stratum";
        link.connect("stratum+tls://bridge:28721");
    });
    let snapshot = stats.measure(Duration::from_secs(5), true);
    assert!(snapshot.connection.connected);
    assert_eq!(snapshot.connection.connected_seconds, Some(0));
    stats.link(Link::disconnect);
    let snapshot = stats.measure(Duration::from_secs(5), true);
    assert!(!snapshot.connection.connected);
    assert_eq!(
        snapshot.connection.url.as_deref(),
        Some("stratum+tls://bridge:28721")
    );
}

#[test]
fn a_find_lost_with_the_node_counts_as_stale() {
    let stats = stats();
    stats.record(0, true, Outcome::Lost);
    let snapshot = stats.measure(Duration::from_secs(5), false);
    assert_eq!((snapshot.rejected, snapshot.stale), (0, 1));
}
