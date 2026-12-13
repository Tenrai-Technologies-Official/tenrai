use super::*;

fn config() -> DiskPressureConfig {
    DiskPressureConfig::new(
        DiskPressureMode::Enforce,
        100,
        200,
        300,
        Duration::from_secs(1),
    )
    .unwrap()
}

#[test]
fn config_rejects_invalid_thresholds_and_poll_intervals() {
    assert_eq!(
        DiskPressureConfig::new(
            DiskPressureMode::Observe,
            0,
            200,
            300,
            Duration::from_secs(1)
        ),
        Err(DiskPressureConfigError::ZeroThreshold)
    );
    assert_eq!(
        DiskPressureConfig::new(
            DiskPressureMode::Observe,
            100,
            100,
            300,
            Duration::from_secs(1)
        ),
        Err(DiskPressureConfigError::ThresholdOrder)
    );
    assert_eq!(
        DiskPressureConfig::new(DiskPressureMode::Observe, 100, 200, 300, Duration::ZERO),
        Err(DiskPressureConfigError::PollIntervalTooShort)
    );
    assert_eq!(
        DiskPressureConfig::new(
            DiskPressureMode::Observe,
            100,
            200,
            300,
            Duration::from_secs(301),
        ),
        Err(DiskPressureConfigError::PollIntervalTooLong)
    );
}

#[test]
fn transition_uses_separate_recovery_thresholds() {
    let settings = config();
    assert_eq!(
        transition_disk_pressure(DiskPressure::Healthy, 200, settings),
        DiskPressure::Soft
    );
    assert_eq!(
        transition_disk_pressure(DiskPressure::Soft, 299, settings),
        DiskPressure::Soft
    );
    assert_eq!(
        transition_disk_pressure(DiskPressure::Soft, 300, settings),
        DiskPressure::Healthy
    );
    assert_eq!(
        transition_disk_pressure(DiskPressure::Hard, 199, settings),
        DiskPressure::Hard
    );
    assert_eq!(
        transition_disk_pressure(DiskPressure::Hard, 200, settings),
        DiskPressure::Soft
    );
    assert_eq!(
        transition_disk_pressure(DiskPressure::Hard, 299, settings),
        DiskPressure::Soft
    );
}

#[test]
fn monitor_starts_fail_closed_and_shares_state() {
    let monitor = DiskPressureMonitor::new(".", config());
    assert_eq!(monitor.pressure(), DiskPressure::Unknown);
    assert_eq!(monitor.sampled_available_bytes(), None);
    assert!(!monitor.allows_optional_ingress());
    assert!(!monitor.allows_durable_commit());

    let shared = monitor.clone();
    assert_eq!(shared.poll_with(|_| Ok(400)), DiskPressure::Healthy);
    assert_eq!(monitor.pressure(), DiskPressure::Healthy);
    assert_eq!(monitor.sampled_available_bytes(), Some(400));
    assert!(monitor.allows_optional_ingress());
    assert!(monitor.allows_durable_commit());
    assert!(!monitor.pauses_optional_background_work());
}

#[test]
fn soft_pressure_preserves_commits_but_stops_optional_ingress() {
    let monitor = DiskPressureMonitor::new(".", config());

    assert_eq!(monitor.observe_probe_result(Ok(400)), DiskPressure::Healthy);
    assert!(monitor.allows_durable_commit());
    assert!(monitor.allows_optional_ingress());
    assert_eq!(monitor.observe_probe_result(Ok(200)), DiskPressure::Soft);
    assert!(monitor.allows_durable_commit());
    assert!(!monitor.allows_optional_ingress());
    assert_eq!(monitor.observe_probe_result(Ok(100)), DiskPressure::Hard);
    assert!(!monitor.allows_durable_commit());
    assert!(!monitor.allows_optional_ingress());
    assert_eq!(monitor.observe_probe_result(Ok(300)), DiskPressure::Healthy);
    assert!(monitor.allows_durable_commit());
    assert!(monitor.allows_optional_ingress());
}

#[test]
fn probe_failure_is_fail_closed_only_in_enforcement_mode() {
    let monitor = DiskPressureMonitor::new(".", config());
    assert_eq!(monitor.poll_with(|_| Ok(400)), DiskPressure::Healthy);
    assert_eq!(monitor.sampled_available_bytes(), Some(400));
    assert_eq!(
        monitor.poll_with(|_| Err(io::Error::other("probe failed"))),
        DiskPressure::Unknown
    );
    assert_eq!(monitor.sampled_available_bytes(), None);
    assert!(!monitor.allows_optional_ingress());
    assert!(!monitor.allows_durable_commit());
    assert!(monitor.pauses_optional_background_work());

    let observe = DiskPressureMonitor::new(
        ".",
        DiskPressureConfig::new(
            DiskPressureMode::Observe,
            100,
            200,
            300,
            Duration::from_secs(1),
        )
        .unwrap(),
    );
    assert!(observe.allows_optional_ingress());
    assert!(observe.allows_durable_commit());
    assert!(!observe.pauses_optional_background_work());
}

#[test]
fn an_export_stops_above_the_soft_level_while_ingress_is_still_allowed() {
    let monitor = DiskPressureMonitor::new(".", config());
    assert!(monitor.export_short_of_room());
    assert_eq!(monitor.observe_probe_result(Ok(224)), DiskPressure::Healthy);
    assert!(monitor.allows_optional_ingress());
    assert!(!monitor.pauses_optional_background_work());
    assert!(monitor.export_short_of_room());
    assert_eq!(monitor.observe_probe_result(Ok(225)), DiskPressure::Healthy);
    assert!(!monitor.export_short_of_room());
    assert_eq!(monitor.observe_probe_result(Ok(200)), DiskPressure::Soft);
    assert!(monitor.export_short_of_room());

    let observe = DiskPressureMonitor::new(
        ".",
        DiskPressureConfig::new(
            DiskPressureMode::Observe,
            100,
            200,
            300,
            Duration::from_secs(1),
        )
        .unwrap(),
    );
    assert_eq!(observe.observe_probe_result(Ok(150)), DiskPressure::Soft);
    assert!(!observe.export_short_of_room());
}
