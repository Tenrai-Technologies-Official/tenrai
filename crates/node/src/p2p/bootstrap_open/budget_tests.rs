use super::super::tests::{bridge_request, recovery_monitor, segment};
use super::*;
use crate::DiskPressure;

#[test]
fn repeated_durable_replacements_use_current_space_instead_of_cumulative_historical_writes() {
    let descriptor = segment(10);
    let write_bytes = 10 + RECOVERY_SEGMENT_WRITE_SLACK_BYTES;
    let monitor = recovery_monitor(100 + write_bytes + 1);
    let mut budget = RecoverySegmentBudget::sampled_for_test(monitor).unwrap();
    for _ in 0..1_000 {
        budget.admit_segment(descriptor).unwrap();
        assert_eq!(budget.reserved_bytes, write_bytes);
    }
}

#[test]
fn a_fresh_low_or_failed_probe_overrides_a_stale_healthy_sample_before_admission() {
    let monitor = recovery_monitor(u64::MAX);
    let mut budget = RecoverySegmentBudget::sampled_for_test(monitor.clone()).unwrap();
    budget.probe = |_| Ok(201);
    assert_eq!(
        budget.admit_segment(segment(10)),
        Err(BootstrapSegmentAdmissionError)
    );
    assert_eq!(budget.reserved_bytes, 0);
    monitor.observe_probe_result(Ok(u64::MAX));
    budget.probe = |_| Err(io::Error::other("device offline"));
    assert_eq!(
        budget.admit_segment(segment(10)),
        Err(BootstrapSegmentAdmissionError)
    );
    assert_eq!(monitor.pressure(), DiskPressure::Unknown);
    assert_eq!(budget.reserved_bytes, 0);
}

#[test]
fn pending_bridge_ownership_is_still_charged_after_a_fresh_probe() {
    let bridge = bridge_request(10, 43);
    let write_bytes = 10 + RECOVERY_SEGMENT_WRITE_SLACK_BYTES;
    let monitor = recovery_monitor(100 + write_bytes * 2 - 1);
    let mut budget = RecoverySegmentBudget::sampled_for_test(monitor).unwrap();
    budget.admit_snapshot_bridge(bridge).unwrap();
    assert_eq!(
        budget.admit_segment(segment(10)),
        Err(BootstrapSegmentAdmissionError)
    );
    budget.release_snapshot_bridge(bridge);
    budget.admit_segment(segment(10)).unwrap();
}

#[test]
fn empty_segments_do_not_turn_day_zero_absence_into_a_permanent_retry_loop() {
    let mut budget = RecoverySegmentBudget::sampled_for_test(recovery_monitor(u64::MAX)).unwrap();
    BootstrapSegmentAdmission::verified_segment(&mut budget, segment(0));
    assert!(!budget.has_verified_progress());
    BootstrapSegmentAdmission::verified_segment(&mut budget, segment(10));
    assert!(budget.has_verified_progress());
}

#[test]
fn import_respects_the_disk_reserve_even_after_a_resumed_download() {
    let mut budget = RecoverySegmentBudget::sampled_for_test(recovery_monitor(1101)).unwrap();
    budget.admit_import(1000).unwrap();
    assert_eq!(budget.reserved_bytes, 1000);
    assert!(budget.admit_import(1001).is_err());
    assert!(budget.admit_import(u64::MAX).is_err());
    budget.probe = |_| Ok(100);
    assert!(budget.admit_import(1).is_err());
}
