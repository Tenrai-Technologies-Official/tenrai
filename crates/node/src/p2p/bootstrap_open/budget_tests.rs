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
fn import_needs_room_for_the_checked_state_beside_the_package_and_the_disk_reserve() {
    let mut budget = RecoverySegmentBudget::sampled_for_test(recovery_monitor(3000)).unwrap();
    budget.admit_import(1000).unwrap();
    assert_eq!(budget.reserved_bytes, 1000);
    assert!(matches!(
        budget.admit_import(1001),
        Err(PeerBootstrapError::Room(room)) if (room.needed, room.free) == (3002, 3000)
    ));
    assert!(budget.admit_import(u64::MAX).is_err());
    budget.probe = |_| Ok(100);
    assert!(matches!(
        budget.admit_import(1),
        Err(PeerBootstrapError::Admission(_))
    ));
}

#[test]
fn a_download_starts_only_with_room_for_its_rest_and_the_check_after_it() {
    let mut budget = RecoverySegmentBudget::sampled_for_test(recovery_monitor(4000)).unwrap();
    BootstrapSegmentAdmission::admit_package(&mut budget, 1000, 0).unwrap();
    let error = BootstrapSegmentAdmission::admit_package(&mut budget, 1001, 0).unwrap_err();
    assert_eq!((error.needed, error.free), (4003, 4000));
    BootstrapSegmentAdmission::admit_package(&mut budget, 1001, 1001).unwrap();
}

#[test]
fn continuation_rechecks_space_before_publishing_the_download() {
    let mut budget = RecoverySegmentBudget::sampled_for_test(recovery_monitor(4000)).unwrap();
    budget.admit_continuation(2000).unwrap();
    budget.probe = |_| Ok(1100);
    assert_eq!(
        budget.admit_continuation(1000),
        Err(BootstrapSegmentAdmissionError)
    );
    budget.probe = |_| Err(io::Error::other("device offline"));
    assert_eq!(
        budget.admit_continuation(1000),
        Err(BootstrapSegmentAdmissionError)
    );
}
