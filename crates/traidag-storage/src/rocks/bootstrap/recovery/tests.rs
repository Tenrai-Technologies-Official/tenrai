use super::*;
use crate::rocks::epoch_snapshot_tests::profile;

#[test]
fn empty_snapshot_queues_require_their_committed_empty_roots() {
    let profile = profile();
    let registration = RegistrationQueue::default().root();
    let availability = AvailabilityQueue::empty_root();
    let (registration_queue, availability_queue) =
        snapshot_queues_from_parts(profile, registration, None, availability, None).unwrap();
    assert!(registration_queue.entries().is_empty());
    assert!(availability_queue.entries().is_empty());

    assert!(matches!(
        snapshot_queues_from_parts(profile, Hash384([9; 48]), None, availability, None),
        Err(BootstrapRecoveryError::RegistrationQueueRoot)
    ));
    assert!(matches!(
        snapshot_queues_from_parts(profile, registration, None, Hash384([10; 48]), None),
        Err(BootstrapRecoveryError::AvailabilityQueueRoot)
    ));
}
