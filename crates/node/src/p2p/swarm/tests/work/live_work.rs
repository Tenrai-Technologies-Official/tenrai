use super::*;
use crate::chain::follow::RawWorkPayload;
use tenrai_traidag::{ParentSet, RewardLock, WorkBody, WorkBodyLimits, WorkHeader};

fn raw(marker: u8) -> RawWorkPayload {
    let limits = WorkBodyLimits {
        max_body_bytes: 1_024,
        max_transactions: 0,
        max_authorizations: 0,
        max_transparent_payload_bytes: 0,
        transaction_limits: tenrai_traidag::TransactionLimits {
            max_wire_bytes: 1_024,
            max_inputs: 1,
            max_outputs: 1,
            max_operation_bytes: 1,
            max_witnesses: 1,
            max_signature_checks: 1,
        },
    };
    let body = WorkBody::new(ParentSet::new(Vec::new()).unwrap(), Vec::new(), limits).unwrap();
    let header = WorkHeader::new(
        Hash384([1; 48]),
        Hash384([2; 48]),
        body.parents_root(),
        body.payload_root(),
        body.encode().len() as u32,
        0,
        RewardLock::key_mldsa65([3; 40]).unwrap(),
        [marker; 32],
        [marker.wrapping_add(1); 32],
    )
    .unwrap();
    RawWorkPayload { header, body }
}

#[test]
fn queue_bounds_one_peer_and_refills_work_rate() {
    let limits = LiveWorkLimits::for_test(800, 600, 400, 400, 400);
    let first = PeerId::random();
    let second = PeerId::random();
    let mut queue = LiveWorkQueue::new(limits);

    assert_eq!(
        queue.enqueue(first, Hash384([1; 48]), raw(1), |_| false),
        Enqueued::Queued
    );
    assert_eq!(
        queue.enqueue(first, Hash384([2; 48]), raw(2), |_| false),
        Enqueued::Refused
    );
    assert_eq!(
        queue.enqueue(second, Hash384([3; 48]), raw(3), |_| false),
        Enqueued::Queued
    );

    let now = Instant::now();
    assert!(matches!(
        queue.take_ready(now, |_| false),
        LiveWorkTake::Ready(_)
    ));
    assert!(matches!(
        queue.take_ready(now, |_| false),
        LiveWorkTake::Deferred
    ));
    assert!(matches!(
        queue.take_ready(now + Duration::from_secs(60), |_| false),
        LiveWorkTake::Ready(_)
    ));
}

#[test]
fn removing_a_peer_releases_its_share() {
    let limits = LiveWorkLimits::for_test(800, 600, 400, 400, 400);
    let peer = PeerId::random();
    let mut queue = LiveWorkQueue::new(limits);

    assert_eq!(
        queue.enqueue(peer, Hash384([4; 48]), raw(4), |_| false),
        Enqueued::Queued
    );
    queue.remove_peer(peer);
    assert_eq!(
        queue.enqueue(peer, Hash384([5; 48]), raw(5), |_| false),
        Enqueued::Queued
    );
}

#[test]
fn a_deferred_peer_does_not_block_ready_work_from_another_peer() {
    let limits = LiveWorkLimits::for_test(4_096, 2_048, 512, 4_096, 4_096);
    let first = PeerId::random();
    let second = PeerId::random();
    let mut queue = LiveWorkQueue::new(limits);

    assert_eq!(
        queue.enqueue(first, Hash384([6; 48]), raw(6), |_| false),
        Enqueued::Queued
    );
    let LiveWorkTake::Ready(first_work) = queue.take_ready(Instant::now(), |_| false) else {
        panic!("the first work is ready");
    };
    assert!(queue.requeue(first, first_work.expected_id, *first_work.work));
    assert_eq!(
        queue.enqueue(second, Hash384([7; 48]), raw(7), |_| false),
        Enqueued::Queued
    );

    let LiveWorkTake::Ready(second_work) = queue.take_ready(Instant::now(), |_| false) else {
        panic!("the next ready peer is not blocked by the retry");
    };
    assert_eq!(second_work.peer, second);
}
