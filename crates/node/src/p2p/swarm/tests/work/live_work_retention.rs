//! Bounded lifecycle regression fixtures; headers here do not claim valid proof of work.
use super::flood_tests::work;
use super::*;
fn queue() -> LiveWorkQueue {
    LiveWorkQueue::new(LiveWorkLimits::for_test(400, 200, 100, 400, 400))
}
#[test]
fn displacing_parked_work_does_not_keep_its_age_forever() {
    let mut queue = queue();
    let peer = PeerId::random();
    // Same live connection, many distinct future-anchor headers; queue occupancy stays at two.
    for serial in 0..2048 {
        let (parked, raw) = work(2 * serial, 16);
        assert!(queue.park(peer, parked, raw));
        let (wanted, raw) = work(2 * serial + 1, 16);
        // Fill that peer's second place, then a wanted block displaces the newest parked one.
        let (extra, extra_raw) = work(100_000 + serial, 16);
        assert!(queue.park(peer, extra, extra_raw));
        assert_eq!(
            queue.enqueue(peer, wanted, raw, |id| *id == wanted),
            Enqueued::Displaced {
                peer,
                expected_id: extra
            }
        );
        assert!(!queue.early.contains_key(&(peer, extra)));
        assert_eq!(queue.early.len(), 1);
        let removed = queue.pending.pop_back().unwrap();
        assert_eq!(removed.expected_id, wanted);
        queue.release(peer);
        let removed = queue.pending.pop_back().unwrap();
        assert_eq!(removed.expected_id, parked);
        queue.release(peer);
        // A scheduler turn must discard the last unowned age record too.
        assert!(matches!(
            queue.take_ready(Instant::now(), |_| false),
            LiveWorkTake::Empty
        ));
        assert!(queue.early.is_empty());
    }
}
#[test]
fn known_after_an_early_retry_and_failed_busy_readmit_leave_no_orphan() {
    let mut queue = queue();
    let peer = PeerId::random();
    let now = Instant::now();
    let (id, raw) = work(1, 16);
    assert!(queue.park(peer, id, raw));
    queue.cut_installed();
    let later = now + Duration::from_secs(1);
    assert!(matches!(
        queue.take_ready(later, |_| false),
        LiveWorkTake::Ready(_)
    ));
    queue.settle(peer, id, LiveWorkOutcome::Neutral, later); // Another peer already admitted it.
    assert!(matches!(
        queue.take_ready(later, |_| false),
        LiveWorkTake::Empty
    ));
    assert!(queue.early.is_empty());

    let (id, raw) = work(2, 16);
    assert!(queue.park(peer, id, raw.clone()));
    queue.cut_installed();
    let later = now + Duration::from_secs(2);
    assert!(matches!(
        queue.take_ready(later, |_| false),
        LiveWorkTake::Ready(_)
    ));
    queue.settle(peer, id, LiveWorkOutcome::Neutral, later);
    for serial in 3..5 {
        let (id, raw) = work(serial, 16);
        assert!(queue.park(peer, id, raw));
    }
    assert!(!queue.requeue(peer, id, raw));
    queue.expire_parked(later);
    assert!(!queue.early.contains_key(&(peer, id)));
    assert_eq!(queue.early.len(), 2);
}
#[test]
fn stalled_head_expires_queued_anchor_wait_and_restores_all_byte_owners() {
    let mut queue = queue();
    let peer = PeerId::random();
    let now = Instant::now();
    let (id, raw) = work(7, 16);
    assert!(queue.park(peer, id, raw));
    assert!(
        queue
            .expire_parked(now + ANCHOR_WAIT - Duration::from_secs(1))
            .is_empty()
    );
    assert_eq!(
        queue.expire_parked(now + ANCHOR_WAIT + Duration::from_secs(1)),
        vec![(peer, id)]
    );
    assert!(queue.pending.is_empty());
    assert!(queue.early.is_empty());
    assert!(queue.peer_bytes.is_empty());
    assert_eq!(queue.queued_bytes, 0);
    assert!(
        queue
            .expire_parked(now + ANCHOR_WAIT + Duration::from_secs(2))
            .is_empty()
    );
}
#[test]
fn cleanup_does_not_cancel_or_release_a_taken_physical_worker() {
    let mut queue = queue();
    let peer = PeerId::random();
    let now = Instant::now();
    let (id, raw) = work(9, 16);
    assert!(queue.park(peer, id, raw));
    queue.cut_installed();
    let later = now + Duration::from_secs(1);
    assert!(matches!(
        queue.take_ready(later, |_| false),
        LiveWorkTake::Ready(_)
    ));
    assert!(queue.has_taken(peer, id));
    assert!(
        queue
            .expire_parked(now + ANCHOR_WAIT + Duration::from_secs(1))
            .is_empty()
    );
    assert!(queue.has_taken(peer, id));
    assert!(queue.early.contains_key(&(peer, id)));
    queue.settle(peer, id, LiveWorkOutcome::Rejected, later);
    assert!(!queue.has_taken(peer, id));
    assert!(queue.early.is_empty());
}
#[test]
fn repeated_early_response_keeps_first_age_instead_of_resetting_timeout() {
    let mut queue = queue();
    let peer = PeerId::random();
    let (id, raw) = work(12, 16);
    assert!(queue.park(peer, id, raw.clone()));
    let first = *queue.early.get(&(peer, id)).unwrap();
    queue.cut_installed();
    let later = first + Duration::from_secs(1);
    assert!(matches!(
        queue.take_ready(later, |_| false),
        LiveWorkTake::Ready(_)
    ));
    queue.settle(peer, id, LiveWorkOutcome::Neutral, later);
    assert!(queue.park(peer, id, raw));
    assert_eq!(queue.early.get(&(peer, id)), Some(&first));
    assert_eq!(
        queue.expire_parked(first + ANCHOR_WAIT + Duration::from_secs(1)),
        vec![(peer, id)]
    );
}
#[test]
fn expiring_parked_work_keeps_the_rest_in_order() {
    let mut queue = LiveWorkQueue::new(LiveWorkLimits::for_test(800, 400, 100, 800, 800));
    let (peer, parker) = (PeerId::random(), PeerId::random());
    let now = Instant::now();
    let (first, raw) = work(20, 16);
    assert_eq!(queue.enqueue(peer, first, raw, |_| false), Enqueued::Queued);
    let (parked, raw) = work(21, 16);
    assert!(queue.park(parker, parked, raw));
    let (last, raw) = work(22, 16);
    assert_eq!(queue.enqueue(peer, last, raw, |_| false), Enqueued::Queued);

    assert!(queue.expire_parked(now).is_empty());
    assert_eq!(queue.len(), 3);
    assert_eq!(
        queue.expire_parked(now + ANCHOR_WAIT + Duration::from_secs(1)),
        vec![(parker, parked)]
    );
    assert!(queue.early.is_empty());
    assert!(!queue.peer_bytes.contains_key(&parker));
    assert_eq!(queue.queued_bytes, 200);
    let order: Vec<_> = queue.pending.iter().map(|work| work.expected_id).collect();
    assert_eq!(order, vec![first, last]);
}
