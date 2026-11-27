use super::*;

fn assert_accounted<M>(queue: &OutboundQueue<M>) {
    assert_eq!(
        queue.held,
        queue.peers.values().map(|peer| peer.held).sum::<usize>()
    );
    assert_eq!(
        queue.bytes,
        queue.peers.values().map(|peer| peer.bytes).sum::<usize>()
    );
    assert_eq!(
        queue.delayed_bytes,
        queue
            .peers
            .values()
            .map(|peer| peer.delayed_bytes)
            .sum::<usize>()
    );
    assert!(queue.bytes <= queue.global_bytes);
    assert!(queue.delayed_bytes <= queue.global_delayed_bytes);
    for outbox in queue.peers.values() {
        assert_eq!(outbox.held_ids.len(), outbox.held);
        assert_eq!(
            outbox.ready.len() + outbox.delayed.len() + outbox.in_flight,
            outbox.held
        );
        assert_eq!(
            outbox.delayed_bytes,
            outbox
                .delayed
                .iter()
                .map(|message| message.bytes)
                .sum::<usize>()
        );
        assert!(outbox.bytes <= queue.per_peer_bytes);
        assert!(outbox.delayed_bytes <= queue.per_peer_delayed_bytes);
    }
}

fn assert_bound(queue: &OutboundQueue<()>, peer: PeerId, expected: usize) {
    assert_accounted(queue);
    let outbox = queue.peers.get(&peer).unwrap();
    assert_eq!(outbox.held_ids.len(), expected);
    assert_eq!(
        outbox.ready.len() + outbox.delayed.len() + outbox.in_flight,
        expected
    );
    assert_eq!(outbox.held, expected);
    assert_eq!(queue.held, expected);
}

#[test]
fn held_id_reservations_coalesce_all_lifecycle_states_and_release_on_every_terminal_path() {
    let peer = PeerId::random();
    let now = Instant::now();
    let deadline = now + RETAINED_MESSAGE_TTL;
    let id = Hash384([1; 48]);
    let other = Hash384([2; 48]);
    let mut queue = OutboundQueue::<()>::with_limits(2, 2, 8, 8);
    for _ in 0..10_000 {
        assert!(queue.push(peer, id, Arc::new(()), 4, deadline, now));
        assert!(queue.push(peer, other, Arc::new(()), 4, deadline, now));
        assert_bound(&queue, peer, 2);
    }
    let first = queue.pop(peer, now).unwrap();
    for _ in 0..10_000 {
        assert!(queue.push(peer, id, Arc::new(()), 4, deadline, now));
        assert_bound(&queue, peer, 2);
    }
    assert_eq!(
        queue.retry(peer, first, RetryClass::Busy, now),
        RetryOutcome::Scheduled
    );
    for _ in 0..10_000 {
        assert!(queue.push(peer, id, Arc::new(()), 4, deadline, now));
        assert_bound(&queue, peer, 2);
    }
    let later = now + Duration::from_secs(1);
    let first = queue.pop(peer, later).unwrap();
    assert_eq!(first.id(), id);
    queue.acknowledge(peer, first);
    assert_bound(&queue, peer, 1);
    let second = queue.pop(peer, later).unwrap();
    assert_eq!(
        queue.retry(peer, second, RetryClass::Unavailable, deadline),
        RetryOutcome::Expired
    );
    assert_bound(&queue, peer, 0);
    assert!(queue.push(peer, id, Arc::new(()), 4, deadline, now));
    queue.expire(deadline);
    assert_bound(&queue, peer, 0);
    assert!(queue.push(peer, id, Arc::new(()), 4, deadline, now));
    queue.drop_where(|_| true);
    assert_bound(&queue, peer, 0);
    assert!(queue.push(peer, id, Arc::new(()), 4, deadline, now));
    queue.remove(peer);
    assert!(queue.peers.is_empty());
    assert_eq!(queue.held, 0);
}

fn payload(
    queue: &mut OutboundQueue<Vec<u8>>,
    peer: PeerId,
    marker: u64,
    bytes: usize,
    deadline: Instant,
    now: Instant,
) -> std::sync::Weak<Vec<u8>> {
    let mut id = [0_u8; 48];
    id[..8].copy_from_slice(&marker.to_be_bytes());
    let message = Arc::new(vec![0; bytes]);
    let weak = Arc::downgrade(&message);
    assert!(queue.push(peer, Hash384(id), message, bytes, deadline, now));
    weak
}

#[test]
fn production_default_delayed_quota_releases_an_exhausted_copy() {
    let peer = PeerId::random();
    let now = Instant::now();
    let deadline = now + RETAINED_MESSAGE_TTL;
    let mut queue = OutboundQueue::new();
    assert_eq!(queue.per_peer_delayed_bytes, MAX_OUTBOUND_BYTES_PER_PEER);
    assert_eq!(queue.global_delayed_bytes, MAX_OUTBOUND_BYTES_GLOBAL);
    let retained = payload(
        &mut queue,
        peer,
        1,
        MAX_OUTBOUND_BYTES_PER_PEER,
        deadline,
        now,
    );
    let queued = queue.pop(peer, now).unwrap();
    assert_eq!(
        queue.retry(peer, queued, RetryClass::Busy, now),
        RetryOutcome::Scheduled
    );
    let exhausted = payload(
        &mut queue,
        peer,
        2,
        MAX_OUTBOUND_BYTES_PER_PEER,
        deadline,
        now,
    );
    let queued = queue.pop(peer, now).unwrap();
    assert_eq!(
        queue.retry(peer, queued, RetryClass::Busy, now),
        RetryOutcome::Exhausted
    );
    assert_eq!(exhausted.strong_count(), 0);
    assert_eq!(queue.delayed_bytes, MAX_OUTBOUND_BYTES_PER_PEER);
    assert_eq!(queue.held, 1);
    assert_accounted(&queue);
    queue.remove(peer);
    assert_eq!(retained.strong_count(), 0);
    assert_eq!((queue.held, queue.bytes, queue.delayed_bytes), (0, 0, 0));
}

#[test]
fn default_peer_and_global_delayed_byte_limits_release_exhausted_payloads_and_ids() {
    let now = Instant::now();
    let deadline = now + RETAINED_MESSAGE_TTL;
    for (peer_bytes, global_bytes, another_peer) in [(8, 16, false), (16, 8, true)] {
        let peer = PeerId::random();
        let second_peer = if another_peer { PeerId::random() } else { peer };
        let mut queue = OutboundQueue::with_limits(4, 8, peer_bytes, global_bytes);
        assert_eq!(queue.per_peer_delayed_bytes, peer_bytes);
        assert_eq!(queue.global_delayed_bytes, global_bytes);
        let retained = payload(&mut queue, peer, 1, 8, deadline, now);
        let first = queue.pop(peer, now).unwrap();
        assert_eq!(
            queue.retry(peer, first, RetryClass::Busy, now),
            RetryOutcome::Scheduled
        );
        let exhausted = payload(&mut queue, second_peer, 2, 8, deadline, now);
        let second = queue.pop(second_peer, now).unwrap();
        assert_eq!(
            queue.retry(second_peer, second, RetryClass::Unavailable, now),
            RetryOutcome::Exhausted
        );
        assert_eq!(exhausted.strong_count(), 0);
        assert_eq!(retained.strong_count(), 1);
        assert_eq!((queue.held, queue.bytes, queue.delayed_bytes), (1, 0, 8));
        assert_accounted(&queue);

        let readmitted = payload(&mut queue, second_peer, 2, 8, deadline, now);
        let second = queue.pop(second_peer, now).unwrap();
        queue.acknowledge(second_peer, second);
        assert_eq!(readmitted.strong_count(), 0);
        queue.remove(peer);
        assert_eq!(retained.strong_count(), 0);
        assert_eq!((queue.held, queue.bytes, queue.delayed_bytes), (0, 0, 0));
        assert_accounted(&queue);
    }
}

#[test]
fn delayed_byte_reservations_follow_due_expiry_drop_and_disconnect() {
    let peer = PeerId::random();
    let now = Instant::now();
    let deadline = now + RETAINED_MESSAGE_TTL;
    let later = now + Duration::from_secs(1);
    let mut queue = OutboundQueue::with_limits(4, 4, 8, 8);
    let first = payload(&mut queue, peer, 1, 8, deadline, now);
    let queued = queue.pop(peer, now).unwrap();
    assert_eq!(
        queue.retry(peer, queued, RetryClass::Busy, now),
        RetryOutcome::Scheduled
    );
    let duplicate = payload(&mut queue, peer, 1, 8, deadline, now);
    assert_eq!(duplicate.strong_count(), 0);
    let ready = payload(&mut queue, peer, 2, 8, deadline, now);
    assert_eq!((queue.bytes, queue.delayed_bytes), (8, 8));
    assert_accounted(&queue);
    // A due retry waits for dispatch credits while fresh ready work still goes out.
    let queued = queue.pop(peer, later).unwrap();
    assert!(Arc::ptr_eq(&queued.message, &ready.upgrade().unwrap()));
    assert!(queue.pop(peer, later).is_none());
    queue.acknowledge(peer, queued);
    assert_eq!(ready.strong_count(), 0);
    let queued = queue.pop(peer, later).unwrap();
    assert!(Arc::ptr_eq(&queued.message, &first.upgrade().unwrap()));
    assert_eq!((queue.bytes, queue.delayed_bytes), (8, 0));
    assert_eq!(
        queue.retry(peer, queued, RetryClass::Unavailable, later),
        RetryOutcome::Scheduled
    );
    assert_accounted(&queue);
    queue.expire(deadline);
    assert_eq!(first.strong_count(), 0);
    assert_eq!((queue.held, queue.bytes, queue.delayed_bytes), (0, 0, 0));

    let expired = payload(&mut queue, peer, 3, 4, later, now);
    let queued = queue.pop(peer, now).unwrap();
    assert_eq!(
        queue.retry(peer, queued, RetryClass::Busy, now),
        RetryOutcome::Scheduled
    );
    assert!(queue.pop(peer, later).is_none());
    assert_eq!(expired.strong_count(), 0);
    assert_accounted(&queue);

    let delayed = payload(&mut queue, peer, 4, 4, deadline, now);
    let ready = payload(&mut queue, peer, 5, 4, deadline, now);
    let queued = queue.pop(peer, now).unwrap();
    assert_eq!(
        queue.retry(peer, queued, RetryClass::Busy, now),
        RetryOutcome::Scheduled
    );
    queue.drop_where(|_| true);
    assert_eq!(delayed.strong_count(), 0);
    assert_eq!(ready.strong_count(), 0);
    assert_accounted(&queue);

    let delayed = payload(&mut queue, peer, 6, 4, deadline, now);
    let queued = queue.pop(peer, now).unwrap();
    assert_eq!(
        queue.retry(peer, queued, RetryClass::Busy, now),
        RetryOutcome::Scheduled
    );
    let in_flight = payload(&mut queue, peer, 7, 4, deadline, now);
    let queued = queue.pop(peer, now).unwrap();
    queue.remove(peer);
    assert_eq!(delayed.strong_count(), 0);
    queue.acknowledge(peer, queued);
    assert_eq!(in_flight.strong_count(), 0);
    assert_eq!((queue.held, queue.bytes, queue.delayed_bytes), (0, 0, 0));
    assert_accounted(&queue);
}

#[test]
fn ten_thousand_distinct_busy_cycles_cannot_grow_delayed_memory() {
    let peer = PeerId::random();
    let now = Instant::now();
    let deadline = now + RETAINED_MESSAGE_TTL;
    let mut queue = OutboundQueue::with_limits(4, 4, 8, 8);
    let retained = payload(&mut queue, peer, 1, 8, deadline, now);
    let queued = queue.pop(peer, now).unwrap();
    assert_eq!(
        queue.retry(peer, queued, RetryClass::Busy, now),
        RetryOutcome::Scheduled
    );
    for marker in 2..10_003 {
        let rejected = payload(&mut queue, peer, marker, 8, deadline, now);
        let queued = queue.pop(peer, now).unwrap();
        assert_eq!(
            queue.retry(peer, queued, RetryClass::Busy, now),
            RetryOutcome::Exhausted
        );
        assert_eq!(rejected.strong_count(), 0);
        assert_eq!((queue.held, queue.bytes, queue.delayed_bytes), (1, 0, 8));
        assert_accounted(&queue);
    }
    queue.expire(deadline);
    assert_eq!(retained.strong_count(), 0);
    assert_eq!((queue.held, queue.bytes, queue.delayed_bytes), (0, 0, 0));
    assert_accounted(&queue);
}
