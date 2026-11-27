use super::*;

#[test]
fn repeated_exact_reoffers_keep_every_forwarding_index_bounded_and_never_wrap_sequence() {
    let now = Instant::now();
    let mut log = ForwardLog::new(2, 100, Duration::from_secs(15));
    insert_candidate(&mut log, 1, 1, true, now);
    insert_candidate(&mut log, 2, 1, true, now);
    let first = log.entries.front().unwrap().message.clone();
    for step in 1..=10_000_u32 {
        let at = now + Duration::from_secs(5) * step;
        for number in [1, 2] {
            assert!(log.reoffer(
                candidate_id(number),
                at,
                Duration::from_secs(5),
                Some(3),
                |candidate| candidate.signed
            ));
        }
        assert_eq!(log.entries.len(), 2);
        assert_eq!(log.ids.len(), 2);
        assert_eq!(log.bytes, 20);
        assert!(log.entries.iter().all(|entry| entry.from == Some(3)));
    }
    assert!(Arc::ptr_eq(&log.entries.front().unwrap().message, &first));
    let sequence = log.entries.front().unwrap().sequence;
    log.next_sequence = u64::MAX;
    assert!(log.reoffer(
        candidate_id(1),
        now + Duration::from_secs(50_005),
        Duration::from_secs(5),
        Some(3),
        |candidate| candidate.signed
    ));
    assert_eq!(log.next_sequence, u64::MAX);
    assert_eq!(log.entries.front().unwrap().sequence, sequence);
    assert_eq!(log.entries.len(), 2);
}
use std::cell::Cell;

fn id(index: u8) -> Hash384 {
    Hash384([index; 48])
}

fn log() -> ForwardLog<u8> {
    ForwardLog::new(8, 1_000, Duration::from_secs(10))
}

fn take(log: &mut ForwardLog<u8>, peer: &PeerId, now: Instant, wanted: Members) -> Vec<u8> {
    let mut sent = Vec::new();
    while let Some(next) = log.next_for(
        peer,
        now,
        |origin, _| origin.is_none_or(|origin| wanted.contains(origin)),
        |_| Some(true),
    ) {
        sent.push(*next.message);
        log.consume(peer, &next);
    }
    sent
}

fn origins(indexes: &[usize]) -> Members {
    let mut members = Members::default();
    for index in indexes {
        members.insert(*index);
    }
    members
}

#[test]
fn a_neighbour_gets_what_it_asked_for_from_attachment_on() {
    let mut log = log();
    let peer = PeerId::random();
    let now = Instant::now();
    log.insert(id(1), Arc::new(1), 10, Some(1), Some(1), now);
    log.attach(peer);
    log.insert(id(2), Arc::new(2), 10, Some(2), Some(2), now);
    log.insert(id(3), Arc::new(3), 10, Some(3), Some(3), now);
    log.insert(id(4), Arc::new(4), 10, None, Some(3), now);

    assert_eq!(take(&mut log, &peer, now, origins(&[3])), vec![3, 4]);
    assert!(take(&mut log, &peer, now, origins(&[1, 2, 3])).is_empty());
    assert!(!log.insert(id(3), Arc::new(3), 10, Some(3), Some(3), now));
}

#[test]
fn a_new_request_catches_up_on_older_messages_once() {
    let mut log = log();
    let peer = PeerId::random();
    let now = Instant::now();
    log.attach(peer);
    for index in 1..=4 {
        log.insert(
            id(index),
            Arc::new(index),
            10,
            Some(usize::from(index % 2)),
            None,
            now,
        );
    }
    assert_eq!(take(&mut log, &peer, now, origins(&[1])), vec![1, 3]);

    log.catch_up(&peer, origins(&[0]), false);
    log.insert(id(5), Arc::new(5), 10, Some(0), None, now);
    assert_eq!(take(&mut log, &peer, now, origins(&[0, 1])), vec![2, 4, 5]);
    assert!(take(&mut log, &peer, now, origins(&[0, 1])).is_empty());
}

#[test]
fn a_forged_message_is_checked_once_and_never_sent() {
    let mut log = log();
    let first = PeerId::random();
    let second = PeerId::random();
    let now = Instant::now();
    log.attach(first);
    log.attach(second);
    log.insert(id(1), Arc::new(1), 10, Some(1), None, now);
    log.insert(id(2), Arc::new(2), 10, Some(1), None, now);
    let checks = Cell::new(0);

    for peer in [first, second] {
        let mut sent = Vec::new();
        while let Some(next) = log.next_for(
            &peer,
            now,
            |_, _| true,
            |message| {
                checks.set(checks.get() + 1);
                Some(*message != 1)
            },
        ) {
            sent.push(*next.message);
            log.consume(&peer, &next);
        }
        assert_eq!(sent, vec![2]);
    }
    assert_eq!(checks.get(), 2);
}

#[test]
fn the_log_stays_within_its_bounds() {
    let mut log = ForwardLog::new(3, 25, Duration::from_secs(5));
    let peer = PeerId::random();
    let now = Instant::now();
    log.attach(peer);
    for index in 1..=4 {
        log.insert(id(index), Arc::new(index), 10, Some(1), None, now);
    }
    assert_eq!(take(&mut log, &peer, now, origins(&[1])), vec![3, 4]);

    log.insert(id(5), Arc::new(5), 10, Some(1), None, now);
    let later = now + Duration::from_secs(5);
    assert!(take(&mut log, &peer, later, origins(&[1])).is_empty());
    assert!(!log.insert(id(6), Arc::new(6), 26, Some(1), None, later));
}

#[test]
fn a_detached_neighbour_gets_nothing() {
    let mut log = log();
    let peer = PeerId::random();
    let now = Instant::now();
    log.attach(peer);
    log.detach(&peer);
    log.insert(id(1), Arc::new(1), 10, Some(1), None, now);

    assert!(take(&mut log, &peer, now, origins(&[1])).is_empty());
}

#[derive(Debug)]
struct Candidate {
    number: u32,
    signature_checks: usize,
    signed: bool,
}

fn candidate_id(number: u32) -> Hash384 {
    let mut bytes = [0; 48];
    bytes[..4].copy_from_slice(&number.to_be_bytes());
    Hash384(bytes)
}

fn insert_candidate(
    log: &mut ForwardLog<Candidate>,
    number: u32,
    checks: usize,
    signed: bool,
    now: Instant,
) {
    log.insert(
        candidate_id(number),
        Arc::new(Candidate {
            number,
            signature_checks: checks,
            signed,
        }),
        10,
        Some(1),
        Some(2),
        now,
    );
}

fn refill_candidates(
    log: &mut ForwardLog<Candidate>,
    queue: &mut OutboundQueue<Candidate>,
    peers: &[PeerId],
    now: Instant,
    checks: &Cell<usize>,
) {
    refill(
        log,
        queue,
        peers,
        now,
        |_, _, _| true,
        |candidate| Some(candidate.signature_checks),
        |candidate| {
            checks.set(checks.get() + candidate.signature_checks);
            candidate.signed
        },
    );
}

#[test]
fn signature_work_is_bounded_across_neighbours_and_a_large_deferred_proof_is_retried() {
    let mut log = ForwardLog::new(16, 1_000, Duration::from_secs(10));
    let peers = [PeerId::random(), PeerId::random()];
    for peer in peers {
        log.attach(peer);
    }
    let now = Instant::now();
    let budget = MAX_FORWARD_SIGNATURE_CHECKS_PER_REFILL;
    insert_candidate(&mut log, 1, budget / 2, false, now);
    insert_candidate(&mut log, 2, budget / 2, false, now);
    insert_candidate(&mut log, 3, budget, true, now);
    let checks = Cell::new(0);
    let mut queue = OutboundQueue::new();

    refill_candidates(&mut log, &mut queue, &peers, now, &checks);
    assert_eq!(checks.get(), 2 * (budget / 2));
    assert!(peers.iter().all(|peer| queue.pop(*peer, now).is_none()));
    assert_eq!(log.entries.back().unwrap().valid, None);

    checks.set(0);
    refill_candidates(&mut log, &mut queue, &peers, now, &checks);
    assert_eq!(checks.get(), budget);
    for peer in peers {
        assert_eq!(queue.pop(peer, now).unwrap().message.number, 3);
    }
}

#[test]
fn catch_up_keeps_an_unchecked_entry_and_oversized_work_is_rejected_without_crypto() {
    let mut log = ForwardLog::new(16, 1_000, Duration::from_secs(10));
    let peer = PeerId::random();
    let now = Instant::now();
    let budget = MAX_FORWARD_SIGNATURE_CHECKS_PER_REFILL;
    insert_candidate(&mut log, 1, budget + 1, true, now);
    insert_candidate(&mut log, 2, budget, true, now);
    insert_candidate(&mut log, 3, 1, true, now);
    log.attach(peer);
    log.catch_up(&peer, origins(&[1]), false);
    let checks = Cell::new(0);
    let mut queue = OutboundQueue::new();

    refill_candidates(&mut log, &mut queue, &[peer], now, &checks);
    assert_eq!(checks.get(), budget);
    assert_eq!(queue.pop(peer, now).unwrap().message.number, 2);
    assert!(queue.pop(peer, now).is_none());
    assert_eq!(log.entries.back().unwrap().valid, None);

    checks.set(0);
    refill_candidates(&mut log, &mut queue, &[peer], now, &checks);
    assert_eq!(checks.get(), 1);
    assert_eq!(queue.pop(peer, now).unwrap().message.number, 3);
}

#[test]
fn continued_invalid_arrivals_do_not_starve_an_earlier_honest_message_or_later_neighbour() {
    let mut log = ForwardLog::new(4_096, 100_000, Duration::from_secs(10));
    let peers = [PeerId::random(), PeerId::random()];
    for peer in peers {
        log.attach(peer);
    }
    let now = Instant::now();
    let budget = MAX_FORWARD_SIGNATURE_CHECKS_PER_REFILL;
    let mut number = 1;
    for _ in 0..2 * budget {
        insert_candidate(&mut log, number, 1, false, now);
        number += 1;
    }
    let honest = number;
    insert_candidate(&mut log, honest, 1, true, now);
    number += 1;
    let mut queue = OutboundQueue::new();
    let checks = Cell::new(0);
    for _ in 0..4 {
        checks.set(0);
        refill_candidates(&mut log, &mut queue, &peers, now, &checks);
        assert!(checks.get() <= budget);
        // The attacker continues filling the log while both neighbours make progress.
        for _ in 0..budget / 2 {
            insert_candidate(&mut log, number, 1, false, now);
            number += 1;
        }
    }
    for peer in peers {
        assert_eq!(queue.pop(peer, now).unwrap().message.number, honest);
        assert!(queue.pop(peer, now).is_none());
    }
}
