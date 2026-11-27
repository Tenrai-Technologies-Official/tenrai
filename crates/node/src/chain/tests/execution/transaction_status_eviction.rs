use super::*;

fn id(serial: u64) -> Hash384 {
    let mut bytes = [0xab; 48];
    bytes[..8].copy_from_slice(&serial.to_le_bytes());
    Hash384(bytes)
}

fn cut(height: u64) -> FinalizedCut {
    FinalizedCut {
        height,
        cut_id: Hash384Hex::new(id(1_000_000 + height)),
        state_root: Hash384Hex::new(id(2_000_000 + height)),
        validator_set_id: Hash384Hex::new(id(3_000_000 + height)),
    }
}

fn durable(transaction_id: Hash384, height: u64, block_id: Hash384) -> TransactionStatus {
    let location = tenrai_traidag_storage::FinalizedTransactionLocation::new(
        height,
        id(1_000_000 + height),
        id(2_000_000 + height),
        id(3_000_000 + height),
        block_id,
    );
    finalized_status(
        FinalizedTransactionRecord::new(
            transaction_id,
            location,
            FinalizedTransactionOutcome::Applied,
        ),
        None,
    )
}

/// The entry a full tracker gave up before it kept an index: found by looking at every entry.
fn oldest_evictable_by_scan(tracker: &TransactionStatusTracker) -> Option<Hash384> {
    tracker
        .entries
        .iter()
        .filter(|(_, entry)| entry.is_evictable_advisory_entry())
        .min_by_key(|(_, entry)| entry.touched)
        .map(|(transaction_id, _)| *transaction_id)
}

/// The index holds exactly the finalized and failed entries, each under its last touch.
fn assert_index_exact(tracker: &TransactionStatusTracker) {
    let expected = tracker
        .entries
        .iter()
        .filter(|(_, entry)| entry.is_evictable_advisory_entry())
        .map(|(transaction_id, entry)| (entry.touched, *transaction_id))
        .collect::<BTreeSet<_>>();
    assert_eq!(tracker.evictable, expected);
    for entry in tracker.entries.values() {
        assert_eq!(
            entry.filed_at,
            entry.is_evictable_advisory_entry().then_some(entry.touched)
        );
    }
    assert_eq!(
        tracker
            .evictable
            .first()
            .map(|(_, transaction_id)| *transaction_id),
        oldest_evictable_by_scan(tracker)
    );
}

/// The same draws on every run.
struct Draws(u64);

impl Draws {
    fn below(&mut self, bound: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % bound
    }
}

#[test]
fn a_full_tracker_gives_up_exactly_the_entry_a_full_scan_would_through_every_kind_of_change() {
    let mut tracker = TransactionStatusTracker::with_capacity(48);
    let mut draws = Draws(0x9e37_79b9_7f4a_7c15);
    let mut height = 10;
    let mut evictions = 0;
    for step in 0..20_000_u64 {
        let transaction_id = id(draws.below(160));
        let block_id = id(10_000 + draws.below(24));
        let full = tracker.entries.len() >= tracker.capacity
            && !tracker.entries.contains_key(&transaction_id);
        let victim = full.then(|| oldest_evictable_by_scan(&tracker)).flatten();
        let before = tracker.entries.keys().copied().collect::<BTreeSet<_>>();
        let operation = draws.below(11);
        match operation {
            0 | 1 => {
                tracker.processing(transaction_id);
            }
            2 => {
                tracker.receiving(block_id, [transaction_id]);
            }
            3 => {
                tracker.registered(cut(height), [(block_id, vec![transaction_id])]);
            }
            4 => {
                height += 1;
                tracker.record_execution(
                    transaction_id,
                    cut(height),
                    Some(block_id),
                    ExecutionOutcome::Applied,
                );
            }
            5 => {
                height += 1;
                tracker.mempool_conflicted(cut(height), [transaction_id]);
            }
            6 => {
                tracker.expire(
                    &[ExpiredWork {
                        block_id,
                        transaction_ids: vec![transaction_id],
                    }],
                    |transaction_id| transaction_id.0[0] % 2 == 0,
                );
            }
            7 => {
                tracker.mempool_expired([transaction_id]);
            }
            8 => {
                tracker.mempool_evicted([transaction_id]);
            }
            9 => {
                height += 1;
                tracker.reconcile_terminal(durable(transaction_id, height, block_id));
            }
            _ => {
                let watched = (0..160)
                    .filter(|serial| serial % 7 == step % 7)
                    .map(id)
                    .collect::<BTreeSet<_>>();
                tracker.discard_unwatched_terminals(&watched);
            }
        }
        assert_index_exact(&tracker);
        assert!(tracker.entries.len() <= tracker.capacity);
        if operation == 10 {
            continue;
        }
        let after = tracker.entries.keys().copied().collect::<BTreeSet<_>>();
        let removed = before.difference(&after).copied().collect::<BTreeSet<_>>();
        assert_eq!(
            removed,
            victim
                .filter(|_| after.contains(&transaction_id))
                .into_iter()
                .collect::<BTreeSet<_>>(),
            "step {step}: only the entry a full scan picks gives way, and only for a new one"
        );
        if full && after.contains(&transaction_id) {
            evictions += 1;
        }
    }
    assert!(evictions > 1_000, "the tracker was full often: {evictions}");
}

#[test]
fn a_full_tracker_of_open_transactions_takes_no_more_and_keeps_each_of_them() {
    let mut tracker = TransactionStatusTracker::with_capacity(6);
    for serial in 0..2 {
        tracker.processing(id(serial));
    }
    for serial in 2..4 {
        tracker.receiving(id(100), [id(serial)]);
    }
    for serial in 4..6 {
        tracker.registered(cut(7), [(id(101), vec![id(serial)])]);
    }
    let statuses = (0..6)
        .map(|serial| tracker.status(id(serial)))
        .collect::<Vec<_>>();
    assert!(tracker.evictable.is_empty());

    assert!(tracker.processing(id(6)).is_none());
    assert!(tracker.receiving(id(100), [id(7)]).is_empty());
    assert!(!tracker.record_execution(id(8), cut(9), None, ExecutionOutcome::Applied));
    assert_eq!(
        (0..6)
            .map(|serial| tracker.status(id(serial)))
            .collect::<Vec<_>>(),
        statuses,
        "no open transaction lost or changed its status"
    );
    assert!((6..9).all(|serial| tracker.status(id(serial)).is_none()));
    assert_index_exact(&tracker);
}

#[test]
fn a_full_tracker_gives_up_the_result_touched_longest_ago_and_watched_results_outlast_a_publish() {
    let mut tracker = TransactionStatusTracker::with_capacity(4);
    for serial in 1..=4 {
        let outcome = if serial == 2 {
            ExecutionOutcome::Failed(TransactionFailure::NoEffect)
        } else {
            ExecutionOutcome::Applied
        };
        assert!(tracker.record_execution(id(serial), cut(serial), Some(id(100 + serial)), outcome));
    }
    tracker.processing(id(5));
    assert!(
        tracker.status(id(1)).is_none(),
        "the result touched first goes"
    );

    // A later, stronger result touches the second again, so the third is the oldest now; the
    // fifth fails without a touch and keeps its place.
    assert!(tracker.record_execution(id(2), cut(20), Some(id(102)), ExecutionOutcome::Applied));
    tracker.mempool_evicted([id(5)]);
    tracker.processing(id(6));
    assert!(tracker.status(id(3)).is_none());
    assert!(tracker.status(id(2)).is_some() && tracker.status(id(4)).is_some());
    assert_index_exact(&tracker);

    tracker.discard_unwatched_terminals(&BTreeSet::from([id(4)]));
    assert_eq!(
        tracker.entries.keys().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([id(4), id(5), id(6)]),
        "a publish keeps the watched result and every open or failed entry"
    );
    assert_eq!(tracker.terminal, BTreeSet::from([id(4)]));
    assert_index_exact(&tracker);
}

#[test]
#[ignore = "measurement; run with --release --ignored --nocapture"]
fn measure_a_transaction_admitted_into_a_full_tracker() {
    let mut tracker = TransactionStatusTracker::default();
    for serial in 0..MAX_TRACKED_TRANSACTIONS as u64 {
        tracker.processing(id(serial));
        tracker.mempool_evicted([id(serial)]);
    }
    let rounds = 2_000_u32;
    let started = std::time::Instant::now();
    for _ in 0..rounds {
        std::hint::black_box(oldest_evictable_by_scan(&tracker));
    }
    let scan = started.elapsed() / rounds;
    let started = std::time::Instant::now();
    for serial in 0..u64::from(rounds) {
        let transaction_id = id((1 << 40) | serial);
        tracker.processing(transaction_id);
        tracker.mempool_evicted([transaction_id]);
    }
    let admitted = started.elapsed() / rounds;
    eprintln!(
        "{} failed entries: the scan for the oldest took {scan:?}, the whole tracker step of an \
         admission with the index {admitted:?}",
        tracker.entries.len()
    );
}
