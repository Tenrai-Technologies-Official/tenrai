use super::*;

fn id(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

fn cut(marker: u8) -> FinalizedCut {
    FinalizedCut {
        height: u64::from(marker),
        cut_id: Hash384Hex::new(id(marker)),
        state_root: Hash384Hex::new(id(marker.wrapping_add(1))),
        validator_set_id: Hash384Hex::new(id(marker.wrapping_add(2))),
    }
}

fn terminal_record(outcome: FinalizedTransactionOutcome) -> FinalizedTransactionRecord {
    terminal_record_of(id(1), outcome)
}

fn terminal_record_of(
    transaction_id: Hash384,
    outcome: FinalizedTransactionOutcome,
) -> FinalizedTransactionRecord {
    FinalizedTransactionRecord::new(
        transaction_id,
        tenrai_traidag_storage::FinalizedTransactionLocation::new(7, id(2), id(3), id(4), id(5)),
        outcome,
    )
}

/// The entries that hold a finalized cut, read from the entries themselves.
fn finalized_entries(tracker: &TransactionStatusTracker) -> BTreeSet<Hash384> {
    tracker
        .entries
        .iter()
        .filter(|(_, entry)| entry.finalized_cut.is_some())
        .map(|(transaction_id, _)| *transaction_id)
        .collect()
}

#[test]
fn a_publish_drops_exactly_the_unwatched_terminal_entries() {
    let mut tracker = TransactionStatusTracker::default();
    for marker in 1..=6 {
        tracker.processing(id(marker));
    }
    assert!(tracker.record_execution(id(1), cut(10), Some(id(101)), ExecutionOutcome::Applied));
    assert!(tracker.record_execution(
        id(2),
        cut(10),
        None,
        ExecutionOutcome::Failed(TransactionFailure::Conflict)
    ));
    assert!(tracker.record_execution(id(3), cut(11), Some(id(103)), ExecutionOutcome::Applied));
    let durable = finalized_status(
        terminal_record_of(id(4), FinalizedTransactionOutcome::Applied),
        None,
    );
    assert_eq!(
        tracker.reconcile_terminal(durable).unwrap().lifecycle,
        TransactionLifecycle::Finalized
    );
    assert_eq!(tracker.terminal, finalized_entries(&tracker));
    assert_eq!(tracker.terminal, BTreeSet::from([1, 2, 3, 4].map(id)));

    tracker.discard_unwatched_terminals(&BTreeSet::from([id(2), id(4), id(5)]));
    assert_eq!(tracker.terminal, finalized_entries(&tracker));
    assert_eq!(tracker.terminal, BTreeSet::from([id(2), id(4)]));
    assert!(tracker.status(id(1)).is_none() && tracker.status(id(3)).is_none());
    assert_eq!(
        tracker.status(id(2)).unwrap().failure,
        Some(TransactionFailure::Conflict),
        "a watched result keeps its status"
    );
    assert_eq!(
        tracker.status(id(5)).unwrap().lifecycle,
        TransactionLifecycle::Processing,
        "a watch on an open transaction keeps nothing else"
    );

    tracker.discard_unwatched_terminals(&BTreeSet::new());
    assert!(tracker.terminal.is_empty());
    assert_eq!(
        tracker.entries.keys().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([id(5), id(6)])
    );
}

#[test]
fn durable_applied_result_is_terminal_and_valid() {
    let status = finalized_status(terminal_record(FinalizedTransactionOutcome::Applied), None);

    assert_eq!(status.lifecycle, TransactionLifecycle::Finalized);
    assert_eq!(status.observed_work.unwrap().block_id.hash(), id(5));
    assert_eq!(status.finalized_cut.unwrap().height, 7);
    assert!(status.failure.is_none());
    status.validate().unwrap();
}

#[test]
fn durable_no_effect_result_is_terminal_and_valid() {
    let status = finalized_status(terminal_record(FinalizedTransactionOutcome::NoEffect), None);

    assert_eq!(status.lifecycle, TransactionLifecycle::Failed);
    assert_eq!(status.failure, Some(TransactionFailure::NoEffect));
    assert!(status.finalized_cut.is_some());
    status.validate().unwrap();
}

#[test]
fn advisory_work_rebases_to_the_mempool_after_expiry() {
    let transaction_id = id(1);
    let block_id = id(2);
    let mut tracker = TransactionStatusTracker::default();

    assert_eq!(
        tracker.processing(transaction_id).unwrap().lifecycle,
        TransactionLifecycle::Processing
    );
    assert_eq!(
        tracker.receiving(block_id, [transaction_id])[0].lifecycle,
        TransactionLifecycle::Receiving
    );
    assert_eq!(
        tracker.expire(
            &[ExpiredWork {
                block_id,
                transaction_ids: vec![transaction_id],
            }],
            |id| id == transaction_id,
        )[0]
        .lifecycle,
        TransactionLifecycle::Processing
    );
}

#[test]
fn losing_every_observed_work_becomes_a_local_drop() {
    let transaction_id = id(3);
    let block_id = id(4);
    let mut tracker = TransactionStatusTracker::default();

    tracker.receiving(block_id, [transaction_id]);
    let status = tracker.expire(
        &[ExpiredWork {
            block_id,
            transaction_ids: vec![transaction_id],
        }],
        |_| false,
    );
    assert_eq!(status[0].lifecycle, TransactionLifecycle::Failed);
    assert_eq!(status[0].failure, Some(TransactionFailure::Dropped));
}

#[test]
fn mempool_expiry_stays_expired_after_the_last_work_copy_closes() {
    let transaction_id = id(9);
    let block_id = id(10);
    let mut tracker = TransactionStatusTracker::default();

    tracker.receiving(block_id, [transaction_id]);
    assert!(tracker.mempool_expired([transaction_id]).is_empty());
    let status = tracker.expire(
        &[ExpiredWork {
            block_id,
            transaction_ids: vec![transaction_id],
        }],
        |_| false,
    );
    assert_eq!(status[0].failure, Some(TransactionFailure::Expired));
}

#[test]
fn overflowed_work_observations_do_not_drop_while_a_copy_remains() {
    let transaction_id = id(24);
    let mut tracker = TransactionStatusTracker::default();

    for marker in 30..35 {
        tracker.receiving(id(marker), [transaction_id]);
    }
    for marker in 30..34 {
        tracker.expire(
            &[ExpiredWork {
                block_id: id(marker),
                transaction_ids: vec![transaction_id],
            }],
            |_| false,
        );
        assert_eq!(
            tracker.status(transaction_id).unwrap().lifecycle,
            TransactionLifecycle::Receiving
        );
    }

    let status = tracker.expire(
        &[ExpiredWork {
            block_id: id(34),
            transaction_ids: vec![transaction_id],
        }],
        |_| false,
    );
    assert_eq!(status[0].lifecycle, TransactionLifecycle::Failed);
    assert_eq!(status[0].failure, Some(TransactionFailure::Dropped));
}

#[test]
fn an_advisory_expiry_can_reenter_after_valid_work_arrives() {
    let transaction_id = id(13);
    let expired_work = id(14);
    let replacement_work = id(15);
    let mut tracker = TransactionStatusTracker::default();

    tracker.receiving(expired_work, [transaction_id]);
    tracker.mempool_expired([transaction_id]);
    tracker.expire(
        &[ExpiredWork {
            block_id: expired_work,
            transaction_ids: vec![transaction_id],
        }],
        |_| false,
    );
    assert_eq!(
        tracker.status(transaction_id).unwrap().failure,
        Some(TransactionFailure::Expired)
    );

    let status = tracker.receiving(replacement_work, [transaction_id]);
    assert_eq!(status.len(), 1);
    assert_eq!(status[0].lifecycle, TransactionLifecycle::Receiving);
    assert!(status[0].failure.is_none());
    assert_eq!(
        tracker.registered(cut(16), [(replacement_work, vec![transaction_id])])[0].lifecycle,
        TransactionLifecycle::Registered
    );
}

#[test]
fn a_local_expiry_can_be_resubmitted() {
    let transaction_id = id(17);
    let mut tracker = TransactionStatusTracker::default();

    tracker.processing(transaction_id);
    tracker.mempool_expired([transaction_id]);
    assert_eq!(
        tracker.status(transaction_id).unwrap().failure,
        Some(TransactionFailure::Expired)
    );

    let status = tracker.processing(transaction_id).unwrap();
    assert_eq!(status.lifecycle, TransactionLifecycle::Processing);
    assert!(status.failure.is_none());
}

#[test]
fn a_fee_eviction_marks_a_processing_transaction_as_dropped() {
    let transaction_id = id(25);
    let mut tracker = TransactionStatusTracker::default();

    tracker.processing(transaction_id);
    let status = tracker.mempool_evicted([transaction_id]);

    assert_eq!(status.len(), 1);
    assert_eq!(status[0].lifecycle, TransactionLifecycle::Failed);
    assert_eq!(status[0].failure, Some(TransactionFailure::Dropped));
    assert!(status[0].finalized_cut.is_none());
}

#[test]
fn fee_eviction_keeps_a_received_transaction_available_for_finalization() {
    let transaction_id = id(26);
    let block_id = id(27);
    let mut tracker = TransactionStatusTracker::default();

    tracker.receiving(block_id, [transaction_id]);
    assert!(tracker.mempool_evicted([transaction_id]).is_empty());
    let status = tracker.status(transaction_id).unwrap();
    assert_eq!(status.lifecycle, TransactionLifecycle::Receiving);
    assert_eq!(
        status.observed_work.unwrap().block_id,
        Hash384Hex::new(block_id)
    );
}

#[test]
fn finalized_conflict_evicts_a_local_processing_status() {
    let transaction_id = id(11);
    let mut tracker = TransactionStatusTracker::default();
    tracker.processing(transaction_id);

    let status = tracker.mempool_conflicted(cut(12), [transaction_id]);

    assert_eq!(status.len(), 1);
    assert_eq!(status[0].lifecycle, TransactionLifecycle::Failed);
    assert_eq!(status[0].failure, Some(TransactionFailure::Conflict));
    assert_eq!(status[0].finalized_cut, Some(cut(12)));
}

#[test]
fn a_registered_transaction_waits_for_its_own_execution_receipt() {
    let transaction_id = id(12);
    let block_id = id(13);
    let mut tracker = TransactionStatusTracker::default();

    tracker.registered(cut(14), [(block_id, vec![transaction_id])]);
    assert!(
        tracker
            .mempool_conflicted(cut(15), [transaction_id])
            .is_empty()
    );

    let registered = tracker.status(transaction_id).unwrap();
    assert_eq!(registered.lifecycle, TransactionLifecycle::Registered);
    assert_eq!(registered.registered_cut, Some(cut(14)));
    assert!(registered.finalized_cut.is_none());

    assert!(tracker.record_execution(
        transaction_id,
        cut(16),
        Some(block_id),
        ExecutionOutcome::Failed(TransactionFailure::Conflict),
    ));
    let final_status = tracker.status(transaction_id).unwrap();
    assert_eq!(final_status.lifecycle, TransactionLifecycle::Failed);
    assert_eq!(final_status.failure, Some(TransactionFailure::Conflict));
    assert_eq!(final_status.finalized_cut, Some(cut(16)));
    assert_eq!(final_status.registered_cut, Some(cut(14)));
}

#[test]
fn execution_by_another_block_forgets_the_registration_cut() {
    let transaction_id = id(21);
    let mut tracker = TransactionStatusTracker::default();
    tracker.registered(cut(22), [(id(23), vec![transaction_id])]);

    assert!(tracker.record_execution(
        transaction_id,
        cut(24),
        Some(id(25)),
        ExecutionOutcome::Applied,
    ));
    let status = tracker.status(transaction_id).unwrap();
    assert_eq!(status.lifecycle, TransactionLifecycle::Finalized);
    assert_eq!(status.registered_cut, None);
    assert!(status.validate().is_ok());
}

#[test]
fn a_finalized_failure_cannot_reenter_speculation() {
    let transaction_id = id(18);
    let mut tracker = TransactionStatusTracker::default();

    tracker.mempool_conflicted(cut(19), [transaction_id]);
    assert!(tracker.receiving(id(20), [transaction_id]).is_empty());
    assert!(tracker.processing(transaction_id).is_none());
    assert_eq!(
        tracker.status(transaction_id).unwrap().failure,
        Some(TransactionFailure::Conflict)
    );
}

#[test]
fn a_terminal_result_keeps_an_equal_or_lower_priority_later_result() {
    let transaction_id = id(21);
    let mut tracker = TransactionStatusTracker::default();

    tracker.mempool_conflicted(cut(22), [transaction_id]);
    assert!(
        tracker
            .mempool_conflicted(cut(23), [transaction_id])
            .is_empty()
    );

    let status = tracker.status(transaction_id).unwrap();
    assert_eq!(status.finalized_cut, Some(cut(22)));
    assert_eq!(status.failure, Some(TransactionFailure::Conflict));
}

#[test]
fn a_higher_priority_later_execution_replaces_a_weak_result() {
    let transaction_id = id(30);
    let first_work = id(31);
    let applied_work = id(32);
    let mut tracker = TransactionStatusTracker::default();

    assert!(tracker.record_execution(
        transaction_id,
        cut(33),
        Some(first_work),
        ExecutionOutcome::Failed(TransactionFailure::NoEffect),
    ));
    assert!(tracker.record_execution(
        transaction_id,
        cut(34),
        Some(applied_work),
        ExecutionOutcome::Applied,
    ));

    let status = tracker.status(transaction_id).unwrap();
    assert_eq!(status.lifecycle, TransactionLifecycle::Finalized);
    assert!(status.failure.is_none());
    assert_eq!(status.finalized_cut, Some(cut(34)));
    assert_eq!(
        status.observed_work,
        Some(ObservedWork {
            block_id: Hash384Hex::new(applied_work),
        })
    );
}

#[test]
fn registration_survives_expiry_of_a_duplicate_observation() {
    let transaction_id = id(5);
    let registered_work = id(7);
    let duplicate_work = id(6);
    let mut tracker = TransactionStatusTracker::default();

    tracker.receiving(registered_work, [transaction_id]);
    tracker.receiving(duplicate_work, [transaction_id]);
    let status = tracker.registered(cut(8), [(registered_work, vec![transaction_id])]);
    assert_eq!(status[0].lifecycle, TransactionLifecycle::Registered);
    assert_eq!(
        status[0].observed_work,
        Some(ObservedWork {
            block_id: Hash384Hex::new(registered_work),
        })
    );

    assert!(
        tracker
            .expire(
                &[ExpiredWork {
                    block_id: duplicate_work,
                    transaction_ids: vec![transaction_id],
                }],
                |_| false,
            )
            .is_empty()
    );
    assert_eq!(
        tracker.status(transaction_id).unwrap().lifecycle,
        TransactionLifecycle::Registered
    );
}

#[test]
fn receipt_outcome_preserves_the_first_canonical_result() {
    let mut outcomes = BTreeMap::new();
    let first = ReceiptOutcome {
        block_id: id(2),
        result: ExecutionOutcome::Failed(TransactionFailure::Expired),
    };
    let later = ReceiptOutcome {
        block_id: id(3),
        result: ExecutionOutcome::Failed(TransactionFailure::Conflict),
    };
    outcomes.entry(id(1)).or_insert(first);
    outcomes.entry(id(1)).or_insert(later);

    assert_eq!(outcomes[&id(1)], first);
}
