use super::*;

fn identity(marker: u8) -> NodeIdentityId {
    NodeIdentityId::from_bytes([marker; 32])
}

#[test]
fn a_validator_reads_one_history_request_per_identity_and_says_when_it_is_free() {
    let mut workers = HistoricalServeWorkers::for_role(true);
    assert!(workers.is_free(identity(1)));
    assert!(workers.reserve(identity(1)));
    assert!(
        !workers.is_free(identity(1)),
        "one read per identity at a time"
    );
    assert!(workers.is_free(identity(2)));
    assert!(workers.reserve(identity(2)));
    assert!(
        !workers.is_free(identity(3)),
        "the validator's two workers are both busy"
    );
    assert!(workers.release(identity(1)));
    assert!(workers.is_free(identity(1)) && workers.is_free(identity(3)));
}

#[test]
fn held_history_requests_wait_in_bounds_and_leave_oldest_first_once_free() {
    let mut waiting = WaitingHistory::new(2, 3);
    assert!(waiting.hold(identity(1), "a1").is_ok());
    assert!(waiting.hold(identity(1), "a2").is_ok());
    assert_eq!(
        waiting.hold(identity(1), "a3"),
        Err("a3"),
        "an identity holds no more than its window"
    );
    assert!(waiting.hold(identity(2), "b1").is_ok());
    assert_eq!(
        waiting.hold(identity(3), "c1"),
        Err("c1"),
        "the queue as a whole is bounded"
    );

    assert_eq!(
        waiting.take_next(|candidate| candidate == identity(2)),
        Some("b1")
    );
    assert_eq!(
        waiting.take_next(|candidate| candidate == identity(2)),
        None
    );
    assert_eq!(waiting.take_next(|_| true), Some("a1"));
    waiting.retain(|request| *request != "a2");
    assert_eq!(waiting.take_next(|_| true), None);
    assert!(waiting.hold(identity(3), "c1").is_ok());
}

#[test]
fn a_reconnect_cannot_reset_an_identity_response_burst() {
    let now = Instant::now();
    let mut budget = SyncServeBudget::with_limits(100, 100, 8, 4, 1, Duration::from_secs(120));

    assert!(budget.admit_at(identity(1), now));
    assert!(budget.reserve_at(identity(1), now, 100));
    assert!(budget.settle_at(identity(1), now, 100, 100));
    assert!(budget.admit_at(identity(1), now));
    assert!(
        !budget.reserve_at(identity(1), now, 1),
        "the next connection keeps the spent response budget"
    );
    assert!(budget.admit_at(identity(1), now + Duration::from_secs(60)));
    assert!(budget.reserve_at(identity(1), now + Duration::from_secs(60), 100));
}

#[test]
fn failed_requests_spend_a_reconnect_aware_request_token() {
    let now = Instant::now();
    let mut budget = SyncServeBudget::with_limits(100, 100, 1, 4, 1, Duration::from_secs(120));

    assert!(budget.admit_at(identity(1), now));
    assert!(budget.reserve_at(identity(1), now, 1));
    assert!(budget.release_at(identity(1), now, 1));
    assert!(
        !budget.admit_at(identity(1), now),
        "a client cannot reconnect after an empty request to avoid its token budget"
    );
    assert!(budget.admit_at(identity(2), now));
    assert!(budget.reserve_at(identity(2), now, 1));
}

#[test]
fn a_busy_response_still_spends_a_request_token() {
    let now = Instant::now();
    let mut budget = SyncServeBudget::with_limits(100, 100, 1, 4, 1, Duration::from_secs(120));

    assert!(budget.admit_at(identity(1), now));
    assert!(
        !budget.admit_at(identity(1), now),
        "queue and pressure rejections cannot be retried without limit"
    );
}

#[test]
fn first_admission_starts_both_refill_clocks() {
    let mut budget = SyncServeBudget::with_limits(100, 100, 1, 4, 1, Duration::from_secs(120));
    let now = Instant::now() - Duration::from_secs(1);
    let peer = identity(1);
    assert!(budget.admit_at(peer, now));
    assert!(budget.reserve_at(peer, now, 100));
    assert!(budget.settle_at(peer, now, 100, 100));

    let due = now + Duration::from_secs(60);
    let early = due - Duration::from_millis(1);
    assert!(!budget.admit_at(peer, early));
    assert!(!budget.reserve_at(peer, early, 100));
    assert!(budget.admit_at(peer, due));
    assert!(budget.reserve_at(peer, due, 100));
    assert!(!budget.admit_at(peer, due));
}

#[test]
fn idle_entries_expire_but_active_reservations_are_kept() {
    let now = Instant::now();
    let mut budget = SyncServeBudget::with_limits(100, 100, 8, 2, 1, Duration::from_secs(10));

    assert!(budget.admit_at(identity(1), now));
    assert!(budget.reserve_at(identity(1), now, 10));
    assert!(budget.admit_at(identity(2), now));
    assert!(budget.reserve_at(identity(2), now, 10));
    assert!(budget.release_at(identity(2), now, 10));
    assert!(
        !budget.admit_at(identity(3), now + Duration::from_secs(1)),
        "a full identity table retains recent budgets instead of evicting them"
    );

    assert!(budget.entries.contains_key(&identity(1)));
    assert!(budget.entries.contains_key(&identity(2)));
    assert!(budget.release_at(identity(1), now + Duration::from_secs(1), 10));

    assert!(budget.admit_at(identity(4), now + Duration::from_secs(12)));
    assert!(budget.reserve_at(identity(4), now + Duration::from_secs(12), 10));
    assert_eq!(budget.entries.len(), 1);
    assert!(budget.entries.contains_key(&identity(4)));
}

#[test]
fn one_identity_cannot_fill_every_historical_serving_slot() {
    let now = Instant::now();
    let mut budget = SyncServeBudget::with_limits(100, 100, 8, 4, 1, Duration::from_secs(120));

    assert!(budget.admit_at(identity(1), now));
    assert!(budget.reserve_at(identity(1), now, 10));
    assert!(budget.admit_at(identity(1), now));
    assert!(
        !budget.reserve_at(identity(1), now, 10),
        "one identity is limited even across separate transport sessions"
    );
    assert!(budget.admit_at(identity(2), now));
    assert!(budget.reserve_at(identity(2), now, 10));
}

#[test]
fn a_reconnect_cannot_monopolize_blocking_history_workers() {
    let mut workers = HistoricalServeWorkers::with_limits(2, 1);

    assert!(workers.reserve(identity(1)));
    assert!(
        !workers.reserve(identity(1)),
        "the same authenticated identity cannot take another worker after reconnecting"
    );
    assert!(
        workers.reserve(identity(2)),
        "a second authenticated syncer retains a worker"
    );
    assert!(
        !workers.reserve(identity(3)),
        "the low-priority history lane remains globally bounded"
    );
    assert!(workers.release(identity(1)));
    assert!(
        workers.reserve(identity(3)),
        "a completed request makes its worker available to another syncer"
    );
}

#[test]
fn validators_serve_fewer_history_requests_than_full_nodes() {
    let mut validator = HistoricalServeWorkers::for_role(true);
    assert!(validator.reserve(identity(1)));
    assert!(
        !validator.reserve(identity(1)),
        "a validator answers one request per peer"
    );

    let mut full = HistoricalServeWorkers::for_role(false);
    for _ in 0..super::super::session::WORK_REQUEST_WINDOW {
        assert!(
            full.reserve(identity(1)),
            "a full node answers a whole request window"
        );
    }
    assert!(!full.reserve(identity(1)));
    assert!(full.capacity() > validator.capacity());
}

#[test]
fn releasing_a_worker_requires_its_original_identity() {
    let mut workers = HistoricalServeWorkers::with_limits(2, 1);

    assert!(workers.reserve(identity(1)));
    assert!(!workers.release(identity(2)));
    assert!(workers.release(identity(1)));
    assert!(!workers.release(identity(1)));
}
