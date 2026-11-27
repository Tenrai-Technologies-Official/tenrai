use super::*;

fn identity(marker: u8) -> NodeIdentityId {
    NodeIdentityId::from_bytes([marker; 32])
}

#[test]
fn response_budget_is_large_enough_for_one_full_chunk() {
    let mut budgets = BootstrapResponseBudgets::new();
    let identity = identity(1);
    assert!(budgets.admit_at(identity, Instant::now()));
    assert!(budgets.reserve_at(identity, Instant::now(), MAX_BOOTSTRAP_RESPONSE_BYTES));
}

#[test]
fn a_peer_cannot_consume_the_global_bootstrap_budget_alone() {
    let now = Instant::now();
    let peer = identity(1);
    let other = identity(2);
    let mut budgets = BootstrapResponseBudgets::new();

    for _ in 0..2 {
        assert!(budgets.admit_at(peer, now));
        assert!(budgets.reserve_at(peer, now, MAX_BOOTSTRAP_RESPONSE_BYTES));
        assert!(budgets.settle_at(
            peer,
            now,
            MAX_BOOTSTRAP_RESPONSE_BYTES,
            MAX_BOOTSTRAP_RESPONSE_BYTES
        ));
    }
    assert!(budgets.admit_at(peer, now));
    assert!(!budgets.reserve_at(peer, now, MAX_BOOTSTRAP_RESPONSE_BYTES));
    assert!(budgets.admit_at(other, now));
    assert!(budgets.reserve_at(other, now, MAX_BOOTSTRAP_RESPONSE_BYTES));
}

#[test]
fn a_reconnect_does_not_reset_an_identity_budget() {
    let now = Instant::now();
    let identity = identity(3);
    let mut budgets = BootstrapResponseBudgets::new();

    for _ in 0..2 {
        assert!(budgets.admit_at(identity, now));
        assert!(budgets.reserve_at(identity, now, MAX_BOOTSTRAP_RESPONSE_BYTES));
        assert!(budgets.settle_at(
            identity,
            now,
            MAX_BOOTSTRAP_RESPONSE_BYTES,
            MAX_BOOTSTRAP_RESPONSE_BYTES,
        ));
    }
    assert!(budgets.admit_at(identity, now));
    assert!(!budgets.reserve_at(identity, now, MAX_BOOTSTRAP_RESPONSE_BYTES));
}

#[test]
fn identity_refills_without_reopening_its_burst() {
    let now = Instant::now();
    let identity = identity(4);
    let mut budgets = BootstrapResponseBudgets::new();

    for _ in 0..2 {
        assert!(budgets.admit_at(identity, now));
        assert!(budgets.reserve_at(identity, now, MAX_BOOTSTRAP_RESPONSE_BYTES));
        assert!(budgets.settle_at(
            identity,
            now,
            MAX_BOOTSTRAP_RESPONSE_BYTES,
            MAX_BOOTSTRAP_RESPONSE_BYTES,
        ));
    }
    let later = now + std::time::Duration::from_secs(2);
    assert!(budgets.admit_at(identity, later));
    assert!(budgets.reserve_at(identity, later, MAX_BOOTSTRAP_RESPONSE_BYTES));
}

#[test]
fn a_spent_peer_is_served_again_after_one_chunk_refill() {
    let now = Instant::now();
    let peer = identity(6);
    let mut budgets = BootstrapResponseBudgets::new();

    for _ in 0..2 {
        assert!(budgets.admit_at(peer, now));
        assert!(budgets.reserve_at(peer, now, MAX_BOOTSTRAP_RESPONSE_BYTES));
        assert!(budgets.settle_at(
            peer,
            now,
            MAX_BOOTSTRAP_RESPONSE_BYTES,
            MAX_BOOTSTRAP_RESPONSE_BYTES,
        ));
    }
    let early = now + BOOTSTRAP_CHUNK_REFILL - std::time::Duration::from_millis(10);
    assert!(budgets.admit_at(peer, early));
    assert!(!budgets.reserve_at(peer, early, MAX_BOOTSTRAP_RESPONSE_BYTES));
    let refilled = now + BOOTSTRAP_CHUNK_REFILL;
    assert!(budgets.admit_at(peer, refilled));
    assert!(budgets.reserve_at(peer, refilled, MAX_BOOTSTRAP_RESPONSE_BYTES));
}

#[test]
fn bootstrap_keeps_one_shared_history_slot_available() {
    let bootstrap = Arc::new(Semaphore::new(1));
    let history = Arc::new(Semaphore::new(2));
    let permits = try_acquire_worker_permits(Arc::clone(&bootstrap), Arc::clone(&history)).unwrap();

    assert_eq!(history.available_permits(), 1);
    assert!(try_acquire_worker_permits(bootstrap, history).is_none());
    drop(permits);
}

#[test]
fn a_stale_completion_cannot_remove_a_new_session_reservation() {
    let peer = PeerId::random();
    let mut active = HashMap::new();
    active.insert(
        peer,
        ActiveBootstrapResponse {
            identity: identity(5),
            session_generation: 8,
            reserved_bytes: MAX_BOOTSTRAP_RESPONSE_BYTES,
        },
    );

    assert!(take_matching_active(&mut active, peer, identity(5), 7).is_none());
    assert_eq!(
        active
            .get(&peer)
            .map(|response| response.session_generation),
        Some(8)
    );
}
