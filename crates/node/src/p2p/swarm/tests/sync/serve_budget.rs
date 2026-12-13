use super::*;

#[test]
fn budget_rejects_an_overflowing_or_oversized_response() {
    let now = Instant::now();
    let mut budget = ByteBudget::new(100);

    assert!(budget.take_at(now, 60));
    assert!(!budget.can_take_at(now, 41));
    assert!(!budget.take_at(now, usize::MAX));
}

#[test]
fn a_spent_budget_recovers_gradually_instead_of_at_a_window_edge() {
    let mut budget = ByteBudget::new(600);
    let now = budget.refilled_at;

    assert!(budget.take_at(now, 600));
    assert!(!budget.take_at(now, 1));

    let tenth = now + REFILL_WINDOW / 10;
    assert!(!budget.can_take_at(tenth - Duration::from_nanos(1), 60));
    assert!(
        budget.can_take_at(tenth, 60),
        "a tenth of a window buys a tenth"
    );
    assert!(!budget.can_take_at(tenth, 61));
    assert!(budget.take_at(tenth, 60));
}

#[test]
fn a_budget_never_banks_more_than_its_burst() {
    let now = Instant::now();
    let mut budget = ByteBudget::new(100);

    assert!(budget.take_at(now, 100));
    let later = now + REFILL_WINDOW * 5;
    assert!(budget.can_take_at(later, 100));
    assert!(!budget.can_take_at(later, 101));
}

#[test]
fn reservation_blocks_later_work_until_the_response_is_settled() {
    let now = Instant::now();
    let mut budget = ByteBudget::new(100);

    assert!(budget.reserve_at(now, 80));
    assert!(!budget.reserve_at(now, 21));
    assert!(budget.settle_at(now, 80, 30));
    assert!(budget.reserve_at(now, 70));
}

#[test]
fn cancelled_reservations_return_their_full_budget() {
    let now = Instant::now();
    let mut budget = ByteBudget::new(100);

    assert!(budget.reserve_at(now, 100));
    assert!(!budget.reserve_at(now, 1));
    assert!(budget.release_at(now, 100));
    assert!(budget.reserve_at(now, 100));
}

#[test]
fn outstanding_reservations_do_not_refill_into_a_second_burst() {
    let now = Instant::now();
    let mut budget = ByteBudget::new(100);

    assert!(budget.reserve_at(now, 100));
    let later = now + REFILL_WINDOW;
    assert!(!budget.reserve_at(later, 1));
    assert!(budget.release_at(later, 100));
    assert!(budget.reserve_at(later, 100));
}

#[test]
fn releasing_a_reservation_only_restores_its_own_capacity() {
    let now = Instant::now();
    let mut budget = ByteBudget::new(100);

    assert!(budget.reserve_at(now, 80));
    let later = now + REFILL_WINDOW / 2;
    assert!(budget.release_at(later, 40));
    assert!(budget.reserve_at(later, 60));
    assert!(!budget.reserve_at(later, 1));
}

#[test]
fn an_oversized_completed_response_cancels_its_reservation() {
    let now = Instant::now();
    let mut budget = ByteBudget::new(100);

    assert!(budget.reserve_at(now, 60));
    assert!(!budget.settle_at(now, 60, 61));
    assert!(budget.reserve_at(now, 100));
}

#[test]
fn short_reservations_preserve_fractional_refills() {
    let mut budget = ByteBudget::with_refill(10, 2);
    let start = budget.refilled_at;
    assert!(budget.take_at(start, 9));
    for second in 1..=30 {
        let now = start + Duration::from_secs(second);
        assert!(budget.reserve_at(now, 1));
        assert!(budget.settle_at(now, 1, 0));
    }
    let now = start + Duration::from_secs(30);
    assert!(budget.take_at(now, 2));
    assert!(!budget.take_at(now, 1));
    assert!(budget.take_at(now + REFILL_WINDOW * 5, 10));
}

#[test]
fn older_timestamps_cannot_refill_the_same_interval_twice() {
    let mut budget = ByteBudget::new(60);
    let start = budget.refilled_at;
    let later = start + Duration::from_secs(2);
    assert!(budget.take_at(start, 60));
    assert!(budget.take_at(later, 1));
    assert!(budget.take_at(start, 1));
    assert!(!budget.take_at(later, 1));
}
