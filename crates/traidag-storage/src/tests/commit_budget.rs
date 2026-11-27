use super::*;

fn limits() -> CommitBudgetLimits {
    CommitBudgetLimits::new(CommitFootprint::new(10, 100), CommitFootprint::new(3, 30))
        .expect("limits")
}

#[test]
fn ordinary_work_cannot_consume_finality_capacity() {
    let mut budget = CommitBudget::new(limits());
    budget
        .reserve(CommitClass::Historical, CommitFootprint::new(1, 70))
        .expect("history fits its share");
    assert_eq!(
        budget.reserve(CommitClass::Index, CommitFootprint::new(1, 1)),
        Err(CommitBudgetError::FinalityByteReserve)
    );
    assert_eq!(budget.usage().ordinary(), CommitFootprint::new(1, 70));

    budget
        .reserve(CommitClass::CriticalFinality, CommitFootprint::new(3, 30))
        .expect("reserved finality capacity remains available");
    assert_eq!(budget.usage().total(), CommitFootprint::new(4, 100));
    assert_eq!(budget.usage().finality(), CommitFootprint::new(3, 30));
}

#[test]
fn finality_can_use_unclaimed_general_capacity() {
    let mut budget = CommitBudget::new(limits());
    budget
        .reserve(CommitClass::CriticalFinality, CommitFootprint::new(10, 100))
        .expect("critical batch may use the complete local cap");
    assert!(matches!(
        budget.reserve_record(CommitClass::Historical, 1, 1),
        Err(CommitBudgetError::RecordLimit { .. })
    ));
}

#[test]
fn failed_reservations_do_not_mutate_usage() {
    let mut budget = CommitBudget::new(limits());
    let before = budget.usage();
    assert_eq!(
        budget.reserve(CommitClass::Index, CommitFootprint::new(8, 1)),
        Err(CommitBudgetError::FinalityRecordReserve)
    );
    assert_eq!(budget.usage(), before);
}

#[test]
fn limits_reject_missing_or_oversized_finality_reserves() {
    assert_eq!(
        CommitBudgetLimits::new(CommitFootprint::new(1, 1), CommitFootprint::new(0, 1)),
        Err(CommitBudgetLimitsError::ZeroFinalityReserve)
    );
    assert_eq!(
        CommitBudgetLimits::new(CommitFootprint::new(1, 1), CommitFootprint::new(2, 1)),
        Err(CommitBudgetLimitsError::FinalityReserveRecordsExceeded)
    );
}

#[test]
fn checked_arithmetic_rejects_overflow_without_mutation() {
    let limits = CommitBudgetLimits::new(
        CommitFootprint::new(u64::MAX, u64::MAX),
        CommitFootprint::new(1, 1),
    )
    .expect("limits");
    let mut budget = CommitBudget::new(limits);
    budget
        .reserve(CommitClass::CriticalFinality, CommitFootprint::new(1, 1))
        .expect("first reservation");
    let before = budget.usage();
    assert_eq!(
        budget.reserve(
            CommitClass::CriticalFinality,
            CommitFootprint::new(u64::MAX, 1),
        ),
        Err(CommitBudgetError::ArithmeticOverflow)
    );
    assert_eq!(budget.usage(), before);
}
