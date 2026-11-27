use super::*;

fn source_state_root() -> Hash384 {
    Hash384([7; 48])
}

fn open_pool() -> StakeAccountingPool {
    StakeAccountingPool::open(3, source_state_root(), 120).unwrap()
}

#[test]
fn a_pool_round_trips_through_its_record() {
    let pool = open_pool()
        .credit(1_000)
        .unwrap()
        .freeze(500, 3)
        .unwrap()
        .advance(400, 2)
        .unwrap();
    let decoded = StakeAccountingPool::from_bytes(&pool.to_bytes()).unwrap();
    assert_eq!(decoded, pool);
    assert_eq!(decoded.interval(), 3);
    assert_eq!(decoded.source_state_root(), source_state_root());
    assert_eq!(decoded.source_height(), 120);
    assert_eq!(decoded.accrued_atoms(), 1_000);
    assert_eq!(decoded.distributed_atoms(), 400);
    assert_eq!(decoded.total_weight(), 500);
    assert_eq!(decoded.cursor(), 2);
    assert_eq!(decoded.position_count(), 3);
}

#[test]
fn income_only_accrues_while_the_interval_is_open() {
    let pool = open_pool().credit(10).unwrap().credit(5).unwrap();
    assert_eq!(pool.accrued_atoms(), 15);

    let frozen = pool.freeze(100, 1).unwrap();
    assert_eq!(
        frozen.credit(1),
        Err(StakePoolError::OpenPoolDistribution),
        "a frozen pool takes no further income"
    );
}

#[test]
fn a_pool_cannot_be_frozen_without_weight() {
    assert_eq!(
        open_pool().credit(10).unwrap().freeze(0, 1),
        Err(StakePoolError::FrozenWithoutWeight)
    );
    assert_eq!(
        open_pool().credit(10).unwrap().freeze(10, 0),
        Err(StakePoolError::FrozenWithoutPositions)
    );
}

#[test]
fn an_empty_snapshot_can_close_without_creating_a_claim() {
    let frozen = open_pool().credit(100).unwrap().freeze(0, 0).unwrap();
    assert!(frozen.is_settled());
    assert_eq!(frozen.advance(1, 0), Err(StakePoolError::EmptyPoolPayment));

    let closed = frozen.advance(0, 0).unwrap();
    assert_eq!(closed.outstanding_atoms(), 100);
}

#[test]
fn payouts_advance_the_cursor_and_never_exceed_the_pool() {
    let frozen = open_pool().credit(100).unwrap().freeze(10, 3).unwrap();
    let paid = frozen.advance(60, 2).unwrap();
    assert_eq!(paid.distributed_atoms(), 60);
    assert_eq!(paid.cursor(), 2);
    assert_eq!(paid.outstanding_atoms(), 40);
    assert!(!paid.is_settled());

    let settled = paid.advance(40, 1).unwrap();
    assert!(settled.is_settled());
    assert_eq!(
        settled.advance(1, 0),
        Err(StakePoolError::DistributedTooMuch),
        "a settled pool cannot pay again"
    );
}

#[test]
fn a_record_with_an_unknown_lifecycle_is_refused() {
    let mut bytes = open_pool().to_bytes();
    let last = bytes.len() - 1;
    bytes[last] = 9;
    assert_eq!(
        StakeAccountingPool::from_bytes(&bytes),
        Err(StakePoolError::UnknownLifecycle)
    );
}

#[test]
fn an_open_record_that_claims_a_distribution_is_refused() {
    let frozen = open_pool().credit(100).unwrap().freeze(10, 1).unwrap();
    let mut bytes = frozen.advance(5, 1).unwrap().to_bytes();
    let last = bytes.len() - 1;
    bytes[last] = 0;
    assert_eq!(
        StakeAccountingPool::from_bytes(&bytes),
        Err(StakePoolError::OpenPoolDistribution)
    );
}
