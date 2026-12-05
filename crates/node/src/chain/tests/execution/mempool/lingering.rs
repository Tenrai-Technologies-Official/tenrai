use super::expiry::admit_arrived;
use super::*;

#[test]
fn lingering_transactions_come_oldest_first_and_each_round_moves_on() {
    let mut pool = Mempool::new(4_096, 32 * 1024 * 1024, 32 * 1024 * 1024, fit());
    let now = Instant::now();
    let arrived = |seconds: u64| Arrival {
        at: now.checked_sub(Duration::from_secs(seconds)).unwrap(),
        submitted_here: seconds.is_multiple_of(2),
    };
    let oldest = admit_arrived(&mut pool, 1, 1, arrived(40));
    let older = admit_arrived(&mut pool, 2, 1, arrived(31));
    let old = admit_arrived(&mut pool, 3, 1, arrived(20));
    let young = admit_arrived(&mut pool, 4, 1, arrived(1));
    let held = Duration::from_secs(10);

    let all = pool.lingering_transaction_ids(held, 8, 0);
    assert_eq!(all, [oldest, older, old], "relayed and local ones alike");
    assert!(
        !all.contains(&young),
        "a young transaction is not reminded of"
    );
    assert_eq!(pool.lingering_transaction_ids(held, 2, 0), [oldest, older]);
    assert_eq!(pool.lingering_transaction_ids(held, 2, 1), [old, oldest]);
}

#[test]
fn an_empty_pool_has_nothing_to_remind_of() {
    let pool = Mempool::new(16, 1024 * 1024, 1024 * 1024, fit());
    assert!(
        pool.lingering_transaction_ids(Duration::ZERO, 8, 3)
            .is_empty()
    );
}
