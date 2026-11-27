use super::*;
use std::thread;

const CHAIN: [u8; 48] = [0x5a; 48];

#[test]
fn four_threads_build_the_dataset_tenq_builds_alone() {
    let tables = Tables::shared(engine::PROFILE_TEST, CHAIN, 1).unwrap();
    let again = Tables::shared(engine::PROFILE_TEST, CHAIN, 1).unwrap();
    assert!(Arc::ptr_eq(&tables, &again), "one set of tables per epoch");
    assert!(tables.dataset().is_none());

    thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| while tables.build_part().unwrap() {});
        }
    });
    assert_eq!(tables.progress(), 1.0);
    assert!(!tables.build_part().unwrap(), "nothing is left to claim");
    let alone = engine::make_dataset(engine::PROFILE_TEST, &tables.cache, &tables.seed).unwrap();
    assert_eq!(tables.dataset().unwrap().to_vec(), alone);
}

#[test]
fn tables_nobody_holds_are_released() {
    let tables = Tables::shared(engine::PROFILE_TEST, CHAIN, 2).unwrap();
    let watch = Arc::downgrade(&tables);
    drop(tables);
    assert!(
        watch.upgrade().is_none(),
        "the registry keeps no epoch alive"
    );
}

#[test]
fn exhausted_part_claims_leave_the_counter_bounded() {
    let tables = Tables::shared(engine::PROFILE_TEST, CHAIN, 3).unwrap();
    while tables.build_part().unwrap() {}
    let dataset = tables.dataset.get().unwrap();
    assert_eq!(dataset.next.load(Ordering::Relaxed), dataset.parts);
    for _ in 0..64 {
        assert!(!tables.build_part().unwrap());
    }
    assert_eq!(dataset.next.load(Ordering::Relaxed), dataset.parts);
    assert_eq!(tables.progress(), 1.0);
    assert!(tables.dataset().is_some());
}

#[test]
fn a_part_counter_at_the_integer_limit_never_wraps() {
    let tables = Tables::shared(engine::PROFILE_TEST, CHAIN, 4).unwrap();
    let dataset = tables.allocated().unwrap();
    dataset.next.store(usize::MAX, Ordering::Relaxed);
    assert!(!tables.build_part().unwrap());
    assert_eq!(dataset.next.load(Ordering::Relaxed), usize::MAX);
    assert!(tables.dataset().is_none());
}
