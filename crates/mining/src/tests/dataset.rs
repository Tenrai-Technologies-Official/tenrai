use super::*;

#[test]
fn a_parallel_build_matches_the_reference_dataset() {
    let profile = engine::PROFILE_TEST;
    let chain = [0x21; 48];
    let seed = engine::epoch_seed(profile, &chain, 3).unwrap();
    let cache = engine::make_cache(profile, &chain, 3).unwrap();
    let reference = engine::make_dataset(profile, &cache, &seed).unwrap();
    for threads in [1, 3, 8] {
        assert_eq!(
            build(profile, &cache, &seed, threads, 3).unwrap(),
            reference
        );
    }
}

#[test]
fn a_cache_of_the_wrong_size_is_refused() {
    let seed = [0; 64];
    assert!(build(engine::PROFILE_TEST, &[0; 32], &seed, 4, 0).is_none());
}

#[test]
fn dataset_spawn_failures_finish_inline_without_changing_the_value() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let ran = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let rejected = spawn_dataset_worker(scope, || ran.store(true, Ordering::Relaxed), true);
        assert!(
            rejected.is_err(),
            "fault injection must reject the OS spawn"
        );
    });
    assert!(!ran.load(Ordering::Relaxed));

    let profile = engine::PROFILE_TEST;
    let chain = [0x21; 48];
    let seed = engine::epoch_seed(profile, &chain, 3).unwrap();
    let cache = engine::make_cache(profile, &chain, 3).unwrap();
    let reference = engine::make_dataset(profile, &cache, &seed).unwrap();
    for failed in [&[0, 1, 2][..], &[1][..]] {
        let dataset = build_inner(profile, &cache, &seed, 3, 3, failed).unwrap();
        assert_eq!(dataset, reference);
    }
}

#[test]
fn oversized_worker_requests_stay_bounded_when_spawning_fails() {
    let profile = engine::PROFILE_TEST;
    let chain = [0x21; 48];
    let seed = engine::epoch_seed(profile, &chain, 3).unwrap();
    let cache = engine::make_cache(profile, &chain, 3).unwrap();
    let reference = engine::make_dataset(profile, &cache, &seed).unwrap();
    let failed: [usize; MAX_DATASET_BUILD_THREADS] = std::array::from_fn(|slot| slot);
    let dataset = build_inner(profile, &cache, &seed, usize::MAX, 3, &failed).unwrap();
    assert_eq!(dataset, reference);
}
