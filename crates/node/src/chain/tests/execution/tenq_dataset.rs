use super::*;
use crate::chain::engine::EngineLock;
use crate::chain::engine::tests::{directory, engine};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

#[test]
fn the_current_epoch_is_always_selected() {
    let path = directory("tenq-dataset-plan");
    let engine = engine(&path);
    let settings = TenQDatasetSettings {
        build_threads: 1,
        prefetch_heights: 0,
    };
    let keys = planned_keys(&engine, settings).unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys.iter().next().unwrap().epoch(), 0);
    drop(engine);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn settings_reject_an_unbounded_prefetch() {
    assert!(matches!(
        TenQDatasetSettings {
            build_threads: 1,
            prefetch_heights: TENQ_EPOCH_HEIGHTS + 1,
        }
        .validate(),
        Err(TenQDatasetServiceError::PrefetchRange)
    ));
}

#[test]
fn settings_cap_dataset_workers() {
    assert!(matches!(
        TenQDatasetSettings {
            build_threads: MAX_DATASET_BUILD_THREADS + 1,
            prefetch_heights: 0,
        }
        .validate(),
        Err(TenQDatasetServiceError::WorkerRange)
    ));
}

#[test]
fn an_early_build_takes_a_quarter_of_the_threads_until_half_the_window_is_left() {
    let settings = TenQDatasetSettings {
        build_threads: 8,
        prefetch_heights: 1_024,
    };
    assert_eq!(build_threads(settings, true, 1_024), 2);
    assert_eq!(build_threads(settings, true, 513), 2);
    assert_eq!(build_threads(settings, true, 512), 8);
    assert_eq!(build_threads(settings, false, 1_024), 8);
    let single = TenQDatasetSettings {
        build_threads: 1,
        prefetch_heights: 1_024,
    };
    assert_eq!(build_threads(single, true, 1_024), 1);
}

#[tokio::test]
async fn without_room_work_is_checked_light_until_the_dataset_fits() {
    let path = directory("tenq-dataset-room");
    let shared = Arc::new(EngineLock::new(engine(&path)));
    let settings = TenQDatasetSettings {
        build_threads: 1,
        prefetch_heights: 0,
    };
    let current = current_key(&shared);
    let unused =
        TenQCacheKey::for_epoch(current.chain_id(), current.profile(), current.epoch() + 1);
    let mut short = Short::from([(unused, false), (unused, true)]);

    refresh(&shared, None, settings, || Some(0), &mut short)
        .await
        .unwrap();
    {
        let engine = shared.read().unwrap();
        assert_eq!(missing_datasets(&engine, settings).unwrap().len(), 1);
        assert_eq!(engine.pool().verifier(), TenQVerifier::Auto);
        assert_eq!(
            short,
            Short::from([(current, false)]),
            "obsolete warnings must leave even while the current dataset has no room"
        );
    }

    refresh(&shared, None, settings, || Some(0), &mut short)
        .await
        .unwrap();
    assert_eq!(short, Short::from([(current, false)]));

    refresh(&shared, None, settings, || None, &mut short)
        .await
        .unwrap();
    let engine = shared.read().unwrap();
    assert!(missing_datasets(&engine, settings).unwrap().is_empty());
    assert_eq!(engine.pool().verifier(), TenQVerifier::Full);
    assert!(short.is_empty());
    drop(engine);
    drop(shared);
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test]
async fn a_next_epoch_without_room_waits_for_its_start_and_full_verification_stays() {
    let path = directory("tenq-dataset-ahead");
    let shared = Arc::new(EngineLock::new(engine(&path)));
    let settings = TenQDatasetSettings {
        build_threads: 1,
        prefetch_heights: TENQ_EPOCH_HEIGHTS,
    };
    let mut short = Short::new();

    refresh(&shared, None, settings, || Some(64 << 20), &mut short)
        .await
        .unwrap();
    let engine = shared.read().unwrap();
    let next = ahead_key(&engine, settings).unwrap().unwrap();
    assert_eq!(next.epoch(), 1);
    assert_eq!(
        missing_datasets(&engine, settings).unwrap(),
        BTreeSet::from([next])
    );
    assert_eq!(engine.pool().verifier(), TenQVerifier::Full);
    let cache = engine
        .pool()
        .epoch_cache(next)
        .expect("the next epoch's cache is made ahead");
    assert_eq!(cache.verifier(), TenQVerifier::Auto);
    assert_eq!(short, BTreeSet::from([(next, true)]));
    drop(engine);
    drop(shared);
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test]
async fn a_start_checks_work_from_light_caches_until_the_service_builds_the_datasets() {
    let path = directory("tenq-dataset-light-start");
    let shared = Arc::new(EngineLock::new(engine(&path)));
    let settings = TenQDatasetSettings {
        build_threads: 1,
        prefetch_heights: 0,
    };

    prepare_tenq_light_caches(Arc::clone(&shared), settings)
        .await
        .unwrap();
    {
        let engine = shared.read().unwrap();
        let required = required_keys(&engine, settings).unwrap();
        assert!(!required.is_empty());
        for key in &required {
            let cache = engine.pool().epoch_cache(*key).expect("a light cache");
            assert!(!cache.has_dataset());
            assert_eq!(cache.verifier(), TenQVerifier::Auto);
        }
        assert_eq!(engine.pool().verifier(), TenQVerifier::Auto);
    }

    refresh(&shared, None, settings, || None, &mut Short::new())
        .await
        .unwrap();
    let engine = shared.read().unwrap();
    assert!(
        required_keys(&engine, settings)
            .unwrap()
            .iter()
            .all(|key| engine.pool().has_epoch_dataset(*key))
    );
    assert_eq!(engine.pool().verifier(), TenQVerifier::Full);
    drop(engine);
    drop(shared);
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test]
async fn initial_preparation_attaches_the_current_epoch_dataset() {
    let path = directory("tenq-dataset-prepare");
    let shared = Arc::new(EngineLock::new(engine(&path)));
    let settings = TenQDatasetSettings {
        build_threads: 1,
        prefetch_heights: 0,
    };

    prepare_tenq_datasets(Arc::clone(&shared), settings)
        .await
        .unwrap();

    let engine = shared.read().unwrap();
    let key = planned_keys(&engine, settings)
        .unwrap()
        .into_iter()
        .next()
        .unwrap();
    assert!(engine.pool().has_epoch_dataset(key));
    assert!(
        required_keys(&engine, settings)
            .unwrap()
            .iter()
            .all(|key| engine.pool().has_epoch_dataset(*key))
    );
    assert_eq!(engine.pool().verifier(), TenQVerifier::Full);
    drop(engine);
    drop(shared);
    let _ = std::fs::remove_dir_all(path);
}

fn current_key(engine: &SharedCutEngine) -> TenQCacheKey {
    let settings = TenQDatasetSettings {
        build_threads: 1,
        prefetch_heights: 0,
    };
    let engine = engine.read().unwrap();
    planned_keys(&engine, settings)
        .unwrap()
        .into_iter()
        .next()
        .unwrap()
}

#[tokio::test]
async fn a_history_check_shares_the_live_dataset_of_its_epoch() {
    let (live_path, history_path) = (
        directory("tenq-dataset-live"),
        directory("tenq-dataset-history"),
    );
    let live = Arc::new(EngineLock::new(engine(&live_path)));
    let history = Arc::new(EngineLock::new(engine(&history_path)));
    let settings = TenQDatasetSettings {
        build_threads: 1,
        prefetch_heights: 0,
    };
    prepare_tenq_datasets(Arc::clone(&live), settings)
        .await
        .unwrap();

    // No memory is free, and the history engine still gets the dataset.
    let mut short = Short::new();
    refresh(&history, Some(&live), settings, || Some(0), &mut short)
        .await
        .unwrap();
    let key = current_key(&history);
    let shared = history
        .read()
        .unwrap()
        .pool()
        .epoch_cache(key)
        .unwrap()
        .dataset();
    let held = live
        .read()
        .unwrap()
        .pool()
        .epoch_cache(key)
        .unwrap()
        .dataset();
    assert!(Arc::ptr_eq(&shared.unwrap(), &held.unwrap()));
    assert_eq!(
        history.read().unwrap().pool().verifier(),
        TenQVerifier::Full
    );
    assert!(short.is_empty());
    drop((live, history));
    let _ = std::fs::remove_dir_all(live_path);
    let _ = std::fs::remove_dir_all(history_path);
}

#[tokio::test]
async fn a_dataset_beside_the_live_node_needs_room_for_the_live_one_too() {
    let path = directory("tenq-dataset-reserve");
    let shared = Arc::new(EngineLock::new(engine(&path)));
    let settings = TenQDatasetSettings {
        build_threads: 1,
        prefetch_heights: 0,
    };
    let key = current_key(&shared);
    let own_tables = key.profile().cache_bytes() + key.profile().dataset_bytes();
    let reserve = live_build_reserve(Some(&shared), settings).unwrap();
    assert_eq!(live_build_reserve(None, settings).unwrap(), 0);
    assert_eq!(reserve, own_tables + TENQ_SPARE_MEMORY_BYTES);
    // Room for the live build and its spare memory, but not this history build as well.
    static FREE: AtomicU64 = AtomicU64::new(0);
    FREE.store(reserve, Ordering::Relaxed);
    let free: FreeMemory = || Some(FREE.load(Ordering::Relaxed));

    let mut short = Short::new();
    let threads = settings.build_threads;
    let light = build(key, threads, false, false, reserve, free, &mut short)
        .await
        .unwrap()
        .unwrap();
    assert!(!light.has_dataset());
    assert_eq!(short, BTreeSet::from([(key, false)]));
    let alone = build(key, threads, false, false, 0, free, &mut short)
        .await
        .unwrap()
        .unwrap();
    assert!(alone.has_dataset());
    let old_live_budget = own_tables + key.profile().dataset_bytes() + TENQ_SPARE_MEMORY_BYTES;
    for available in [old_live_budget, own_tables + reserve - 1] {
        FREE.store(available, Ordering::Relaxed);
        let too_short = build(key, threads, false, true, reserve, free, &mut short)
            .await
            .unwrap();
        assert!(
            too_short.is_none(),
            "the live cache must stay in reserve alongside its dataset and spare memory"
        );
    }
    FREE.store(own_tables + reserve, Ordering::Relaxed);
    let beside = build(key, threads, false, false, reserve, free, &mut short)
        .await
        .unwrap()
        .unwrap();
    assert!(beside.has_dataset());
    drop(shared);
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test]
async fn building_a_dataset_reserves_its_fresh_light_cache_even_when_one_is_held() {
    let path = directory("tenq-dataset-fresh-cache-budget");
    let shared = Arc::new(EngineLock::new(engine(&path)));
    let settings = TenQDatasetSettings {
        build_threads: 1,
        prefetch_heights: 0,
    };
    let key = current_key(&shared);
    let dataset_bytes = key.profile().dataset_bytes();
    let needed = dataset_bytes + key.profile().cache_bytes();
    static FREE: AtomicU64 = AtomicU64::new(0);
    let free: FreeMemory = || Some(FREE.load(Ordering::Relaxed));
    let mut short = Short::new();
    let threads = settings.build_threads;

    for available in [dataset_bytes, needed - 1] {
        FREE.store(available, Ordering::Relaxed);
        let built = build(key, threads, false, true, 0, free, &mut short)
            .await
            .unwrap();
        assert!(
            built.is_none(),
            "a held cache does not pay for the fresh cache allocated by prepare"
        );
        assert_eq!(short, Short::from([(key, false)]));
    }

    FREE.store(needed, Ordering::Relaxed);
    let built = build(key, threads, false, true, 0, free, &mut short)
        .await
        .unwrap()
        .expect("the exact combined cache and dataset budget is sufficient");
    assert!(built.has_dataset());
    drop((built, shared));
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test]
async fn a_history_check_gives_its_dataset_back_while_the_live_node_misses_one() {
    let (live_path, history_path) = (
        directory("tenq-dataset-live-short"),
        directory("tenq-dataset-history-back"),
    );
    let live = Arc::new(EngineLock::new(engine(&live_path)));
    let history = Arc::new(EngineLock::new(engine(&history_path)));
    let settings = TenQDatasetSettings {
        build_threads: 1,
        prefetch_heights: 0,
    };
    let key = current_key(&history);
    let mut short = Short::new();
    refresh(&history, None, settings, || Some(u64::MAX), &mut short)
        .await
        .unwrap();
    assert!(history.read().unwrap().pool().has_epoch_dataset(key));

    // The live node has no dataset yet: the history check frees its own and goes light.
    refresh(
        &history,
        Some(&live),
        settings,
        || Some(u64::MAX),
        &mut short,
    )
    .await
    .unwrap();
    assert!(!history.read().unwrap().pool().has_epoch_dataset(key));
    assert!(history.read().unwrap().pool().epoch_cache(key).is_some());
    assert_eq!(
        history.read().unwrap().pool().verifier(),
        TenQVerifier::Auto
    );
    assert_eq!(short, BTreeSet::from([(key, false)]));

    // Once the live node holds it, the history check shares that one.
    prepare_tenq_datasets(Arc::clone(&live), settings)
        .await
        .unwrap();
    refresh(
        &history,
        Some(&live),
        settings,
        || Some(u64::MAX),
        &mut short,
    )
    .await
    .unwrap();
    let shared = history
        .read()
        .unwrap()
        .pool()
        .epoch_cache(key)
        .unwrap()
        .dataset();
    let held = live
        .read()
        .unwrap()
        .pool()
        .epoch_cache(key)
        .unwrap()
        .dataset();
    assert!(Arc::ptr_eq(&shared.unwrap(), &held.unwrap()));
    assert_eq!(
        history.read().unwrap().pool().verifier(),
        TenQVerifier::Full
    );
    assert!(short.is_empty());
    drop((live, history));
    let _ = std::fs::remove_dir_all(live_path);
    let _ = std::fs::remove_dir_all(history_path);
}
