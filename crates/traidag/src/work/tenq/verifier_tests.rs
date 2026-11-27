use super::fixtures::*;
use super::*;
use tenrai_primitives::Hash384;

const MAX_TARGET: [u8; TENQ_WORK_VALUE_BYTES] = [0xff; TENQ_WORK_VALUE_BYTES];

fn prepared() -> TenQCache {
    TenQCache::prepare(anchor(0, Hash384([2; 48]), MAX_TARGET)).expect("a cache")
}

fn dataset_of(cache: &TenQCache) -> Vec<u32> {
    let words = cache.dataset_words().expect("dataset words");
    let mut dataset = vec![0_u32; words];
    let mut node = [0_u32; 32];
    for index in 0..words / 32 {
        cache.dataset_node(index as u32, &mut node);
        dataset[index * 32..index * 32 + 32].copy_from_slice(&node);
    }
    dataset
}

#[test]
fn a_fresh_cache_has_no_dataset_and_runs_light() {
    let cache = prepared();
    assert_eq!(cache.verifier(), TenQVerifier::Auto);
    assert!(!cache.has_dataset());
}

#[test]
fn evaluated_work_cache_is_shared_and_anchor_bound() {
    let work_anchor = anchor(0, Hash384([2; 48]), MAX_TARGET);
    let cache = TenQCache::prepare(work_anchor).expect("a cache");
    let value = cache.verify(&header(), work_anchor).expect("valid work");

    let mut strict = cache.clone();
    strict.set_verifier(TenQVerifier::Full);
    assert_eq!(
        strict.verify(&header(), work_anchor),
        Err(TenQError::DatasetMissing),
        "a cached light result must not bypass strict full-dataset policy"
    );

    let cloned = cache.clone();
    assert_eq!(cloned.verify(&header(), work_anchor), Ok(value));
    assert_eq!(
        cache.evaluated_work_evaluations(),
        1,
        "a cloned execution cache reuses a locally verified work result"
    );

    let stricter = anchor(0, Hash384([2; 48]), value);
    assert_eq!(cloned.verify(&header(), stricter), Ok(value));
    assert_eq!(
        cache.evaluated_work_evaluations(),
        2,
        "the target is part of the cached anchor context"
    );

    let mut minimum_target = [0; TENQ_WORK_VALUE_BYTES];
    minimum_target[TENQ_WORK_VALUE_BYTES - 1] = 1;
    let too_strict = anchor(0, Hash384([2; 48]), minimum_target);
    assert_eq!(
        cloned.verify(&header(), too_strict),
        Err(TenQError::TargetNotMet),
        "a cached valid value must not satisfy a tighter target"
    );
    assert_eq!(cache.evaluated_work_evaluations(), 3);
    assert_eq!(
        cloned.verify(&header(), too_strict),
        Err(TenQError::TargetNotMet)
    );
    assert_eq!(cache.evaluated_work_evaluations(), 3);
}

#[test]
fn parallel_dataset_build_attaches_to_an_equivalent_epoch_cache() {
    let cache = prepared();
    let dataset = cache
        .build_dataset_parallel(2)
        .expect("test dataset builds");
    let mut equivalent = TenQCache::prepare_for_epoch(
        cache.key().chain_id(),
        cache.key().profile(),
        cache.key().epoch(),
    )
    .expect("equivalent epoch cache");

    equivalent
        .attach_shared(dataset)
        .expect("the deterministic dataset belongs to its epoch");
    equivalent.set_verifier(TenQVerifier::Full);
    assert!(
        equivalent
            .evaluate(&header(), anchor(0, Hash384([2; 48]), MAX_TARGET))
            .is_ok()
    );
}

#[test]
fn parallel_dataset_build_requires_a_worker() {
    assert_eq!(
        prepared().build_dataset_parallel(0),
        Err(TenQError::DatasetBuildThreads)
    );
}

#[test]
fn parallel_dataset_build_caps_worker_count() {
    assert_eq!(
        prepared().build_dataset_parallel(MAX_DATASET_BUILD_THREADS + 1),
        Err(TenQError::DatasetBuildThreads)
    );
}

#[test]
fn both_verifiers_produce_the_same_value() {
    let anchor = anchor(0, Hash384([2; 48]), MAX_TARGET);

    let mut light = prepared();
    light.set_verifier(TenQVerifier::Light);
    let from_light = light.evaluate(&header(), anchor).expect("the light path");

    let mut full = prepared();
    let dataset = dataset_of(&full);
    full.attach_dataset(dataset).expect("its own dataset");
    full.set_verifier(TenQVerifier::Full);
    let from_full = full.evaluate(&header(), anchor).expect("the full path");

    assert_eq!(
        from_light, from_full,
        "the verifier mode must not change the work value"
    );
}

#[test]
fn auto_switches_to_the_dataset_once_it_is_attached() {
    let anchor = anchor(0, Hash384([2; 48]), MAX_TARGET);
    let mut cache = prepared();
    let before = cache.evaluate(&header(), anchor).expect("light first");

    let dataset = dataset_of(&cache);
    cache.attach_dataset(dataset).expect("its dataset");
    assert!(cache.has_dataset());
    assert_eq!(
        before,
        cache.evaluate(&header(), anchor).expect("full now"),
        "switching path must not move the value"
    );
}

#[test]
fn light_ignores_a_dataset_that_is_present() {
    let anchor = anchor(0, Hash384([2; 48]), MAX_TARGET);
    let mut cache = prepared();
    let dataset = dataset_of(&cache);
    cache.attach_dataset(dataset).expect("its dataset");
    cache.set_verifier(TenQVerifier::Light);
    assert!(cache.has_dataset());
    assert!(
        cache.evaluate(&header(), anchor).is_ok(),
        "a low-memory policy stays available even with a dataset loaded"
    );
}

#[test]
fn the_full_verifier_refuses_to_run_without_a_dataset() {
    let mut cache = prepared();
    cache.set_verifier(TenQVerifier::Full);
    assert_eq!(
        cache.evaluate(&header(), anchor(0, Hash384([2; 48]), MAX_TARGET)),
        Err(TenQError::DatasetMissing),
        "it must not quietly fall back"
    );
}

#[test]
fn a_dataset_of_the_wrong_length_is_refused() {
    let mut cache = prepared();
    let mut wrong = dataset_of(&cache);
    wrong.truncate(wrong.len() - 32);
    assert_eq!(cache.attach_dataset(wrong), Err(TenQError::DatasetMismatch));
}

#[test]
fn a_corrupted_dataset_is_refused() {
    let mut cache = prepared();
    let mut corrupt = dataset_of(&cache);
    for word in corrupt.iter_mut() {
        *word ^= 1;
    }
    assert_eq!(
        cache.attach_dataset(corrupt),
        Err(TenQError::DatasetMismatch),
        "the probes have to catch a dataset that is not this one"
    );
}

#[test]
fn a_dataset_from_another_epoch_is_refused() {
    let other = TenQCache::prepare(anchor(TENQ_EPOCH_HEIGHTS, Hash384([2; 48]), MAX_TARGET))
        .expect("a later epoch");
    let mut cache = prepared();
    assert_eq!(
        cache.attach_dataset(dataset_of(&other)),
        Err(TenQError::DatasetMismatch),
        "a dataset is bound to its epoch seed"
    );
}

#[test]
fn the_nonce_still_binds_on_the_full_path() {
    let anchor = anchor(0, Hash384([2; 48]), MAX_TARGET);
    let mut cache = prepared();
    let dataset = dataset_of(&cache);
    cache.attach_dataset(dataset).expect("its dataset");

    let base = cache.evaluate(&header(), anchor).expect("a value");
    let mut parts = header_parts();
    parts.nonce = [0x5a; 32];
    assert_ne!(
        base,
        cache
            .evaluate(&header_from(&parts), anchor)
            .expect("a second value"),
        "the full path must still bind the nonce"
    );
}

#[test]
fn the_evaluated_work_cache_drops_its_oldest_entry_first() {
    let cache = EvaluatedWorkCache::default();
    let key = |index: u32| {
        let mut work_target = MAX_TARGET;
        work_target[..4].copy_from_slice(&index.to_be_bytes());
        EvaluatedWorkKey::new(&header(), anchor(0, Hash384([2; 48]), work_target))
    };
    let last = EVALUATED_WORK_CACHE_ENTRIES as u32;
    for index in 0..=last {
        cache.insert(key(index), [1; TENQ_WORK_VALUE_BYTES]);
    }
    assert_eq!(cache.get(key(0)), None);
    assert!(cache.get(key(1)).is_some());
    assert!(cache.get(key(last)).is_some());
}

#[test]
fn target_misses_are_reused_without_bypassing_context_or_dataset_policy() {
    let mut minimum_target = [0; TENQ_WORK_VALUE_BYTES];
    minimum_target[TENQ_WORK_VALUE_BYTES - 1] = 1;
    let limited = anchor(0, Hash384([2; 48]), minimum_target);
    let cache = TenQCache::prepare(limited).expect("a cache");
    assert_eq!(
        cache.verify(&header(), limited),
        Err(TenQError::TargetNotMet)
    );
    assert_eq!(
        cache.clone().verify(&header(), limited),
        Err(TenQError::TargetNotMet)
    );
    assert_eq!(
        cache.evaluated_work_evaluations(),
        1,
        "the same invalid proof must not run TenQ again during admission"
    );

    let mut strict = cache.clone();
    strict.set_verifier(TenQVerifier::Full);
    assert_eq!(
        strict.verify(&header(), limited),
        Err(TenQError::DatasetMissing),
        "a cached target miss cannot bypass a full-dataset requirement"
    );
    assert_eq!(cache.evaluated_work_evaluations(), 1);

    let relaxed = anchor(0, Hash384([2; 48]), MAX_TARGET);
    assert!(cache.verify(&header(), relaxed).is_ok());
    assert_eq!(
        cache.evaluated_work_evaluations(),
        2,
        "a target change remains a separate anchor context"
    );
    assert_eq!(
        cache.verify(&header(), limited),
        Err(TenQError::TargetNotMet)
    );
    assert_eq!(cache.evaluated_work_evaluations(), 2);

    let mut foreign = header_parts();
    foreign.chain_id = Hash384([0x91; 48]);
    assert_eq!(
        cache.verify(&header_from(&foreign), limited),
        Err(TenQError::CacheContextMismatch)
    );
    assert_eq!(cache.evaluated_work_evaluations(), 2);
    let entries = cache.evaluated_work.entries.lock().unwrap();
    assert_eq!(entries.values.len(), 2, "context failures are never cached");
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

    let cache = prepared();
    let reference = dataset_of(&cache);
    let work_anchor = anchor(0, Hash384([2; 48]), MAX_TARGET);
    let expected = cache.evaluate(&header(), work_anchor).unwrap();
    for failed in [&[0, 1, 2][..], &[1][..]] {
        let dataset = cache.build_dataset_parallel_inner(3, failed).unwrap();
        assert_eq!(dataset.as_ref(), &reference);
        let mut full = cache.clone();
        full.attach_shared(dataset).unwrap();
        full.set_verifier(TenQVerifier::Full);
        assert_eq!(full.evaluate(&header(), work_anchor), Ok(expected));
    }
}
