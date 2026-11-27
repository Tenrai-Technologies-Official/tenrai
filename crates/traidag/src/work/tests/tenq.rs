use super::fixtures::*;
use super::*;
use crate::{RewardLock, TENQ_ALGORITHM_ID, TENQ_SPEC_REVISION, WORK_HEADER_VERSION};

#[test]
fn release_constants_are_exact() {
    assert_eq!(WORK_HEADER_VERSION, 1);
    assert_eq!(TENQ_ALGORITHM_ID, 0x03);
    assert_eq!(TENQ_ALGORITHM_ID, engine::ALGORITHM_ID);
    assert_eq!(TENQ_SPEC_REVISION, 9);
    assert_eq!(TENQ_SPEC_REVISION, engine::SPEC_REVISION);
    assert_eq!(TenQProfile::Test.id(), 0x5445_4E01);
    assert_eq!(TenQProfile::Bench.id(), 0x5445_4E02);
    assert_eq!(TenQProfile::Production2GiB.id(), 0x5445_4E10);
    assert_eq!(TenQProfile::Test.id(), engine::PROFILE_TEST);
    assert_eq!(TenQProfile::Bench.id(), engine::PROFILE_BENCH);
    assert_eq!(TenQProfile::Production2GiB.id(), engine::PROFILE_PROD2G);
    assert_eq!(TenQProfile::try_from(0), Err(TenQError::UnsupportedProfile));
}

#[test]
fn every_header_commitment_changes_the_test_work_value() {
    let original = header_parts();
    let original_header = header_from(&original);
    let original_anchor = TenQAnchor::new(
        original.chain_id,
        original.work_ref,
        0,
        TenQProfile::Test,
        target([u8::MAX; TENQ_WORK_VALUE_BYTES]),
    )
    .unwrap();
    let cache = TenQCache::prepare(original_anchor).unwrap();
    let value = cache.evaluate(&original_header, original_anchor).unwrap();

    let mut changed = original.clone();
    changed.chain_id = Hash384([10; 48]);
    let changed_anchor = TenQAnchor::new(
        changed.chain_id,
        changed.work_ref,
        0,
        TenQProfile::Test,
        target([u8::MAX; TENQ_WORK_VALUE_BYTES]),
    )
    .unwrap();
    let changed_cache = TenQCache::prepare(changed_anchor).unwrap();
    assert_ne!(
        changed_cache
            .evaluate(&header_from(&changed), changed_anchor)
            .unwrap(),
        value
    );

    let mut changed = original.clone();
    changed.work_ref = Hash384([11; 48]);
    let changed_anchor = TenQAnchor::new(
        changed.chain_id,
        changed.work_ref,
        0,
        TenQProfile::Test,
        target([u8::MAX; TENQ_WORK_VALUE_BYTES]),
    )
    .unwrap();
    assert_ne!(
        cache
            .evaluate(&header_from(&changed), changed_anchor)
            .unwrap(),
        value
    );

    let mut changed = original.clone();
    changed.parents_root = Hash384([12; 48]);
    assert_ne!(
        cache
            .evaluate(&header_from(&changed), original_anchor)
            .unwrap(),
        value
    );

    let mut changed = original.clone();
    changed.payload_root = Hash384([13; 48]);
    assert_ne!(
        cache
            .evaluate(&header_from(&changed), original_anchor)
            .unwrap(),
        value
    );

    let mut changed = original.clone();
    changed.payload_length += 1;
    assert_ne!(
        cache
            .evaluate(&header_from(&changed), original_anchor)
            .unwrap(),
        value
    );

    let mut changed = original.clone();
    changed.payload_mass += 1;
    assert_ne!(
        cache
            .evaluate(&header_from(&changed), original_anchor)
            .unwrap(),
        value
    );

    let mut changed = original.clone();
    changed.reward_lock = RewardLock::key_mldsa65([14; 40]).unwrap();
    assert_ne!(
        cache
            .evaluate(&header_from(&changed), original_anchor)
            .unwrap(),
        value
    );

    let mut changed = original.clone();
    changed.nonce = [15; 32];
    assert_ne!(
        cache
            .evaluate(&header_from(&changed), original_anchor)
            .unwrap(),
        value
    );

    let mut changed = original;
    changed.extranonce = [16; 32];
    assert_ne!(
        cache
            .evaluate(&header_from(&changed), original_anchor)
            .unwrap(),
        value
    );

    let mut changed_version = original_header.pow_preimage();
    changed_version[engine::OFF_CHAIN + 48] ^= 1;
    assert_ne!(
        engine::evaluate_light(
            TenQProfile::Test.id(),
            &changed_version,
            &cache.epoch_seed,
            &cache.words,
        )
        .unwrap(),
        value
    );

    let mut changed_algorithm = original_header.pow_preimage();
    changed_algorithm[engine::OFF_ALGO] ^= 1;
    assert!(
        engine::evaluate_light(
            TenQProfile::Test.id(),
            &changed_algorithm,
            &cache.epoch_seed,
            &cache.words,
        )
        .is_none()
    );
}

#[test]
fn cache_is_bound_to_chain_and_epoch() {
    let cache = TenQCache::prepare(anchor(
        0,
        Hash384([2; 48]),
        [u8::MAX; TENQ_WORK_VALUE_BYTES],
    ))
    .unwrap();
    assert_eq!(cache.key().chain_id(), Hash384([1; 48]));
    assert_eq!(cache.key().epoch(), 0);
    assert_eq!(
        cache.evaluate(
            &header(),
            anchor(
                TENQ_EPOCH_HEIGHTS,
                Hash384([2; 48]),
                [u8::MAX; TENQ_WORK_VALUE_BYTES],
            ),
        ),
        Err(TenQError::CacheContextMismatch)
    );
    assert_eq!(
        cache.evaluate(
            &header(),
            anchor(0, Hash384([3; 48]), [u8::MAX; TENQ_WORK_VALUE_BYTES]),
        ),
        Err(TenQError::WorkReferenceMismatch)
    );
}

#[test]
fn light_verification_returns_value_and_accepts_equal_target() {
    let unlimited = anchor(0, Hash384([2; 48]), [u8::MAX; TENQ_WORK_VALUE_BYTES]);
    let cache = TenQCache::prepare(unlimited).unwrap();
    let value = cache.evaluate(&header(), unlimited).unwrap();
    let equal_target = anchor(0, Hash384([2; 48]), value);
    assert_eq!(cache.verify(&header(), equal_target), Ok(value));

    assert_ne!(value, [0; TENQ_WORK_VALUE_BYTES]);
    let mut minimum_target = [0; TENQ_WORK_VALUE_BYTES];
    minimum_target[TENQ_WORK_VALUE_BYTES - 1] = 1;
    assert_eq!(
        cache.verify(&header(), anchor(0, Hash384([2; 48]), minimum_target),),
        Err(TenQError::TargetNotMet)
    );
}
