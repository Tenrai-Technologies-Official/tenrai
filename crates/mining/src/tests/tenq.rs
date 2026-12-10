use super::*;
use crate::{MiningTemplate, TemplateResponse, nonce};
use std::{sync::Arc, time::Instant};
use tenrai_primitives::params::consensus::WORK_TRANSACTIONS;
use tenrai_traidag::{
    ParentSet, RewardLock, WorkBody, consensus_profile::canonical::execution_rules,
};

fn template() -> MiningTemplate {
    template_at(1)
}

fn template_at(registration_height: u64) -> MiningTemplate {
    let chain_id = Hash384([9; 48]);
    let lock = RewardLock::key_mldsa65([4; 40]).unwrap();
    let rules = execution_rules(
        Network::Development,
        chain_id,
        Hash384([1; 48]),
        WORK_TRANSACTIONS,
    )
    .unwrap();
    let body = WorkBody::new(
        ParentSet::new(Vec::new()).unwrap(),
        Vec::new(),
        rules.work_body(),
    )
    .unwrap();
    MiningTemplate::from_response(
        TemplateResponse {
            job_id: Hash384([2; 48]).to_hex(),
            chain_id: chain_id.to_hex(),
            pow_algorithm_id: tenrai_traidag::TENQ_ALGORITHM_ID,
            spec_revision: tenrai_traidag::TENQ_SPEC_REVISION,
            work_ref: Hash384([3; 48]).to_hex(),
            target: hex::encode([u8::MAX; 32]),
            registration_height,
            registration_window_end: registration_height + 4,
            parents_root: body.parents_root().to_hex(),
            payload_root: body.payload_root().to_hex(),
            payload_length: u32::try_from(body.encode().len()).unwrap(),
            payload_mass: rules.work_mass().payload_mass(&body).unwrap(),
            reward_lock: hex::encode(lock.as_bytes()),
            body_hex: hex::encode(body.encode()),
        },
        lock,
        chain_id,
        Network::Development,
        [7; 32],
    )
    .unwrap()
}

#[test]
fn light_and_full_tenq_agree_for_a_candidate() {
    let template = template();
    let header = template.candidate_header([8; 32]);
    let mut light =
        TenQContext::new(Network::Development, header.chain_id(), TenQMode::Light).unwrap();
    let mut full =
        TenQContext::new(Network::Development, header.chain_id(), TenQMode::Full).unwrap();
    assert_eq!(
        light.value(&template, &header).unwrap(),
        full.value(&template, &header).unwrap()
    );
    assert!(light.meets_target(&template, &header).unwrap());
}

#[test]
fn preimage_evaluation_matches_the_template_path() {
    let template = template();
    let mut context = TenQContext::new(
        Network::Development,
        template.header().chain_id(),
        TenQMode::Full,
    )
    .unwrap()
    .with_build_threads(4);
    context.prepare_template(&template).unwrap();
    let header = template.candidate_header(nonce::compose(&[0xab, 0xcd], 3, 99));
    let preimage = header.pow_preimage();
    assert_eq!(
        context.evaluate(&preimage).unwrap(),
        context.value_prepared(&template, &header).unwrap()
    );
    assert_eq!(
        preimage[NONCE_OFFSET..NONCE_OFFSET + 8],
        99_u64.to_le_bytes(),
        "the counter sits where the GPU kernels write it"
    );
}

#[test]
fn preimage_evaluation_refuses_another_chain_and_an_unprepared_epoch() {
    let template = template();
    let mut context = TenQContext::new(
        Network::Development,
        template.header().chain_id(),
        TenQMode::Full,
    )
    .unwrap();
    let mut preimage = template.candidate_header([0; 32]).pow_preimage();
    assert!(matches!(
        context.evaluate(&preimage),
        Err(TenQContextError::Setup)
    ));
    context.prepare_height(1).unwrap();
    preimage[tenq::tenq::OFF_CHAIN] ^= 1;
    assert!(matches!(
        context.evaluate(&preimage),
        Err(TenQContextError::ChainId)
    ));
}

#[test]
fn gpu_inputs_describe_the_prepared_dataset() {
    let mut context =
        TenQContext::new(Network::Development, Hash384([9; 48]), TenQMode::Full).unwrap();
    assert!(context.dataset().is_none());
    context.prepare_height(1).unwrap();
    let dataset = context.dataset().unwrap();
    assert_eq!(context.epoch(), Some(0));
    assert_eq!(
        Some(dataset.len()),
        engine::dataset_words(context.profile_id())
    );
    assert_eq!(
        Some(context.cache().len()),
        engine::cache_words(context.profile_id())
    );
}

#[test]
fn epoch_transition_releases_the_old_dataset_before_rebuilding() {
    let mut context =
        TenQContext::new(Network::Development, Hash384([9; 48]), TenQMode::Full).unwrap();
    context.prepare_height(1).unwrap();

    let previous = Arc::clone(context.dataset().unwrap());
    assert_eq!(Arc::strong_count(&previous), 2);

    context
        .prepare_with_dataset(1, |profile, cache, seed, threads| {
            assert_eq!(Arc::strong_count(&previous), 1);
            crate::dataset::build(profile, cache, seed, threads, 1)
        })
        .unwrap();

    assert_eq!(context.epoch(), Some(1));
    assert_eq!(Arc::strong_count(&previous), 1);
    assert!(!Arc::ptr_eq(context.dataset().unwrap(), &previous));
}

#[test]
fn the_next_epoch_is_built_ahead_and_taken_over_without_a_second_build() {
    let starts = engine::EPOCH_HEIGHTS + 1;
    let mut context = TenQContext::new(Network::Development, Hash384([9; 48]), TenQMode::Full)
        .unwrap()
        .with_prefetch(true)
        .with_free_memory(|| None);
    context
        .prepare_height(starts - TENQ_PREFETCH_HEIGHTS)
        .unwrap();
    assert_eq!(context.epoch(), Some(0));
    let previous = Arc::clone(context.dataset().unwrap());
    assert!(
        context
            .ahead
            .as_ref()
            .unwrap()
            .ready_for_test(1)
            .unwrap()
            .dataset
            .is_some()
    );

    context
        .prepare_with_dataset(1, |_, _, _, _| panic!("epoch 1 was built a second time"))
        .unwrap();
    assert_eq!(context.epoch(), Some(1));
    assert_eq!(Arc::strong_count(&previous), 1);
    assert!(!context.ahead.as_ref().unwrap().has(1));

    let mut fresh =
        TenQContext::new(Network::Development, Hash384([9; 48]), TenQMode::Full).unwrap();
    fresh.prepare_height(starts).unwrap();
    assert_eq!(context.epoch_seed(), fresh.epoch_seed());
    assert_eq!(context.cache(), fresh.cache());
    assert_eq!(context.dataset(), fresh.dataset());
}

#[test]
fn nothing_is_built_ahead_before_the_window_or_when_switched_off() {
    let starts = engine::EPOCH_HEIGHTS + 1;
    let mut early = TenQContext::new(Network::Development, Hash384([9; 48]), TenQMode::Full)
        .unwrap()
        .with_prefetch(true);
    early
        .prepare_height(starts - TENQ_PREFETCH_HEIGHTS - 1)
        .unwrap();
    assert!(!early.ahead.as_ref().unwrap().has(1));

    let mut off = TenQContext::new(Network::Development, Hash384([9; 48]), TenQMode::Full).unwrap();
    off.prepare_height(starts - 1).unwrap();
    assert!(off.ahead.is_none());
}

fn light_value(template: &MiningTemplate, header: &WorkHeader) -> [u8; 32] {
    TenQContext::new(Network::Development, header.chain_id(), TenQMode::Light)
        .unwrap()
        .value(template, header)
        .unwrap()
}

/// Calls `prepare_height` as new templates would until the dataset is back.
fn wait_for_dataset(context: &mut TenQContext, height: u64) {
    let deadline = Instant::now() + std::time::Duration::from_secs(60);
    while context.dataset().is_none() {
        assert!(Instant::now() < deadline, "the dataset was not built again");
        std::thread::sleep(std::time::Duration::from_millis(20));
        context.prepare_height(height).unwrap();
    }
}

#[test]
fn a_dataset_that_cannot_be_allocated_leaves_full_mode_hashing_light() {
    let template = template();
    let header = template.candidate_header([5; 32]);
    let mut context =
        TenQContext::new(Network::Development, header.chain_id(), TenQMode::Full).unwrap();
    context.prepare_with_dataset(0, |_, _, _, _| None).unwrap();
    assert_eq!(context.epoch(), Some(0));
    assert!(context.dataset().is_none());
    assert_eq!(
        context.value_prepared(&template, &header).unwrap(),
        light_value(&template, &header)
    );
}

#[test]
fn without_room_full_mode_runs_light_and_builds_the_dataset_once_there_is() {
    let template = template();
    let header = template.candidate_header([6; 32]);
    let mut context = TenQContext::new(Network::Development, header.chain_id(), TenQMode::Full)
        .unwrap()
        .with_free_memory(|| Some(0));
    context.prepare_template(&template).unwrap();
    assert_eq!(context.epoch(), Some(0));
    assert!(context.dataset().is_none());
    assert_eq!(
        context.value_prepared(&template, &header).unwrap(),
        light_value(&template, &header)
    );

    context.prepare_template(&template).unwrap();
    assert!(
        context.dataset().is_none(),
        "no second try within the retry interval"
    );

    context.free = || None;
    context.retry_at = None;
    wait_for_dataset(&mut context, template.registration_height());
    let mut fresh =
        TenQContext::new(Network::Development, header.chain_id(), TenQMode::Full).unwrap();
    fresh.prepare_template(&template).unwrap();
    assert_eq!(context.dataset(), fresh.dataset());
    assert_eq!(
        context.value_prepared(&template, &header).unwrap(),
        light_value(&template, &header)
    );
}

#[test]
fn without_room_for_two_only_the_cache_is_built_ahead_and_the_dataset_follows_the_old_one() {
    let starts = engine::EPOCH_HEIGHTS + 1;
    let mut context = TenQContext::new(Network::Development, Hash384([9; 48]), TenQMode::Full)
        .unwrap()
        .with_prefetch(true)
        .with_free_memory(|| Some(64 << 20));
    context
        .prepare_height(starts - TENQ_PREFETCH_HEIGHTS)
        .unwrap();
    let previous = Arc::downgrade(context.dataset().unwrap());
    let prefetched = context.ahead.as_ref().unwrap().ready_for_test(1).unwrap();
    assert!(prefetched.dataset.is_none());

    context
        .prepare_with_dataset(1, |_, _, _, _| panic!("the epoch switch built a dataset"))
        .unwrap();
    assert!(previous.upgrade().is_none());
    assert_eq!(context.epoch(), Some(1));
    assert!(context.dataset().is_none());
    assert!(Arc::ptr_eq(context.cache(), &prefetched.cache));
    assert_eq!(context.epoch_seed(), &prefetched.seed);
    let template = template_at(starts);
    let header = template.candidate_header([5; 32]);
    let light = context.value_prepared(&template, &header).unwrap();
    assert_eq!(light, light_value(&template, &header));

    context.free = || None;
    context.prepare_template(&template).unwrap();
    wait_for_dataset(&mut context, starts);
    assert!(Arc::ptr_eq(context.cache(), &prefetched.cache));
    assert_eq!(context.value_prepared(&template, &header).unwrap(), light);

    let mut fresh =
        TenQContext::new(Network::Development, Hash384([9; 48]), TenQMode::Full).unwrap();
    fresh.prepare_template(&template).unwrap();
    assert_eq!(context.dataset(), fresh.dataset());
}

#[test]
fn only_real_addresses_pass_the_address_parser() {
    let valid = "dtrai1qyq3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygs45vp8k";
    assert_eq!(crate::parse_address(valid).unwrap(), valid);
    let mut broken = valid.to_owned();
    broken.replace_range(20..21, "q");
    for bad in [broken.as_str(), "trai:abc", "dtrai1", "", "DTRAI1QYQ3"] {
        assert!(crate::parse_address(bad).is_err(), "{bad}");
    }
    assert!(
        crate::parse_address(&broken)
            .unwrap_err()
            .contains("checksum")
    );
    let native = tenrai_primitives::Address::new(tenrai_primitives::SpendLock::native_v1([7; 40]))
        .to_text(tenrai_primitives::AddressNetwork::Development);
    assert!(
        crate::parse_address(&native)
            .unwrap_err()
            .contains("direct or threshold")
    );
}

#[test]
fn verification_words_match_the_v1_vectors() {
    assert_eq!(
        crate::verification_words(
            "dtrai1qyqh6sszds5zmd86z6sgmtklh3drys0dwcrarwmdsn7vyj9rt7stm4p0rdxrx90kyqdq73ej42"
        )
        .as_deref(),
        Some("builder meerkat diving alder gateway fiesta")
    );
    assert_eq!(crate::verification_words("dtrai1unknown"), None);
}

#[test]
fn registration_height_zero_has_no_epoch() {
    assert!(epoch_for_height(0).is_err());
    assert_eq!(epoch_for_height(1).unwrap(), 0);
}
