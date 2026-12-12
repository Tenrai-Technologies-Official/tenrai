use super::*;
use crate::chain::engine::tests::{advance_with_receipt, directory, engine, mine_to};
use crate::genesis::manifest::GenesisManifest;
use tenrai_traidag::{ParentSet, RewardLock, TenQCacheKey, WorkRegistrationError};

const DEVELOPMENT_MANIFEST: &[u8] =
    include_bytes!("../../../../../../config/development.traidag.json");

fn profile() -> ConsensusProfile {
    (GenesisManifest::from_json(DEVELOPMENT_MANIFEST)
        .unwrap()
        .build()
        .unwrap()
        .0)
        .genesis()
}

fn work(marker: u8) -> (WorkHeader, WorkBody) {
    let profile = profile();
    let rules = profile.execution_rules();
    let body = WorkBody::new(
        ParentSet::new(Vec::new()).unwrap(),
        Vec::new(),
        rules.work_body(),
    )
    .unwrap();
    let header = WorkHeader::new(
        rules.chain_id(),
        Hash384([marker; 48]),
        body.parents_root(),
        body.payload_root(),
        u32::try_from(body.encode().len()).unwrap(),
        rules.work_mass().payload_mass(&body).unwrap(),
        RewardLock::key_mldsa65([7; 40]).unwrap(),
        [marker; 32],
        [marker.wrapping_add(1); 32],
    )
    .unwrap();
    (header, body)
}

/// The served index answers for a block exactly while the pool holds it.
fn assert_served_as_pooled(node: &crate::chain::engine::CutEngine, ids: &[Hash384]) {
    let served = node.served();
    for id in ids {
        assert_eq!(served.holds_work(id), node.pool().get(*id).is_some());
    }
    assert_eq!(served.len().0, node.pool().len());
}

#[test]
fn the_served_index_follows_the_pool_and_a_copy_for_a_cut_build_leaves_it_alone() {
    let path = directory("work-pool-served");
    let mut node = engine(&path);
    node.advance().unwrap();
    let ids = [41, 42, 43].map(|marker| mine_to(&mut node, 2, [marker; 40], 0));
    assert!(ids.iter().all(|id| node.served().holds_work(id)));
    assert_served_as_pooled(&node, &ids);

    let mut copy = node.pool().clone();
    copy.release([ids[0]]);
    copy.discard_unregistered(&[ids[1]]);
    drop(copy);
    assert!(
        ids.iter().all(|id| node.served().holds_work(id)),
        "a copy for a cut build changes nothing this node serves"
    );

    node.pool_mut().release([ids[0]]);
    node.pool_mut().discard_unregistered(&[ids[1]]);
    assert!(
        !node.served().holds_work(&ids[0]),
        "an executed block leaves"
    );
    assert_served_as_pooled(&node, &ids);
    let held = node
        .served()
        .work(&ids[2])
        .expect("the third block is held");
    assert_eq!(held.header.block_id(), ids[2]);

    drop(held);
    drop(node);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_new_pool_is_empty_and_bound_to_the_profile() {
    let profile = profile();
    let pool = WorkPool::new(profile.into()).unwrap();
    assert!(pool.is_empty());
    assert_eq!(
        pool.anchors().chain_id(),
        profile.execution_rules().chain_id()
    );
    assert!(pool.anchors().is_empty());
}

#[test]
fn work_without_a_known_anchor_is_refused() {
    let mut pool = WorkPool::new(profile().into()).unwrap();
    let (header, body) = work(3);
    let error = pool
        .admit_raw_at(1, header, body)
        .expect_err("no anchor is known");
    assert!(
        matches!(
            error,
            WorkPoolError::Anchor(tenrai_traidag::AnchorIndexError::UnknownWorkReference)
        ),
        "unexpected error: {error}"
    );
    assert!(pool.is_empty());
}

#[test]
fn a_full_pool_can_replace_retired_work_without_exceeding_its_limit() {
    let path = directory("work-pool-replacement-capacity");
    let mut node = engine(&path);
    node.advance().unwrap();

    let first = mine_to(&mut node, 2, [31; 40], 0);
    let second = mine_to(&mut node, 2, [32; 40], 0);
    let third = mine_to(&mut node, 2, [33; 40], 0);
    let replacement = {
        let pool = node.pool();
        pool.copy_verified(pool.get(third).unwrap())
    };
    node.pool_mut().release([third]);

    let retained_bytes = node.pool().encoded_bytes;
    node.pool_mut().limits = QueueLimits {
        max_entries: 2,
        max_encoded_bytes: retained_bytes,
    };

    assert!(matches!(
        node.pool()
            .can_hold_verified_batch(std::slice::from_ref(&replacement)),
        Err(WorkPoolError::Full)
    ));
    assert!(
        node.pool()
            .can_replace_verified_batch([first], std::slice::from_ref(&replacement))
            .is_ok()
    );

    node.pool_mut()
        .replace_verified_batch_prechecked([first], vec![replacement]);
    assert!(node.pool().get(first).is_none());
    assert!(node.pool().get(second).is_some());
    assert!(node.pool().get(third).is_some());
    assert_eq!(node.pool().len(), 2);
    assert!(node.pool().encoded_bytes <= node.pool().limits.max_encoded_bytes);

    drop(node);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn replacement_capacity_does_not_credit_unknown_or_overlapping_releases() {
    let path = directory("work-pool-replacement-rejections");
    let mut node = engine(&path);
    node.advance().unwrap();

    let first = mine_to(&mut node, 2, [34; 40], 0);
    let second = mine_to(&mut node, 2, [35; 40], 0);
    let third = mine_to(&mut node, 2, [36; 40], 0);
    let replacement = {
        let pool = node.pool();
        pool.copy_verified(pool.get(third).unwrap())
    };
    node.pool_mut().release([third]);
    let retained_bytes = node.pool().encoded_bytes;
    node.pool_mut().limits = QueueLimits {
        max_entries: 2,
        max_encoded_bytes: retained_bytes,
    };

    assert!(matches!(
        node.pool()
            .can_replace_verified_batch([Hash384([0x88; 48])], std::slice::from_ref(&replacement)),
        Err(WorkPoolError::MissingArtifact)
    ));
    assert!(matches!(
        node.pool()
            .can_replace_verified_batch([first, first], std::slice::from_ref(&replacement)),
        Err(WorkPoolError::Duplicate)
    ));
    let held = {
        let pool = node.pool();
        pool.copy_verified(pool.get(first).unwrap())
    };
    assert!(matches!(
        node.pool()
            .can_replace_verified_batch([first], std::slice::from_ref(&held)),
        Err(WorkPoolError::Duplicate)
    ));
    assert!(node.pool().get(second).is_some());

    drop(node);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn availability_verification_does_not_readmit_registered_work() {
    let path = directory("work-pool-availability-registration-duplicate");
    let mut node = engine(&path);
    node.advance().unwrap();

    let block_id = mine_to(&mut node, 2, [37; 40], 0);
    let (header, body, registration) = {
        let pool = node.pool();
        let work = pool.get(block_id).unwrap();
        (
            work.header.clone(),
            work.body.clone(),
            pool.registration_for(block_id, 2).unwrap(),
        )
    };
    node.pool_mut().mark_registered(&[registration]);

    assert!(matches!(
        node.pool_mut().verify_available_raw_at(2, header, body),
        Err(WorkPoolError::Duplicate)
    ));

    drop(node);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn availability_marking_does_not_leave_partial_flags() {
    let path = directory("work-pool-availability-mark-atomic");
    let mut node = engine(&path);
    node.advance().unwrap();

    let block_id = mine_to(&mut node, 2, [38; 40], 0);
    assert!(matches!(
        node.pool_mut()
            .mark_available([block_id, Hash384([0x89; 48])]),
        Err(WorkPoolError::MissingArtifact)
    ));
    assert!(
        node.pool()
            .pending_availability_work_by_id(block_id)
            .is_some()
    );

    drop(node);
    let _ = std::fs::remove_dir_all(path);
}

fn take_mined_work(
    node: &mut crate::chain::engine::CutEngine,
    registration_height: u64,
    reward: [u8; 40],
) -> (Hash384, WorkHeader, WorkBody) {
    let block_id = mine_to(node, registration_height, reward, 0);
    let held = node.pool().get(block_id).expect("mined work is held");
    let header = held.header.clone();
    let body = held.body.clone();
    node.pool_mut().release([block_id]);
    (block_id, header, body)
}

#[test]
fn the_last_height_allows_registration_after_refusing_new_availability() {
    let path = directory("work-pool-last-registration-height");
    let mut node = engine(&path);
    node.advance().unwrap();
    let anchor = node.work_anchor().unwrap();
    let last = anchor.finalized_height() + anchor.registration_window_heights();
    let (_, header, body) = take_mined_work(&mut node, 2, [39; 40]);

    let pool = node.pool_mut();
    assert!(matches!(
        pool.verify_available_raw_at(last, header.clone(), body.clone()),
        Err(WorkPoolError::Availability(
            AvailabilityTransitionError::NoRemainingRegistrationHeight
        ))
    ));
    assert!(pool.verify_raw_at(last, header, body).is_ok());

    drop(node);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn cached_work_rejection_applies_only_at_its_checked_height() {
    let mut pool = WorkPool::new(profile().into()).unwrap();
    let (header, _) = work(40);
    let block_id = header.block_id();
    pool.remember_rejection(2, block_id);

    assert!(matches!(
        pool.preflight_live_header(2, &header),
        Err(WorkPoolError::AlreadyRejected)
    ));
    assert!(pool.want(2, [block_id]).is_empty());
    assert!(pool.preflight_live_header(3, &header).is_ok());
    assert_eq!(pool.want(3, [block_id]), vec![block_id]);
}

#[test]
fn batch_admission_rolls_back_new_work_without_touching_held_work() {
    let path = directory("atomic-work-batch");
    let mut node = engine(&path);
    node.advance().unwrap();

    let held_id = mine_to(&mut node, 2, [7; 40], 0);
    let held = node.pool().get(held_id).expect("mined work is held");
    let held_header = held.header.clone();
    let held_body = held.body.clone();
    let (fresh_id, fresh_header, fresh_body) = take_mined_work(&mut node, 2, [8; 40]);
    let (invalid_id, invalid_header, _) = take_mined_work(&mut node, 2, [9; 40]);
    let malformed_body = WorkBody::new(
        ParentSet::new(vec![Hash384([0xa5; 48])]).unwrap(),
        Vec::new(),
        node.chain().rules().genesis().execution_rules().work_body(),
    )
    .unwrap();

    let error = node
        .pool_mut()
        .admit_raw_batch_at(
            2,
            [
                (&held_header, &held_body),
                (&fresh_header, &fresh_body),
                (&invalid_header, &malformed_body),
            ],
        )
        .expect_err("the second body is not committed by its header");
    assert!(
        matches!(
            error,
            WorkPoolError::Registration(WorkRegistrationError::Body(_))
        ),
        "unexpected batch error: {error}"
    );
    assert!(node.pool().get(held_id).is_some(), "held work was retained");
    assert!(
        node.pool().get(fresh_id).is_none(),
        "new work was rolled back"
    );
    assert!(
        node.pool().get(invalid_id).is_none(),
        "the failed body was never held"
    );
    assert_eq!(node.pool().len(), 1);
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn expired_unregistered_work_is_reclaimed_after_its_anchor_window() {
    let path = directory("expire-raw-work");
    let mut node = engine(&path);
    node.advance().unwrap();

    let block_id = mine_to(&mut node, 2, [10; 40], 0);
    let anchor = node.work_anchor().expect("the first cut opened an anchor");
    let deadline = anchor
        .finalized_height()
        .checked_add(anchor.registration_window_heights())
        .unwrap();

    assert_eq!(node.pool_mut().expire_unregistered_at(deadline).len(), 0);
    assert!(node.pool().get(block_id).is_some());
    assert_eq!(
        node.pool_mut().expire_unregistered_at(deadline + 1).len(),
        1
    );
    assert!(node.pool().get(block_id).is_none());
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn expiration_never_removes_registered_work() {
    let path = directory("retain-registered-work");
    let mut node = engine(&path);
    node.advance().unwrap();

    let block_id = mine_to(&mut node, 2, [11; 40], 0);
    let registration = node.pool().registration_for(block_id, 2).unwrap();
    node.pool_mut().mark_registered(&[registration]);
    let anchor = node.work_anchor().expect("the first cut opened an anchor");
    let after_window = anchor
        .finalized_height()
        .checked_add(anchor.registration_window_heights())
        .and_then(|height| height.checked_add(1))
        .unwrap();

    assert_eq!(
        node.pool_mut().expire_unregistered_at(after_window).len(),
        0
    );
    assert!(node.pool().get(block_id).is_some());
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn tenq_caches_remain_while_their_anchor_is_open() {
    let path = directory("tenq-cache-retention");
    let mut node = engine(&path);
    node.advance().unwrap();

    let block_id = mine_to(&mut node, 2, [12; 40], 0);
    assert_eq!(node.pool().cache_count(), 1);
    node.pool_mut().prune_unused_caches();
    assert_eq!(node.pool().cache_count(), 1);

    node.pool_mut().release([block_id]);
    node.pool_mut().prune_unused_caches();
    assert_eq!(node.pool().cache_count(), 1);

    let anchor = node.work_anchor().unwrap();
    node.pool_mut().anchors_mut().prune_closed_windows(
        anchor
            .finalized_height()
            .saturating_add(anchor.registration_window_heights())
            .saturating_add(1),
    );
    node.pool_mut().prune_unused_caches();
    assert_eq!(node.pool().cache_count(), 0);

    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_prefetched_tenq_dataset_is_retained_only_while_selected() {
    let mut pool = WorkPool::new(profile().into()).unwrap();
    let rules = pool.rules.genesis().execution_rules();
    let mut cache =
        TenQCache::prepare_for_epoch(rules.chain_id(), rules.tenq_profile(), 0).unwrap();
    let key = cache.key();
    let dataset = cache.build_dataset_parallel(2).unwrap();
    cache.attach_shared(dataset).unwrap();

    pool.adopt_epoch_cache(cache).unwrap();
    assert!(pool.has_epoch_dataset(key));
    pool.prune_unused_caches();
    assert_eq!(pool.cache_count(), 1, "a prefetched epoch stays resident");

    pool.retain_epoch_datasets(std::iter::empty()).unwrap();
    assert_eq!(
        pool.cache_count(),
        0,
        "obsolete accelerator data is released"
    );
}

#[test]
fn a_live_work_anchor_keeps_its_dataset_when_epoch_selection_moves_on() {
    let path = directory("tenq-live-cache-retention");
    let mut node = engine(&path);
    node.advance().unwrap();
    let block_id = mine_to(&mut node, 2, [13; 40], 0);
    let rules = node.chain().rules().genesis().execution_rules();
    let key = TenQCacheKey::for_epoch(rules.chain_id(), rules.tenq_profile(), 0);
    let cache = TenQCache::prepare_for_epoch(rules.chain_id(), rules.tenq_profile(), 0).unwrap();
    let dataset = cache.build_dataset_parallel(2).unwrap();

    node.pool_mut().attach_dataset(key, dataset).unwrap();
    node.pool_mut()
        .retain_epoch_datasets([TenQCacheKey::for_epoch(
            rules.chain_id(),
            rules.tenq_profile(),
            1,
        )])
        .unwrap();
    assert!(node.pool().has_epoch_dataset(key));

    node.pool_mut().release([block_id]);
    node.pool_mut()
        .retain_epoch_datasets(std::iter::empty())
        .unwrap();
    node.pool_mut().prune_unused_caches();
    assert!(node.pool().has_epoch_dataset(key));

    drop(node);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_full_follower_pool_makes_room_for_the_work_a_certified_cut_admits() {
    let producer_path = directory("work-pool-full-follower-a");
    let follower_path = directory("work-pool-full-follower-b");
    let mut producer = engine(&producer_path);
    let mut follower = engine(&follower_path);
    let first = advance_with_receipt(&mut producer);
    follower.apply_certified_cut(first.payload).unwrap();

    let admitted = mine_to(&mut producer, 2, [7; 40], 0);
    let local = mine_to(&mut follower, 2, [8; 40], 0);
    let held_bytes = follower.pool().encoded_bytes;
    follower.pool_mut().limits = QueueLimits {
        max_entries: 1,
        max_encoded_bytes: held_bytes,
    };

    let available = advance_with_receipt(&mut producer);
    follower.apply_certified_cut(available.payload).unwrap();
    assert!(follower.pool().get(admitted).is_some());
    assert!(
        follower.pool().get(local).is_none(),
        "local work no cut names gives way"
    );
    assert_eq!(
        follower.chain().finalized_head().unwrap(),
        producer.chain().finalized_head().unwrap()
    );

    drop((producer, follower));
    let _ = std::fs::remove_dir_all(producer_path);
    let _ = std::fs::remove_dir_all(follower_path);
}

#[test]
fn what_lingers_comes_oldest_first_and_each_round_starts_further_on() {
    let path = directory("work-pool-lingering");
    let mut node = engine(&path);
    node.advance().unwrap();
    let first = mine_to(&mut node, 2, [41; 40], 0);
    std::thread::sleep(Duration::from_millis(2));
    let second = mine_to(&mut node, 2, [42; 40], 0);
    std::thread::sleep(Duration::from_millis(2));
    let third = mine_to(&mut node, 2, [43; 40], 0);

    let pool = node.pool();
    assert!(
        pool.lingering_availability_ids(Duration::from_secs(60), 8, 0)
            .is_empty(),
        "nothing was held that long"
    );
    assert_eq!(
        pool.lingering_availability_ids(Duration::ZERO, 8, 0),
        [first, second, third]
    );
    assert_eq!(
        pool.lingering_availability_ids(Duration::ZERO, 2, 0),
        [first, second]
    );
    assert_eq!(
        pool.lingering_availability_ids(Duration::ZERO, 2, 1),
        [third, first],
        "the next round goes on where the last one stopped"
    );

    drop(node);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn half_of_the_pool_stays_for_the_blocks_of_other_nodes() {
    let path = directory("work-pool-mined-room");
    let mut node = engine(&path);
    node.advance().unwrap();
    let held = mine_to(&mut node, 2, [44; 40], 0);
    let other = Hash384([45; 48]);

    node.pool_mut().hold_at_most_for_test(4);
    assert!(node.pool().has_room_for_mined(other));
    assert!(node.pool().has_room());

    mine_to(&mut node, 2, [46; 40], 0);
    assert!(
        !node.pool().has_room_for_mined(other),
        "half of it is taken"
    );
    assert!(node.pool().has_room(), "relayed blocks still fit");
    assert!(
        node.pool().has_room_for_mined(held),
        "a block it holds goes on to be known, not refused"
    );

    let bytes = node.pool().encoded_bytes;
    node.pool_mut().limits = QueueLimits {
        max_entries: 1_024,
        max_encoded_bytes: bytes * 2,
    };
    assert!(
        !node.pool().has_room_for_mined(other),
        "half of the bytes count as well"
    );

    drop(node);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_foreign_live_header_cannot_prepare_a_cold_local_epoch_cache() {
    let path = directory("work-pool-foreign-cold-cache");
    let mut node = engine(&path);
    node.advance().unwrap();
    assert_eq!(node.pool().cache_count(), 0);
    let anchor = node.work_anchor().expect("a finalized local anchor");
    let rules = node.chain().rules().genesis().execution_rules();
    let (template, body) = work(0xa5);
    let local = WorkHeader::new(
        rules.chain_id(),
        anchor.work_ref(),
        body.parents_root(),
        body.payload_root(),
        u32::try_from(body.encode().len()).unwrap(),
        rules.work_mass().payload_mass(&body).unwrap(),
        template.reward_lock(),
        template.nonce(),
        template.extranonce(),
    )
    .unwrap();
    let mut encoded = local.encode();
    encoded[0] ^= 1;
    let foreign = WorkHeader::from_bytes(&encoded).unwrap();

    for error in [
        node.live_work_precheck(&foreign).unwrap_err(),
        node.prepare_live_header(&foreign).unwrap_err(),
    ] {
        assert!(
            matches!(
                error,
                crate::chain::engine::CutEngineError::Pool(WorkPoolError::TenQ(
                    TenQError::CacheContextMismatch
                ))
            ),
            "{error:?}"
        );
    }
    assert_eq!(
        node.pool().cache_count(),
        0,
        "a foreign chain must be rejected before a cold local cache is built"
    );
    drop(node);
    let _ = std::fs::remove_dir_all(path);
}
