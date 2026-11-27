use super::*;
use std::sync::{Arc, RwLock};
use tenrai_mining::{TemplateResponse, TenQMode};
use tenrai_primitives::params::consensus::WORK_TRANSACTIONS;
use tenrai_traidag::{
    Network, ParentSet, RewardLock, TENQ_ALGORITHM_ID, TENQ_SPEC_REVISION,
    consensus_profile::canonical::execution_rules,
};

fn job(marker: u8, work_ref: u8) -> Job {
    job_window(marker, work_ref, 1, 5)
}

fn job_window(marker: u8, work_ref: u8, registration_height: u64, window_end: u64) -> Job {
    let template = template(marker, work_ref, registration_height, window_end);
    let hasher = Arc::new(RwLock::new(
        TenQContext::new(
            Network::Development,
            template.header().chain_id(),
            TenQMode::Light,
        )
        .unwrap(),
    ));
    job_with_context(template, hasher)
}

fn template(marker: u8, work_ref: u8, registration_height: u64, window_end: u64) -> MiningTemplate {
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
            job_id: Hash384([marker; 48]).to_hex(),
            chain_id: chain_id.to_hex(),
            pow_algorithm_id: TENQ_ALGORITHM_ID,
            spec_revision: TENQ_SPEC_REVISION,
            work_ref: Hash384([work_ref; 48]).to_hex(),
            target: hex::encode([u8::MAX; 32]),
            registration_height,
            registration_window_end: window_end,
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
        [marker; 32],
    )
    .unwrap()
}

fn job_with_context(template: MiningTemplate, hasher: SharedTenQContext) -> Job {
    hasher.write().unwrap().prepare_template(&template).unwrap();
    Job::new(template, hasher, "development")
}

#[test]
fn an_unknown_job_does_not_consume_dedupe_capacity() {
    let mut jobs = JobBook::new();
    assert_eq!(
        jobs.claim(Hash384([9; 48]), [7; 32]).err(),
        Some(RejectReason::StaleJob)
    );
    assert!(jobs.seen.is_empty());
}

#[test]
fn a_share_is_reserved_once() {
    let mut jobs = JobBook::new();
    let job = job(2, 3);
    let id = job.id();
    jobs.insert(job, [u8::MAX; 32]).unwrap();
    assert!(jobs.claim(id, [7; 32]).is_ok());
    assert_eq!(jobs.claim(id, [7; 32]).err(), Some(RejectReason::Duplicate));
}

#[test]
fn a_released_share_reservation_can_retry() {
    let mut jobs = JobBook::new();
    let job = job(2, 3);
    let id = job.id();
    let nonce = [7; 32];
    jobs.insert(job, [u8::MAX; 32]).unwrap();
    assert!(jobs.claim(id, nonce).is_ok());
    jobs.release(id, nonce);
    assert!(jobs.claim(id, nonce).is_ok());
}

#[test]
fn an_epoch_rollover_reuses_the_context_and_retires_old_jobs() {
    let first_template = template(2, 3, 1, 34_560);
    let hasher = Arc::new(RwLock::new(
        TenQContext::new(
            Network::Development,
            first_template.header().chain_id(),
            TenQMode::Light,
        )
        .unwrap(),
    ));
    let first = job_with_context(first_template, Arc::clone(&hasher));
    let first_id = first.id();
    let mut jobs = JobBook::new();
    jobs.insert(first.clone(), [u8::MAX; 32]).unwrap();

    let second = job_with_context(template(3, 4, 34_561, 34_565), Arc::clone(&hasher));

    assert!(Arc::ptr_eq(&first.hasher, &second.hasher));
    assert_eq!(hasher.read().unwrap().epoch(), Some(1));
    assert!(matches!(
        first.evaluate([1; 32]),
        Err(JobEvaluationError::Stale)
    ));
    assert_eq!(
        jobs.claim(first_id, [1; 32]).err(),
        Some(RejectReason::StaleJob)
    );
    assert!(!jobs.contains(first_id));
    assert!(second.evaluate([2; 32]).is_ok());
}

#[test]
fn a_job_waiting_for_context_preparation_is_not_retired() {
    let job = job(2, 3);
    let id = job.id();
    let mut jobs = JobBook::new();
    jobs.insert(job.clone(), [u8::MAX; 32]).unwrap();

    let guard = job.hasher.write().unwrap();
    assert_eq!(
        jobs.claim(id, [1; 32]).err(),
        Some(RejectReason::RateLimited)
    );
    assert!(jobs.contains(id));
    assert!(matches!(
        job.evaluate([1; 32]),
        Err(JobEvaluationError::Busy)
    ));
    drop(guard);

    assert!(jobs.claim(id, [1; 32]).is_ok());
}

#[test]
fn jobs_remain_available_until_their_registration_window_closes() {
    let mut jobs = JobBook::new();
    let first = job_window(2, 3, 1, 5);
    let first_id = first.id();
    jobs.insert(first, [u8::MAX; 32]).unwrap();

    let current = job_window(3, 4, 5, 9);
    jobs.insert(current, [u8::MAX; 32]).unwrap();
    assert!(jobs.claim(first_id, [1; 32]).is_ok());

    let next = job_window(4, 5, 6, 10);
    jobs.insert(next, [u8::MAX; 32]).unwrap();
    assert_eq!(
        jobs.claim(first_id, [2; 32]).err(),
        Some(RejectReason::StaleJob)
    );
}

#[test]
fn an_observed_registration_height_expires_old_work_without_a_new_job() {
    let mut jobs = JobBook::new();
    let first = job_window(2, 3, 1, 5);
    let first_id = first.id();
    jobs.insert(first, [u8::MAX; 32]).unwrap();

    jobs.advance_registration_height(6);

    assert_eq!(
        jobs.claim(first_id, [1; 32]).err(),
        Some(RejectReason::StaleJob)
    );
}

#[test]
fn a_share_target_is_bound_when_the_job_is_issued() {
    let mut jobs = JobBook::new();
    let job = job(2, 3);
    let id = job.id();
    let target = [0x7f; 32];
    jobs.insert(job, target).unwrap();
    assert_eq!(jobs.claim(id, [7; 32]).unwrap().1, target);
}

#[test]
fn a_retargeted_job_does_not_change_the_old_jobs_share_target() {
    let mut jobs = JobBook::new();
    let base = job(2, 3);
    let payout = RewardLock::key_mldsa65([6; 40]).unwrap();
    let old = base.for_miner(payout, "rig", 1).unwrap();
    let current = base.for_miner(payout, "rig", 2).unwrap();
    let old_id = old.id();
    let current_id = current.id();
    let old_target = [0x3f; 32];
    let current_target = [0x7f; 32];
    jobs.insert(old, old_target).unwrap();
    jobs.insert(current, current_target).unwrap();

    assert_eq!(jobs.claim(old_id, [1; 32]).unwrap().1, old_target);
    assert_eq!(jobs.claim(current_id, [2; 32]).unwrap().1, current_target);
}

#[test]
fn a_block_candidate_retires_every_retarget_of_its_template() {
    let mut jobs = JobBook::new();
    let base = job(2, 3);
    let payout = RewardLock::key_mldsa65([6; 40]).unwrap();
    let first = base.for_miner(payout, "rig", 1).unwrap();
    let second = base.for_miner(payout, "rig", 2).unwrap();
    let first_id = first.id();
    let second_id = second.id();
    jobs.insert(first, [u8::MAX; 32]).unwrap();
    jobs.insert(second, [u8::MAX; 32]).unwrap();

    jobs.retire_template(base.template_id());

    assert_eq!(
        jobs.claim(first_id, [1; 32]).err(),
        Some(RejectReason::StaleJob)
    );
    assert_eq!(
        jobs.claim(second_id, [2; 32]).err(),
        Some(RejectReason::StaleJob)
    );
}

#[test]
fn the_notice_carries_a_nonce_free_header_and_its_share_target() {
    let job = job(2, 3);
    let notice = job.notice([0x7f; 32]);
    let header = WorkHeader::from_bytes(&hex::decode(&notice.header).unwrap()).unwrap();
    assert_eq!(header.nonce(), [0; 32]);
    assert_eq!(notice.registration_height, 1);
    assert_eq!(notice.network, "development");
    assert_eq!(notice.share_target, hex::encode([0x7f; 32]));
    let (candidate, value) = job.evaluate([1; 32]).unwrap();
    assert_eq!(candidate.nonce(), [1; 32]);
    assert!(value <= job.target());
}

#[test]
fn a_miner_gets_a_fresh_job_id_for_each_issued_header() {
    let base = job(2, 3);
    let payout = RewardLock::key_mldsa65([6; 40]).unwrap();
    let first = base.for_miner(payout, "rig tag", 1).unwrap();
    let second = base.for_miner(payout, "rig tag", 2).unwrap();
    let header =
        WorkHeader::from_bytes(&hex::decode(&first.notice([u8::MAX; 32]).header).unwrap()).unwrap();
    assert_eq!(header.reward_lock(), payout);
    assert_eq!(
        tenrai_traidag::miner_tag(&header.extranonce()),
        Some("rig tag")
    );
    assert_ne!(first.id(), base.id());
    assert_ne!(first.id(), second.id());
    assert!(Arc::ptr_eq(&base.hasher, &first.hasher));
    assert!(Arc::ptr_eq(&first.hasher, &second.hasher));
    let (candidate, value) = first.evaluate([1; 32]).unwrap();
    assert_eq!(candidate.reward_lock(), payout);
    assert!(value <= first.target());
    assert!(base.for_miner(payout, "<b>", 3).is_err());
    assert!(
        base.for_miner(RewardLock::native_v1([7; 40]), "rig", 4)
            .is_err()
    );
}

#[test]
fn new_work_does_not_evict_a_valid_assignment() {
    let mut jobs = JobBook::new();
    let base = job_window(2, 3, 1, 10);
    let payout = RewardLock::key_mldsa65([6; 40]).unwrap();
    let first = base.for_miner(payout, "rig", 1).unwrap();
    let first_id = first.id();
    jobs.insert(first, [u8::MAX; 32]).unwrap();
    for issue in 2..=4 {
        jobs.insert(base.for_miner(payout, "rig", issue).unwrap(), [u8::MAX; 32])
            .unwrap();
    }
    assert!(jobs.claim(first_id, [1; 32]).is_ok());
}

#[test]
fn a_session_keeps_only_its_newest_jobs() {
    let mut jobs = JobBook::new();
    let base = job_window(2, 3, 1, 10);
    let payout = RewardLock::key_mldsa65([6; 40]).unwrap();
    let issued = (1..=SESSION_JOBS as u64 + 1)
        .map(|issue| base.for_miner(payout, "rig", issue).unwrap())
        .collect::<Vec<_>>();
    let ids = issued.iter().map(Job::id).collect::<Vec<_>>();
    for job in issued {
        jobs.insert(job, [u8::MAX; 32]).unwrap();
    }
    assert_eq!(
        jobs.claim(ids[0], [1; 32]).err(),
        Some(RejectReason::StaleJob)
    );
    assert!(jobs.claim(ids[1], [1; 32]).is_ok());
    assert!(jobs.claim(ids[SESSION_JOBS], [1; 32]).is_ok());
}

#[test]
fn a_template_without_transactions_is_announced_as_single_block_too() {
    let job = job(2, 3);
    assert!(job.body().transactions().is_empty());
    assert!(job.notice([0x7f; 32]).single_block);
}

#[test]
fn an_empty_template_gives_a_session_one_block() {
    let spent = job(2, 3);
    let next = job(4, 3);
    assert!(spent.open_after(None));
    assert!(!spent.open_after(Some(spent.template_id())));
    assert!(next.open_after(Some(spent.template_id())));
    let payout = RewardLock::key_mldsa65([6; 40]).unwrap();
    let reissued = spent.for_miner(payout, "rig", 7).unwrap();
    assert!(!reissued.open_after(Some(spent.template_id())));
}
