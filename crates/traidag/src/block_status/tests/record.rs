use super::*;
use crate::cut::TestRegisteredWork;
use crate::{RegisteredWork, WorkHeader};

#[test]
fn record_encoding_binds_every_lifecycle_field() {
    let record = BlockStatusRecord::test_registered(7)
        .mark_executed(12, 34)
        .unwrap()
        .mark_anchor_closed(0, 56)
        .unwrap()
        .enqueue_payment(96)
        .unwrap()
        .mark_paid()
        .unwrap();
    let encoded = record.to_bytes();

    assert_eq!(encoded.len(), BLOCK_STATUS_RECORD_BYTES);
    assert_eq!(
        &encoded[VERSION_OFFSET..BLOCK_ID_OFFSET],
        &BLOCK_STATUS_RECORD_VERSION.to_be_bytes()
    );
    assert_eq!(&encoded[BLOCK_ID_OFFSET..LIFECYCLE_FLAGS_OFFSET], &[7; 48]);
    assert_eq!(encoded[LIFECYCLE_FLAGS_OFFSET], LIFECYCLE_FLAGS);
    assert_eq!(
        &encoded[EXECUTION_HEIGHT_OFFSET..REWARD_LOCK_OFFSET],
        &12_u64.to_be_bytes()
    );
    assert_eq!(
        &encoded[REWARD_LOCK_OFFSET..CLOSED_BUCKET_INDEX_OFFSET],
        record.reward_lock().as_bytes()
    );
    assert_eq!(
        &encoded[CLOSED_BUCKET_INDEX_OFFSET..WORK_SUBSIDY_CLAIM_OFFSET],
        &0_u32.to_be_bytes()
    );
    assert_eq!(
        &encoded[WORK_SUBSIDY_CLAIM_OFFSET..WORK_FEE_CLAIM_OFFSET],
        &56_u128.to_be_bytes()
    );
    assert_eq!(
        &encoded[WORK_FEE_CLAIM_OFFSET..PAYMENT_FLAGS_OFFSET],
        &34_u128.to_be_bytes()
    );
    assert_eq!(encoded[PAYMENT_FLAGS_OFFSET], PAYMENT_FLAGS);
    assert_eq!(&encoded[READINESS_HEIGHT_OFFSET..], &96_u64.to_be_bytes());
    assert_eq!(BlockStatusRecord::from_bytes(&encoded), Ok(record));
}

#[test]
fn registration_binds_the_reward_lock_from_the_matching_header() {
    let header = WorkHeader::new(
        Hash384([1; 48]),
        Hash384([2; 48]),
        Hash384([3; 48]),
        Hash384([4; 48]),
        5,
        6,
        RewardLock::key_mldsa65([7; SPEND_LOCK_COMMITMENT_BYTES]).unwrap(),
        [8; 32],
        [9; 32],
    )
    .unwrap();
    let work = RegisteredWork::test_registered(TestRegisteredWork {
        block_id: header.block_id(),
        work_ref: header.work_ref(),
        anchor_height: 10,
        registration_profile_id: Hash384([11; 48]),
        registration_height: 12,
        encoded_bytes: 13,
        logical_mass: 14,
        authorizations: 15,
    });

    let record = BlockStatusRecord::registered(work, &header).unwrap();
    assert_eq!(record.block_id(), header.block_id());
    assert_eq!(record.reward_lock(), header.reward_lock());

    let other_header = WorkHeader::new(
        Hash384([1; 48]),
        Hash384([22; 48]),
        Hash384([3; 48]),
        Hash384([4; 48]),
        5,
        6,
        RewardLock::key_mldsa65([7; SPEND_LOCK_COMMITMENT_BYTES]).unwrap(),
        [8; 32],
        [9; 32],
    )
    .unwrap();
    assert_eq!(
        BlockStatusRecord::registered(work, &other_header),
        Err(BlockStatusRecordError::RegistrationHeaderMismatch)
    );
}

#[test]
fn execution_and_anchor_closure_are_independent_prerequisites() {
    let executed_first = BlockStatusRecord::test_registered(1)
        .mark_executed(8, 5)
        .unwrap()
        .mark_anchor_closed(3, 11)
        .unwrap();
    let closed_first = BlockStatusRecord::test_registered(2)
        .mark_anchor_closed(4, 12)
        .unwrap()
        .mark_executed(8, 6)
        .unwrap();

    for record in [executed_first, closed_first] {
        assert!(record.is_registered());
        assert!(record.is_executed());
        assert!(record.is_anchor_closed());
        assert!(record.is_ready());
        assert!(!record.is_payment_queued());
        assert_eq!(record.execution_height(), Some(8));
        assert_eq!(
            record.total_work_claim(),
            Ok(record.work_subsidy_claim() + record.work_fee_claim())
        );

        let queued = record.enqueue_payment(96).unwrap();
        assert_eq!(queued.readiness_height(), Some(96));
        assert!(queued.is_ready());
        assert!(queued.is_payment_queued());
        assert!(queued.mark_paid().unwrap().is_paid());
    }
}

#[test]
fn record_rejects_noncanonical_lifecycle_combinations() {
    let record = BlockStatusRecord::test_registered(3);
    assert_eq!(
        record.enqueue_payment(2),
        Err(BlockStatusRecordError::NotExecuted)
    );
    assert_eq!(
        record.mark_executed(0, 0),
        Err(BlockStatusRecordError::ZeroExecutionHeight)
    );

    let executed = record.mark_executed(9, 1).unwrap();
    assert_eq!(
        executed.enqueue_payment(9),
        Err(BlockStatusRecordError::AnchorOpen)
    );
    assert_eq!(
        executed.mark_executed(10, 2),
        Err(BlockStatusRecordError::AlreadyExecuted)
    );

    let ready = executed.mark_anchor_closed(2, 3).unwrap();
    assert_eq!(
        ready.enqueue_payment(8),
        Err(BlockStatusRecordError::ReadinessBeforeExecution)
    );
    assert_eq!(
        ready.mark_paid(),
        Err(BlockStatusRecordError::PaymentNotQueued)
    );

    let mut encoded = ready.to_bytes();
    encoded[LIFECYCLE_FLAGS_OFFSET] = EXECUTED_FLAG;
    assert_eq!(
        BlockStatusRecord::from_bytes(&encoded),
        Err(BlockStatusRecordError::MissingRegistration)
    );
    let mut encoded = ready.to_bytes();
    encoded[PAYMENT_FLAGS_OFFSET] = PAYMENT_QUEUED_FLAG;
    assert_eq!(
        BlockStatusRecord::from_bytes(&encoded),
        Err(BlockStatusRecordError::ZeroReadinessHeight)
    );

    let mut encoded = BlockStatusRecord::test_registered(4).to_bytes();
    encoded[WORK_SUBSIDY_CLAIM_OFFSET + 15] = 1;
    assert_eq!(
        BlockStatusRecord::from_bytes(&encoded),
        Err(BlockStatusRecordError::OpenWorkSubsidyClaim)
    );
}

#[test]
fn work_claim_total_is_bound_at_anchor_closure_and_checked() {
    let closed = BlockStatusRecord::test_registered(5)
        .mark_anchor_closed(0, 11)
        .unwrap();
    assert_eq!(closed.work_subsidy_claim(), 11);
    assert_eq!(closed.work_fee_claim(), 0);
    assert_eq!(closed.total_work_claim(), Ok(11));
    assert_eq!(
        closed.mark_anchor_closed(0, 12),
        Err(BlockStatusRecordError::AlreadyClosed)
    );

    assert_eq!(
        BlockStatusRecord::test_registered(6)
            .mark_executed(1, u128::MAX)
            .unwrap()
            .mark_anchor_closed(0, 1),
        Err(BlockStatusRecordError::WorkClaimOverflow)
    );
    assert_eq!(
        BlockStatusRecord::test_registered(7)
            .mark_anchor_closed(0, u128::MAX)
            .unwrap()
            .mark_executed(1, 1),
        Err(BlockStatusRecordError::WorkClaimOverflow)
    );

    let mut encoded = BlockStatusRecord::test_registered(8)
        .mark_executed(1, 0)
        .unwrap()
        .mark_anchor_closed(0, u128::MAX)
        .unwrap()
        .to_bytes();
    encoded[WORK_FEE_CLAIM_OFFSET + 15] = 1;
    assert_eq!(
        BlockStatusRecord::from_bytes(&encoded),
        Err(BlockStatusRecordError::WorkClaimOverflow)
    );
}
