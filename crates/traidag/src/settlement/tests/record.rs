use super::*;
use crate::cut::TestRegisteredWork;
use crate::{RegisteredWork, RewardLock, Target, WorkHeader};
use tenrai_primitives::SPEND_LOCK_COMMITMENT_BYTES;

fn target(marker: u8) -> Target {
    Target::from_be_bytes([marker; 32]).unwrap()
}

fn anchor() -> FinalizedAnchorDescriptor {
    FinalizedAnchorDescriptor::new(
        Hash384([1; 48]),
        17,
        Hash384([1; 48]),
        target(2),
        1,
        96,
        Hash384([3; 48]),
        Hash384([4; 48]),
        Hash384([5; 48]),
    )
    .unwrap()
}

fn empty_root() -> Hash384 {
    Hash384([9; 48])
}

fn work(anchor: FinalizedAnchorDescriptor, marker: u8) -> RegisteredWork {
    let header = WorkHeader::new(
        Hash384([6; 48]),
        anchor.work_ref(),
        Hash384([7; 48]),
        Hash384([8; 48]),
        0,
        1,
        RewardLock::key_mldsa65([marker; SPEND_LOCK_COMMITMENT_BYTES]).unwrap(),
        [marker; 32],
        [marker.wrapping_add(1); 32],
    )
    .unwrap();
    RegisteredWork::test_registered(TestRegisteredWork {
        block_id: header.block_id(),
        work_ref: anchor.work_ref(),
        anchor_height: anchor.finalized_height(),
        registration_profile_id: anchor.registration_profile_id(),
        registration_height: anchor.finalized_height() + 1,
        encoded_bytes: 1,
        logical_mass: 1,
        authorizations: 1,
    })
}

#[test]
fn record_encoding_binds_open_anchor_fields() {
    let anchor = anchor();
    let record = AnchorSettlementRecord::open(anchor, 781_250_000, empty_root()).unwrap();
    let encoded = record.to_bytes();

    assert_eq!(encoded.len(), ANCHOR_SETTLEMENT_RECORD_BYTES);
    assert_eq!(
        &encoded[VERSION_OFFSET..ANCHOR_HEIGHT_OFFSET],
        &ANCHOR_SETTLEMENT_RECORD_VERSION.to_be_bytes()
    );
    assert_eq!(
        &encoded[ANCHOR_HEIGHT_OFFSET..ANCHOR_ID_OFFSET],
        &17_u64.to_be_bytes()
    );
    assert_eq!(
        &encoded[ANCHOR_ID_OFFSET..ANCHOR_WORK_REF_OFFSET],
        anchor.id().as_bytes()
    );
    assert_eq!(
        &encoded[ANCHOR_WORK_REF_OFFSET..REGISTRATION_PROFILE_OFFSET],
        anchor.work_ref().as_bytes()
    );
    assert_eq!(
        &encoded[REGISTRATION_PROFILE_OFFSET..SCHEDULED_WORK_OFFSET],
        anchor.registration_profile_id().as_bytes()
    );
    assert_eq!(
        &encoded[SCHEDULED_WORK_OFFSET..MEMBER_ROOT_OFFSET],
        &781_250_000_u128.to_be_bytes()
    );
    assert_eq!(
        &encoded[MEMBER_ROOT_OFFSET..MEMBER_COUNT_OFFSET],
        empty_root().as_bytes()
    );
    assert_eq!(encoded[LIFECYCLE_OFFSET], OPEN);
    assert_eq!(AnchorSettlementRecord::from_bytes(&encoded), Ok(record));
    assert_ne!(record.commitment(), Hash384::ZERO);
}

#[test]
fn registration_requires_the_exact_anchor_and_profile() {
    let anchor = anchor();
    let record = AnchorSettlementRecord::open(anchor, 10, empty_root()).unwrap();
    assert_eq!(record.check_registration(work(anchor, 1)), Ok(()));

    let wrong_anchor = RegisteredWork::test_registered(TestRegisteredWork {
        anchor_height: 18,
        ..test_registered_fields(anchor, 2)
    });
    assert_eq!(
        record.check_registration(wrong_anchor),
        Err(AnchorSettlementRecordError::AnchorMismatch)
    );

    let wrong_profile = RegisteredWork::test_registered(TestRegisteredWork {
        registration_profile_id: Hash384([7; 48]),
        ..test_registered_fields(anchor, 3)
    });
    assert_eq!(
        record.check_registration(wrong_profile),
        Err(AnchorSettlementRecordError::RegistrationProfileMismatch)
    );
}

#[test]
fn closure_has_exact_integer_distribution() {
    let anchor = anchor();
    let record = AnchorSettlementRecord::open(anchor, 0, empty_root())
        .unwrap()
        .with_member(Hash384([10; 48]), 1)
        .unwrap()
        .with_member(Hash384([11; 48]), 2)
        .unwrap()
        .with_member(Hash384([12; 48]), 3)
        .unwrap()
        .close(empty_root(), 0, 3, 10)
        .unwrap();

    assert!(record.is_closed());
    assert_eq!(record.closed_bucket_index(), Some(0));
    assert_eq!(record.member_root(), empty_root());
    assert_eq!(record.work_reserve_credit_atoms(), Some(10));
    assert_eq!(record.subsidy_per_member_atoms(), Some(3));
    assert_eq!(record.subsidy_remainder_count(), Some(1));
    assert_eq!(record.subsidy_claim_for_rank(0), Ok(4));
    assert_eq!(record.subsidy_claim_for_rank(1), Ok(3));
    assert_eq!(record.subsidy_claim_for_rank(2), Ok(3));
    assert_eq!(
        record.subsidy_claim_for_rank(3),
        Err(AnchorSettlementRecordError::MemberRank)
    );
}

#[test]
fn zero_subsidy_and_empty_anchor_have_unambiguous_rules() {
    let anchor = anchor();
    let zero_subsidy = AnchorSettlementRecord::open(anchor, 0, empty_root())
        .unwrap()
        .with_member(Hash384([10; 48]), 1)
        .unwrap()
        .close(empty_root(), 7, 1, 0)
        .unwrap();
    assert_eq!(zero_subsidy.subsidy_claim_for_rank(0), Ok(0));

    let empty = AnchorSettlementRecord::open(anchor, 0, empty_root())
        .unwrap()
        .close(empty_root(), 8, 0, 0)
        .unwrap();
    assert_eq!(empty.member_count(), 0);
    assert_eq!(empty.work_reserve_credit_atoms(), Some(0));
    assert_eq!(
        AnchorSettlementRecord::open(anchor, 0, empty_root())
            .unwrap()
            .close(empty_root(), 8, 0, 1),
        Err(AnchorSettlementRecordError::EmptyAnchorCredit)
    );
}

#[test]
fn record_rejects_noncanonical_lifecycle_combinations() {
    let anchor = anchor();
    let open = AnchorSettlementRecord::open(anchor, 1, empty_root()).unwrap();
    assert_eq!(
        open.with_member(Hash384([10; 48]), 2),
        Err(AnchorSettlementRecordError::MemberCount)
    );
    assert_eq!(
        open.close(empty_root(), 1, 1, 0),
        Err(AnchorSettlementRecordError::ClosureCountMismatch)
    );

    let mut encoded = open.to_bytes();
    encoded[CLOSED_BUCKET_INDEX_OFFSET..WORK_RESERVE_CREDIT_OFFSET]
        .copy_from_slice(&1_u32.to_be_bytes());
    assert_eq!(
        AnchorSettlementRecord::from_bytes(&encoded),
        Err(AnchorSettlementRecordError::OpenSettlementFields)
    );

    let closed = open
        .with_member(Hash384([10; 48]), 1)
        .unwrap()
        .close(empty_root(), 1, 1, 2)
        .unwrap();
    assert_eq!(
        closed.with_member(Hash384([11; 48]), 2),
        Err(AnchorSettlementRecordError::AlreadyClosed)
    );
    let mut encoded = closed.to_bytes();
    encoded[SUBSIDY_REMAINDER_OFFSET..].copy_from_slice(&1_u32.to_be_bytes());
    assert_eq!(
        AnchorSettlementRecord::from_bytes(&encoded),
        Err(AnchorSettlementRecordError::InvalidDistribution)
    );
}

fn test_registered_fields(anchor: FinalizedAnchorDescriptor, marker: u8) -> TestRegisteredWork {
    let registered = work(anchor, marker);
    TestRegisteredWork {
        block_id: registered.block_id(),
        work_ref: registered.work_ref(),
        anchor_height: registered.anchor_height(),
        registration_profile_id: registered.registration_profile_id(),
        registration_height: registered.registration_height(),
        encoded_bytes: registered.encoded_bytes(),
        logical_mass: registered.logical_mass(),
        authorizations: registered.authorizations(),
    }
}
