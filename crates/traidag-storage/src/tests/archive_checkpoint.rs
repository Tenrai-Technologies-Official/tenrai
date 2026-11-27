use super::*;

fn identity() -> StoreIdentity {
    StoreIdentity::new(Hash384([1; 48]), Hash384([2; 48]), Hash384([3; 48])).unwrap()
}

fn head(height: u64) -> DecodedFinalizedHeadRecord {
    let mut bytes = [0_u8; FINALIZED_HEAD_RECORD_BYTES];
    bytes[0..48].copy_from_slice(Hash384([1; 48]).as_bytes());
    bytes[48..50].copy_from_slice(&1_u16.to_be_bytes());
    bytes[50..58].copy_from_slice(&height.to_be_bytes());
    bytes[58..66].copy_from_slice(&height.to_be_bytes());
    bytes[66..114].copy_from_slice(Hash384([4; 48]).as_bytes());
    bytes[114..162].copy_from_slice(Hash384([5; 48]).as_bytes());
    bytes[162..210].copy_from_slice(Hash384([6; 48]).as_bytes());
    bytes[210..258].copy_from_slice(Hash384([3; 48]).as_bytes());
    FinalizedHead::decode_record(&bytes).unwrap()
}

#[test]
fn checkpoint_round_trips_and_binds_the_exact_head() {
    let checkpoint = ArchiveVerificationCheckpoint::new(identity(), head(7)).unwrap();
    assert_eq!(
        ArchiveVerificationCheckpoint::from_bytes(&checkpoint.encode()).unwrap(),
        checkpoint
    );
    assert_eq!(checkpoint.require_finalized_head(head(7)), Ok(()));
    assert_eq!(
        checkpoint.require_finalized_head(head(8)),
        Err(ArchiveVerificationCheckpointError::FinalizedHeadMismatch)
    );
}

#[test]
fn checkpoint_rejects_a_head_from_another_chain() {
    let mut bytes = head(7).encode();
    bytes[0..48].copy_from_slice(Hash384([9; 48]).as_bytes());
    let wrong = FinalizedHead::decode_record(&bytes).unwrap();
    assert_eq!(
        ArchiveVerificationCheckpoint::new(identity(), wrong),
        Err(ArchiveVerificationCheckpointError::ChainIdMismatch)
    );
}

#[test]
fn checkpoint_keeps_a_head_under_later_rules() {
    let mut bytes = head(7).encode();
    bytes[48..50].copy_from_slice(&2_u16.to_be_bytes());
    bytes[210..258].copy_from_slice(Hash384([9; 48]).as_bytes());
    let upgraded = FinalizedHead::decode_record(&bytes).unwrap();
    let checkpoint = ArchiveVerificationCheckpoint::new(identity(), upgraded).unwrap();

    assert_eq!(
        ArchiveVerificationCheckpoint::from_bytes(&checkpoint.encode()).unwrap(),
        checkpoint
    );
    assert_eq!(checkpoint.require_identity(identity()), Ok(()));
    assert_eq!(checkpoint.require_finalized_head(upgraded), Ok(()));
}
