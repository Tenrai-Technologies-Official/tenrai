use crate::{
    RETENTION_CHECKPOINT_BYTES, RETENTION_CHECKPOINT_VERSION, RetentionCheckpoint,
    RetentionCheckpointError, RetentionDataKind, RetentionFloors, SnapshotAnchor, StoreIdentity,
};
use tenrai_primitives::Hash384;
use tenrai_traidag::{DecodedFinalizedHeadRecord, FINALIZED_HEAD_RECORD_BYTES, FinalizedHead};

fn identity() -> StoreIdentity {
    StoreIdentity::new(Hash384([1; 48]), Hash384([2; 48]), Hash384([3; 48])).unwrap()
}

fn finalized_head(height: u64) -> DecodedFinalizedHeadRecord {
    let mut bytes = [0; FINALIZED_HEAD_RECORD_BYTES];
    bytes[0..48].copy_from_slice(Hash384([1; 48]).as_bytes());
    bytes[48..50].copy_from_slice(&7_u16.to_be_bytes());
    bytes[50..58].copy_from_slice(&height.to_be_bytes());
    bytes[58..66].copy_from_slice(&height.to_be_bytes());
    bytes[66..114].copy_from_slice(Hash384([4; 48]).as_bytes());
    bytes[114..162].copy_from_slice(Hash384([5; 48]).as_bytes());
    bytes[162..210].copy_from_slice(Hash384([6; 48]).as_bytes());
    bytes[210..258].copy_from_slice(Hash384([3; 48]).as_bytes());
    FinalizedHead::decode_record(&bytes).unwrap()
}

fn checkpoint(generation: u64) -> RetentionCheckpoint {
    RetentionCheckpoint::from_finalized_head(
        identity(),
        finalized_head(100),
        SnapshotAnchor::new(100, Hash384([4; 48]), Hash384([5; 48]), Hash384([9; 48])).unwrap(),
        RetentionFloors::new(0, 0, 100, 100),
        generation,
    )
    .unwrap()
}

#[test]
fn checkpoint_uses_a_fixed_canonical_record() {
    let record = checkpoint(1);
    let encoded = record.encode();

    assert_eq!(encoded.len(), RETENTION_CHECKPOINT_BYTES);
    assert_eq!(&encoded[0..2], &RETENTION_CHECKPOINT_VERSION.to_be_bytes());
    assert_eq!(&encoded[2..4], &7_u16.to_be_bytes());
    assert_eq!(RetentionCheckpoint::from_bytes(&encoded), Ok(record));
    assert_ne!(record.commitment(), checkpoint(2).commitment());
}

#[test]
fn checkpoint_is_bound_to_its_identity_and_finalized_head() {
    let checkpoint = checkpoint(1);
    assert_eq!(checkpoint.require_identity(identity()), Ok(()));
    assert_eq!(
        checkpoint.require_finalized_head(finalized_head(100)),
        Ok(())
    );
    assert_eq!(
        checkpoint.require_finalized_head(finalized_head(101)),
        Err(RetentionCheckpointError::FinalizedHeadMismatch)
    );
    assert_eq!(
        checkpoint.require_identity(
            StoreIdentity::new(Hash384([10; 48]), Hash384([2; 48]), Hash384([3; 48])).unwrap()
        ),
        Err(RetentionCheckpointError::ChainIdMismatch)
    );
}

#[test]
fn body_pruning_requires_a_retained_snapshot_anchor() {
    let snapshot =
        SnapshotAnchor::new(100, Hash384([4; 48]), Hash384([5; 48]), Hash384([9; 48])).unwrap();
    let ready = RetentionCheckpoint::from_finalized_head(
        identity(),
        finalized_head(100),
        snapshot,
        RetentionFloors::new(10, 20, 100, 100),
        1,
    )
    .unwrap();
    assert!(ready.ready_to_prune());

    assert_eq!(
        RetentionCheckpoint::from_finalized_head(
            identity(),
            finalized_head(100),
            SnapshotAnchor::new(90, Hash384([7; 48]), Hash384([8; 48]), Hash384([9; 48])).unwrap(),
            RetentionFloors::new(10, 20, 91, 90),
            1,
        ),
        Err(RetentionCheckpointError::SnapshotBeforeBodyFloor {
            snapshot_height: 90,
            body_floor: 91,
        })
    );
    assert_eq!(
        RetentionCheckpoint::from_finalized_head(
            identity(),
            finalized_head(100),
            SnapshotAnchor::new(90, Hash384([7; 48]), Hash384([8; 48]), Hash384([9; 48])).unwrap(),
            RetentionFloors::new(10, 20, 0, 91),
            1,
        ),
        Err(RetentionCheckpointError::SnapshotNotRetained {
            snapshot_height: 90,
            snapshot_floor: 91,
        })
    );
}

#[test]
fn snapshot_at_the_head_must_bind_that_exact_finalized_state() {
    let snapshot =
        SnapshotAnchor::new(100, Hash384([99; 48]), Hash384([5; 48]), Hash384([9; 48])).unwrap();
    assert_eq!(
        RetentionCheckpoint::from_finalized_head(
            identity(),
            finalized_head(100),
            snapshot,
            RetentionFloors::new(0, 0, 100, 100),
            1,
        ),
        Err(RetentionCheckpointError::SnapshotFinalizedCutMismatch)
    );

    let snapshot =
        SnapshotAnchor::new(100, Hash384([4; 48]), Hash384([99; 48]), Hash384([9; 48])).unwrap();
    assert_eq!(
        RetentionCheckpoint::from_finalized_head(
            identity(),
            finalized_head(100),
            snapshot,
            RetentionFloors::new(0, 0, 100, 100),
            1,
        ),
        Err(RetentionCheckpointError::SnapshotFinalizedStateMismatch)
    );
}

#[test]
fn checkpoint_generation_cannot_skip_or_rewind_finality() {
    let first = checkpoint(1);
    assert_eq!(checkpoint(2).require_successor_of(first), Ok(()));
    assert_eq!(
        checkpoint(3).require_successor_of(first),
        Err(RetentionCheckpointError::GenerationDiscontinuity)
    );

    let older = RetentionCheckpoint::from_finalized_head(
        identity(),
        finalized_head(99),
        SnapshotAnchor::new(99, Hash384([4; 48]), Hash384([5; 48]), Hash384([9; 48])).unwrap(),
        RetentionFloors::new(0, 0, 99, 99),
        2,
    )
    .unwrap();
    assert_eq!(
        older.require_successor_of(first),
        Err(RetentionCheckpointError::FinalizedHeightRegression)
    );

    let stale_floor = RetentionCheckpoint::from_finalized_head(
        identity(),
        finalized_head(100),
        SnapshotAnchor::new(100, Hash384([4; 48]), Hash384([5; 48]), Hash384([9; 48])).unwrap(),
        RetentionFloors::new(0, 0, 99, 100),
        2,
    )
    .unwrap();
    assert_eq!(
        stale_floor.require_successor_of(first),
        Err(RetentionCheckpointError::FloorRegression {
            kind: RetentionDataKind::Bodies,
            previous: 100,
            current: 99,
        })
    );
}

#[test]
fn decoder_rejects_noncanonical_version_and_lengths() {
    let encoded = checkpoint(1).encode();
    assert_eq!(
        RetentionCheckpoint::from_bytes(&encoded[..RETENTION_CHECKPOINT_BYTES - 1]),
        Err(RetentionCheckpointError::WrongLength)
    );

    let mut unsupported = encoded;
    unsupported[1] = 2;
    assert_eq!(
        RetentionCheckpoint::from_bytes(&unsupported),
        Err(RetentionCheckpointError::UnsupportedVersion(2))
    );
}
