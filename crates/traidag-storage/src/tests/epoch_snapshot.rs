use super::*;

fn anchor(origin: EpochSnapshotAnchorOrigin) -> EpochSnapshotAnchor {
    EpochSnapshotAnchor::new(
        3,
        34_560,
        Hash384([1; 48]),
        Hash384([2; 48]),
        Hash384([3; 48]),
        origin,
    )
}

#[test]
fn finalized_anchor_encoding_round_trips() {
    let anchor = anchor(EpochSnapshotAnchorOrigin::Finalized(
        FinalizedEpochSnapshotSource::new(34_559, Hash384([4; 48]), Hash384([5; 48])),
    ));
    let encoded = anchor.encode();

    assert_eq!(encoded.len(), EPOCH_SNAPSHOT_ANCHOR_FINALIZED_BYTES);
    assert_eq!(EpochSnapshotAnchor::from_bytes(&encoded), Ok(anchor));
}

#[test]
fn genesis_anchor_has_no_synthetic_source_fields() {
    let anchor = anchor(EpochSnapshotAnchorOrigin::Genesis);
    let encoded = anchor.encode();

    assert_eq!(encoded.len(), EPOCH_SNAPSHOT_ANCHOR_GENESIS_BYTES);
    assert_eq!(EpochSnapshotAnchor::from_bytes(&encoded), Ok(anchor));
}

#[test]
fn anchor_rejects_unknown_versions_and_origins() {
    let mut version = anchor(EpochSnapshotAnchorOrigin::Genesis).encode();
    version[0..2].copy_from_slice(&2_u16.to_be_bytes());
    assert_eq!(
        EpochSnapshotAnchor::from_bytes(&version),
        Err(EpochSnapshotAnchorError::UnsupportedVersion(2))
    );

    let mut origin = anchor(EpochSnapshotAnchorOrigin::Genesis).encode();
    origin[162] = 2;
    assert_eq!(
        EpochSnapshotAnchor::from_bytes(&origin),
        Err(EpochSnapshotAnchorError::UnsupportedOrigin(2))
    );
}
