use super::*;
fn descriptor(segment: &SnapshotSegment) -> SegmentDescriptor {
    SegmentDescriptor::new(
        segment.namespace(),
        segment.index(),
        Hash384([7; 48]),
        segment.commitment(),
        u32::try_from(segment.bytes().len()).unwrap(),
    )
    .unwrap()
}

#[test]
fn segment_is_bound_to_its_descriptor_and_payload() {
    let segment =
        SnapshotSegment::new(SnapshotNamespace::Utxo, 3, b"snapshot state".to_vec()).unwrap();
    let descriptor = descriptor(&segment);

    assert_eq!(segment.require_descriptor(descriptor), Ok(()));
    assert_ne!(
        segment.commitment(),
        snapshot_segment_commitment(SnapshotNamespace::Utxo, 4, b"snapshot state").unwrap()
    );
}

#[test]
fn descriptor_mismatches_fail_before_snapshot_use() {
    let segment = SnapshotSegment::new(SnapshotNamespace::Utxo, 0, b"bytes".to_vec()).unwrap();
    let descriptor = descriptor(&segment);

    let wrong_namespace = SegmentDescriptor::new(
        SnapshotNamespace::Compute,
        0,
        Hash384([7; 48]),
        segment.commitment(),
        5,
    )
    .unwrap();
    assert_eq!(
        segment.require_descriptor(wrong_namespace),
        Err(SnapshotSegmentError::NamespaceMismatch)
    );

    let wrong_index = SegmentDescriptor::new(
        SnapshotNamespace::Utxo,
        1,
        Hash384([7; 48]),
        segment.commitment(),
        5,
    )
    .unwrap();
    assert_eq!(
        segment.require_descriptor(wrong_index),
        Err(SnapshotSegmentError::IndexMismatch)
    );

    let wrong_length = SegmentDescriptor::new(
        SnapshotNamespace::Utxo,
        0,
        Hash384([7; 48]),
        segment.commitment(),
        4,
    )
    .unwrap();
    assert_eq!(
        segment.require_descriptor(wrong_length),
        Err(SnapshotSegmentError::LengthMismatch)
    );

    let wrong_commitment = SegmentDescriptor::new(
        SnapshotNamespace::Utxo,
        0,
        Hash384([7; 48]),
        Hash384([99; 48]),
        5,
    )
    .unwrap();
    assert_eq!(
        segment.require_descriptor(wrong_commitment),
        Err(SnapshotSegmentError::CommitmentMismatch)
    );

    assert_eq!(descriptor.encoded_bytes(), 5);
}

#[test]
fn segment_limit_is_enforced_before_staging() {
    let oversized = vec![0_u8; MAX_SNAPSHOT_SEGMENT_BYTES as usize + 1];
    assert_eq!(
        SnapshotSegment::new(SnapshotNamespace::Daa, 0, oversized),
        Err(SnapshotSegmentError::TooLarge)
    );
    let oversized = vec![0_u8; MAX_SNAPSHOT_SEGMENT_BYTES as usize + 1];
    assert_eq!(
        snapshot_segment_commitment(SnapshotNamespace::Daa, 0, &oversized),
        Err(SnapshotSegmentError::TooLarge)
    );
}
