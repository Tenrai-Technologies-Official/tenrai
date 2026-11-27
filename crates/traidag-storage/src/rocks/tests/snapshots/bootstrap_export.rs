use super::*;

fn continuation_limits(bytes: u64) -> BootstrapContinuationLimits {
    BootstrapContinuationLimits::new(4, 48, 64, bytes).unwrap()
}

#[test]
fn records_reject_the_continuation_budget_before_retaining_a_value() {
    let mut records = ContinuationRecords::new(
        continuation_limits(64),
        SnapshotStateNodeLimits::new(4, 64).unwrap(),
    )
    .unwrap();
    records
        .insert(
            BootstrapContinuationRecordKind::CertifiedCut,
            Hash384([1; 48]),
            vec![1],
        )
        .unwrap();

    assert!(matches!(
        records.insert(
            BootstrapContinuationRecordKind::DaaState,
            Hash384([2; 48]),
            vec![2],
        ),
        Err(BootstrapContinuationExportError::Continuation(
            BootstrapContinuationError::ByteLimit
        ))
    ));
    assert_eq!(records.records.len(), 1);
}

#[test]
fn state_node_budget_is_enforced_before_copying_a_delta_node() {
    let mut records = ContinuationRecords::new(
        continuation_limits(512),
        SnapshotStateNodeLimits::new(1, 1).unwrap(),
    )
    .unwrap();
    records
        .insert_copy(
            BootstrapContinuationRecordKind::StateNode,
            Hash384([1; 48]),
            &[1],
        )
        .unwrap();

    assert!(matches!(
        records.insert_copy(
            BootstrapContinuationRecordKind::StateNode,
            Hash384([2; 48]),
            &[2],
        ),
        Err(BootstrapContinuationExportError::SnapshotNode(
            SnapshotStateNodeError::NodeLimit
        ))
    ));
    assert_eq!(records.records.len(), 1);
    assert_eq!(records.state_node_count, 1);
    assert_eq!(records.state_node_bytes, 1);
}

#[test]
fn state_node_byte_budget_is_aggregate() {
    let mut records = ContinuationRecords::new(
        continuation_limits(512),
        SnapshotStateNodeLimits::new(2, 1).unwrap(),
    )
    .unwrap();
    records
        .insert_copy(
            BootstrapContinuationRecordKind::StateNode,
            Hash384([1; 48]),
            &[1],
        )
        .unwrap();

    assert!(matches!(
        records.insert_copy(
            BootstrapContinuationRecordKind::StateNode,
            Hash384([2; 48]),
            &[2],
        ),
        Err(BootstrapContinuationExportError::SnapshotNode(
            SnapshotStateNodeError::ByteLimit
        ))
    ));
    assert_eq!(records.records.len(), 1);
    assert_eq!(records.state_node_count, 1);
    assert_eq!(records.state_node_bytes, 1);
}

#[test]
fn physical_memory_pressure_refuses_a_legal_record_before_retaining_it() {
    let mut records = ContinuationRecords::new(
        continuation_limits(512),
        SnapshotStateNodeLimits::new(4, 64).unwrap(),
    )
    .unwrap();
    records.admission = BootstrapMetadataReservation::for_test(16 * 1024 * 1024);
    assert!(matches!(
        records.insert_copy(
            BootstrapContinuationRecordKind::StateNode,
            Hash384([1; 48]),
            &[1]
        ),
        Err(BootstrapContinuationExportError::MetadataAdmission(
            BootstrapMetadataAdmissionError::Busy
        ))
    ));
    assert!(records.records.is_empty());
    assert_eq!(
        records.encoded_bytes,
        BootstrapContinuation::initial_encoded_bytes()
    );
    assert_eq!(records.state_node_count, 0);
}
