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

#[test]
fn export_spills_full_cuts_in_id_order_and_rejects_conflicts() {
    use std::io::Read;
    let dir = std::env::temp_dir().join(format!("tenrai-cuts-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let unit = 1024 * 1024;
    let limits = BootstrapContinuationLimits::new(33, 48, unit, 34 * unit as u64).unwrap();
    let mut records =
        ContinuationRecords::new(limits, SnapshotStateNodeLimits::new(1, 1).unwrap()).unwrap();
    records.directory = Some(dir.clone());
    let kind = BootstrapContinuationRecordKind::CertifiedCut;
    for i in (0..33u8).rev() {
        records
            .insert(kind, Hash384([i; 48]), vec![i; unit])
            .unwrap();
    }
    records
        .insert(kind, Hash384([0; 48]), vec![0; unit])
        .unwrap();
    assert!(matches!(
        records.insert(kind, Hash384([0; 48]), vec![9; unit]),
        Err(BootstrapContinuationExportError::RecordConflict { .. })
    ));
    let continuation = records.finish().unwrap();
    assert!(continuation.records()[0].is_stored());
    assert!(continuation.resident_bytes() < crate::ContinuationBlob::MEMORY_LIMIT);
    let path = dir.join("continuation.bin");
    continuation
        .write_to(std::fs::File::create_new(&path).unwrap())
        .unwrap();
    let mut i = 0;
    let reader = std::io::BufReader::new(std::fs::File::open(&path).unwrap());
    let summary =
        BootstrapContinuation::scan(reader, continuation.encoded_bytes(), limits, |record| {
            assert_eq!(record.key(), [i; 48]);
            assert!(record.value()?.iter().all(|b| *b == i));
            i += 1;
            Ok(())
        })
        .unwrap();
    assert_eq!(i, 33);
    assert_eq!(summary.commitment, continuation.commitment());
    let mut contents = std::fs::File::open(&path).unwrap();
    let mut prefix = [0; 2];
    contents.read_exact(&mut prefix).unwrap();
    assert_eq!(prefix, [0, 2]);
    drop(contents);
    drop(continuation);
    std::fs::remove_file(path).unwrap();
    std::fs::remove_dir(dir).unwrap();
}
