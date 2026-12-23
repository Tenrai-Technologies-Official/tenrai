use super::{
    BOOTSTRAP_CONTINUATION_FORMAT_V2, BootstrapContinuation, BootstrapContinuationError,
    BootstrapContinuationLimits, BootstrapContinuationRecord, BootstrapContinuationRecordKind,
};

fn limits() -> BootstrapContinuationLimits {
    BootstrapContinuationLimits::new(8, 32, 128, 1_024).unwrap()
}

fn record(
    kind: BootstrapContinuationRecordKind,
    key: &[u8],
    value: &[u8],
) -> BootstrapContinuationRecord {
    BootstrapContinuationRecord::new(kind, key.to_vec(), value.to_vec())
}

#[test]
fn continuation_round_trips_with_a_stable_commitment() {
    let continuation = BootstrapContinuation::new(
        vec![
            record(
                BootstrapContinuationRecordKind::CertifiedCut,
                b"cut-10",
                b"cut",
            ),
            record(BootstrapContinuationRecordKind::DaaState, b"daa-10", b"daa"),
            record(
                BootstrapContinuationRecordKind::RetainedWork,
                b"work-a",
                b"work",
            ),
        ],
        limits(),
    )
    .unwrap();

    let encoded = continuation.encode().unwrap();
    let decoded = BootstrapContinuation::decode(&encoded, limits()).unwrap();

    assert_eq!(decoded, continuation);
    assert_eq!(decoded.encoded_bytes(), encoded.len() as u64);
    assert_eq!(decoded.format(), BOOTSTRAP_CONTINUATION_FORMAT_V2);
    assert_eq!(decoded.commitment(), continuation.commitment());
}

#[test]
fn continuation_rejects_ambiguous_or_unbounded_records() {
    assert_eq!(
        BootstrapContinuation::new(
            vec![
                record(
                    BootstrapContinuationRecordKind::CertifiedCut,
                    b"same",
                    b"one"
                ),
                record(
                    BootstrapContinuationRecordKind::CertifiedCut,
                    b"same",
                    b"two"
                ),
            ],
            limits(),
        ),
        Err(BootstrapContinuationError::NonCanonicalOrder)
    );
    assert_eq!(
        BootstrapContinuation::new(
            vec![record(
                BootstrapContinuationRecordKind::CertifiedCut,
                b"key",
                &[0; 129],
            )],
            limits(),
        ),
        Err(BootstrapContinuationError::ValueLimit)
    );
}

#[test]
fn continuation_rejects_noncanonical_wire_forms() {
    let mut duplicate = Vec::new();
    duplicate.extend_from_slice(&BOOTSTRAP_CONTINUATION_FORMAT_V2.to_be_bytes());
    duplicate.extend_from_slice(&2_u32.to_be_bytes());
    for value in [b"one".as_slice(), b"two".as_slice()] {
        duplicate.push(BootstrapContinuationRecordKind::CertifiedCut.as_byte());
        duplicate.extend_from_slice(&4_u32.to_be_bytes());
        duplicate.extend_from_slice(b"same");
        duplicate.extend_from_slice(&(value.len() as u32).to_be_bytes());
        duplicate.extend_from_slice(value);
    }
    assert_eq!(
        BootstrapContinuation::decode(&duplicate, limits()),
        Err(BootstrapContinuationError::NonCanonicalOrder)
    );

    let mut unknown = Vec::new();
    unknown.extend_from_slice(&BOOTSTRAP_CONTINUATION_FORMAT_V2.to_be_bytes());
    unknown.extend_from_slice(&1_u32.to_be_bytes());
    unknown.push(255);
    unknown.extend_from_slice(&1_u32.to_be_bytes());
    unknown.push(b'k');
    unknown.extend_from_slice(&1_u32.to_be_bytes());
    unknown.push(b'v');
    assert_eq!(
        BootstrapContinuation::decode(&unknown, limits()),
        Err(BootstrapContinuationError::RecordKind(255))
    );

    let mut impossible = Vec::new();
    impossible.extend_from_slice(&BOOTSTRAP_CONTINUATION_FORMAT_V2.to_be_bytes());
    impossible.extend_from_slice(&8_u32.to_be_bytes());
    assert_eq!(
        BootstrapContinuation::decode(&impossible, limits()),
        Err(BootstrapContinuationError::RecordEncoding)
    );
}

#[test]
fn continuation_rejects_the_previous_format() {
    assert_eq!(
        BootstrapContinuation::decode(&1_u16.to_be_bytes(), limits()),
        Err(BootstrapContinuationError::Format(1))
    );
}

#[test]
fn record_commitments_include_the_record_kind_and_boundaries() {
    let first = record(BootstrapContinuationRecordKind::CertifiedCut, b"a", b"bc");
    let second = record(BootstrapContinuationRecordKind::CertifiedCut, b"ab", b"c");
    let third = record(BootstrapContinuationRecordKind::DaaState, b"a", b"bc");

    assert_ne!(first.commitment().unwrap(), second.commitment().unwrap());
    assert_ne!(first.commitment().unwrap(), third.commitment().unwrap());
}

#[test]
fn append_admission_matches_the_continuation_byte_budget() {
    let limits = BootstrapContinuationLimits::new(2, 8, 8, 17).unwrap();
    let first = limits
        .admit_append(0, BootstrapContinuation::initial_encoded_bytes(), 1, 1)
        .unwrap();

    assert_eq!(first, 17);
    assert_eq!(
        limits.admit_append(1, first, 1, 1),
        Err(BootstrapContinuationError::ByteLimit)
    );
    assert_eq!(
        limits.admit_append(2, BootstrapContinuation::initial_encoded_bytes(), 1, 1),
        Err(BootstrapContinuationError::RecordLimit)
    );
}
