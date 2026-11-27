use super::*;

fn id(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

fn record(outcome: FinalizedTransactionOutcome) -> FinalizedTransactionRecord {
    FinalizedTransactionRecord::new(
        id(1),
        FinalizedTransactionLocation::new(5, id(2), id(3), id(4), id(5)),
        outcome,
    )
}

#[test]
fn binary_record_round_trips_and_binds_its_primary_key() {
    let record = record(FinalizedTransactionOutcome::Applied).with_fee(21_626);
    let encoded = record.encode();
    assert_eq!(encoded.len(), FINALIZED_TRANSACTION_LOCATION_BYTES);
    assert_eq!(FinalizedTransactionRecord::decode(&encoded), Ok(record));
    assert_ne!(record.index_value(), Hash384::ZERO);
}

#[test]
fn decoder_rejects_unknown_versions_and_outcomes() {
    let mut encoded = record(FinalizedTransactionOutcome::Conflict).encode();
    encoded[0] = 2;
    encoded[1] = 0;
    assert_eq!(
        FinalizedTransactionRecord::decode(&encoded),
        Err(FinalizedTransactionRecordError::UnsupportedVersion(512))
    );

    let mut encoded = record(FinalizedTransactionOutcome::Conflict).encode();
    encoded[2] = 99;
    assert_eq!(
        FinalizedTransactionRecord::decode(&encoded),
        Err(FinalizedTransactionRecordError::Outcome(99))
    );
}

#[test]
fn first_canonical_receipt_is_not_overwritten_by_a_later_duplicate() {
    let mut merged = BTreeMap::new();
    let first = ReceiptChoice {
        work_id: id(9),
        outcome: FinalizedTransactionOutcome::Expired,
        fee_atoms: 0,
    };
    let later = ReceiptChoice {
        work_id: id(8),
        outcome: FinalizedTransactionOutcome::Conflict,
        fee_atoms: 0,
    };
    merged.entry(id(1)).or_insert(first);
    merged.entry(id(1)).or_insert(later);

    let choice = merged[&id(1)];
    assert_eq!(choice.outcome, FinalizedTransactionOutcome::Expired);
    assert_eq!(choice.work_id, id(9));
}
