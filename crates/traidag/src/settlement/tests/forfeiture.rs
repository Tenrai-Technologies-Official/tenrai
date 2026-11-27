use super::*;

fn record() -> SlashForfeitureRecord {
    SlashForfeitureRecord::new(
        Hash384([1; 48]),
        Hash384([9; 48]),
        Hash384([2; 48]),
        8,
        10,
        14,
        Hash384([3; 48]),
        2,
        500,
    )
    .unwrap()
}

#[test]
fn record_round_trip_is_canonical() {
    let record = record();
    assert_eq!(
        SlashForfeitureRecord::from_bytes(&record.to_bytes()),
        Ok(record)
    );
}

#[test]
fn retirement_cannot_precede_application() {
    assert_eq!(
        SlashForfeitureRecord::new(
            Hash384([1; 48]),
            Hash384([9; 48]),
            Hash384([2; 48]),
            8,
            10,
            10,
            Hash384([3; 48]),
            2,
            500,
        ),
        Err(SlashForfeitureRecordError::RetirementOrder)
    );
}
