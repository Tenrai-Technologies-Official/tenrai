use super::*;

fn rules() -> RuleSchedule {
    crate::rocks::epoch_snapshot_tests::profile().into()
}

#[test]
fn a_header_of_the_wrong_length_is_rejected() {
    assert_eq!(
        RetainedWork::decode(Hash384([1; 48]), &[0; 8], &[], rules()).unwrap_err(),
        RetainedWorkError::HeaderLength
    );
    assert_eq!(
        RetainedWork::decode(
            Hash384([1; 48]),
            &vec![0; RETAINED_HEADER_BYTES + 1],
            &[],
            rules()
        )
        .unwrap_err(),
        RetainedWorkError::HeaderLength
    );
}

#[test]
fn the_stored_header_carries_its_registration_height() {
    assert_eq!(RETAINED_HEADER_BYTES, 8 + WORK_HEADER_BYTES);
}

#[test]
fn a_header_that_does_not_decode_is_rejected() {
    let error = RetainedWork::decode(
        Hash384([1; 48]),
        &vec![0; RETAINED_HEADER_BYTES],
        &[],
        rules(),
    )
    .unwrap_err();
    assert!(
        matches!(error, RetainedWorkError::Header(_)),
        "an all-zero header is not a canonical work header: {error}"
    );
}
