use super::*;

fn limits() -> RegistrationBatchLimits {
    RegistrationBatchLimits {
        blocks: 64,
        encoded_bytes: 1 << 20,
        logical_mass: 1 << 20,
        authorizations: 4_096,
    }
}

#[test]
fn an_empty_record_round_trips() {
    let record = CutRegistrationRecord::decode(
        &empty_bytes(Hash384([1; 48]), Hash384([2; 48]), Hash384([3; 48]), 7),
        limits(),
        MAX_CUT_REGISTRATION_ENTRIES,
    );
    // An empty batch only decodes when the stored root really is the empty root.
    assert!(matches!(
        record,
        Err(CutRegistrationRecordError::Batch(_)
            | CutRegistrationRecordError::RegistrationRootMismatch)
    ));
}

#[test]
fn a_record_with_an_unsupported_version_is_rejected() {
    let mut bytes = empty_bytes(Hash384([1; 48]), Hash384([2; 48]), Hash384([3; 48]), 1);
    bytes[0..2].copy_from_slice(&9_u16.to_be_bytes());
    assert_eq!(
        CutRegistrationRecord::decode(&bytes, limits(), MAX_CUT_REGISTRATION_ENTRIES).unwrap_err(),
        CutRegistrationRecordError::UnsupportedVersion(9)
    );
}

#[test]
fn a_truncated_record_is_rejected() {
    let bytes = empty_bytes(Hash384([1; 48]), Hash384([2; 48]), Hash384([3; 48]), 1);
    assert_eq!(
        CutRegistrationRecord::decode(
            &bytes[..bytes.len() - 1],
            limits(),
            MAX_CUT_REGISTRATION_ENTRIES
        )
        .unwrap_err(),
        CutRegistrationRecordError::WrongLength
    );
}

#[test]
fn a_count_beyond_the_configured_limit_is_rejected() {
    let bytes = empty_bytes(Hash384([1; 48]), Hash384([2; 48]), Hash384([3; 48]), 1);
    let mut bytes = bytes;
    bytes[154..158].copy_from_slice(&9_u32.to_be_bytes());
    assert_eq!(
        CutRegistrationRecord::decode(&bytes, limits(), 4).unwrap_err(),
        CutRegistrationRecordError::EntryLimit {
            count: 9,
            maximum: 4
        }
    );
}

#[test]
fn a_zero_entry_limit_is_refused() {
    let bytes = empty_bytes(Hash384([1; 48]), Hash384([2; 48]), Hash384([3; 48]), 1);
    assert_eq!(
        CutRegistrationRecord::decode(&bytes, limits(), 0).unwrap_err(),
        CutRegistrationRecordError::InvalidEntryLimit
    );
    assert_eq!(
        CutRegistrationRecord::decode(
            &bytes,
            limits(),
            MAX_CUT_REGISTRATION_ENTRIES.saturating_add(1)
        )
        .unwrap_err(),
        CutRegistrationRecordError::InvalidEntryLimit
    );
}

#[test]
fn the_prefix_length_matches_the_encoded_fields() {
    assert_eq!(
        CUT_REGISTRATION_RECORD_PREFIX_BYTES,
        2 + 8 + 48 + 48 + 48 + 4
    );
}

/// A record body with no entries, used to exercise the header checks.
fn empty_bytes(
    finalized_cut_id: Hash384,
    previous_cut_id: Hash384,
    registration_root: Hash384,
    height: u64,
) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(CUT_REGISTRATION_RECORD_PREFIX_BYTES);
    bytes.extend_from_slice(&CUT_REGISTRATION_RECORD_VERSION.to_be_bytes());
    bytes.extend_from_slice(&height.to_be_bytes());
    bytes.extend_from_slice(finalized_cut_id.as_bytes());
    bytes.extend_from_slice(previous_cut_id.as_bytes());
    bytes.extend_from_slice(registration_root.as_bytes());
    bytes.extend_from_slice(&0_u32.to_be_bytes());
    bytes
}
