use super::*;
use tenrai_primitives::Hash384;

fn hash(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

#[test]
fn opaque_bytes_round_trip_without_exposing_entry_fields() {
    let entry =
        Tsp2PrivateNoteLogEntry::new(hash(31), hash(32), tsp2_test_creation_lineage(31)).unwrap();
    let adapter = Tsp2PrivateNoteLogEntryBytes::from_entry(entry);

    assert_eq!(adapter.canonical_bytes(), entry.canonical_bytes());
    assert_eq!(
        Tsp2PrivateNoteLogEntryBytes::from_canonical_bytes(adapter.canonical_bytes()),
        Ok(adapter.clone())
    );
    assert_eq!(adapter.entry(), entry);
    assert_eq!(
        format!("{adapter:?}"),
        "Tsp2PrivateNoteLogEntryBytes(<canonical local bytes>)"
    );
}

#[test]
fn opaque_bytes_reject_malformed_or_zero_entries() {
    assert_eq!(
        Tsp2PrivateNoteLogEntryBytes::from_canonical_bytes(
            &[0; TSP2_PRIVATE_NOTE_LOG_ENTRY_BYTES - 1]
        ),
        Err(Tsp2PrivateNoteLogEntryBytesError::WrongLength)
    );

    let mut zero_note =
        Tsp2PrivateNoteLogEntry::new(hash(41), hash(42), tsp2_test_creation_lineage(41))
            .unwrap()
            .canonical_bytes();
    zero_note[..48].fill(0);
    assert_eq!(
        Tsp2PrivateNoteLogEntryBytes::from_canonical_bytes(&zero_note),
        Err(Tsp2PrivateNoteLogEntryBytesError::InvalidCanonicalBytes)
    );
}

#[test]
fn opaque_bytes_retain_and_reject_tampered_lineage() {
    let entry =
        Tsp2PrivateNoteLogEntry::new(hash(51), hash(52), tsp2_test_creation_lineage(53)).unwrap();
    let adapter = Tsp2PrivateNoteLogEntryBytes::from_entry(entry);
    let mut bytes = adapter.canonical_bytes().to_vec();

    // Mutating a canonical lineage field produces distinct opaque bytes;
    // the authenticated log/tree state rejects substitution separately.
    bytes[98] ^= 0x80;
    let altered = Tsp2PrivateNoteLogEntryBytes::from_canonical_bytes(&bytes).unwrap();
    assert_ne!(altered, adapter);
    assert_ne!(altered.entry(), entry);

    bytes[96] ^= 0x80;
    assert_eq!(
        Tsp2PrivateNoteLogEntryBytes::from_canonical_bytes(&bytes),
        Err(Tsp2PrivateNoteLogEntryBytesError::InvalidCanonicalBytes)
    );
}
