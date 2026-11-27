use super::*;
use crate::StoreIdentity;
use crate::rocks::test_support::{remove_test_directory, test_directory};
use tenrai_traidag::{
    SnapshotNamespace,
    tsp2::{
        TSP2_PRIVATE_NOTE_LOG_ENTRY_BYTES, Tsp2PrivateNoteLogEntryBytes, snapshot_note_row_key,
    },
};

fn identity() -> StoreIdentity {
    StoreIdentity::new(Hash384([11; 48]), Hash384([12; 48]), Hash384([13; 48])).unwrap()
}

// Structurally valid storage-codec data, not a fabricated consensus or membership proof.
fn row(marker: u8) -> (Tsp2PrivateNoteLogEntryBytes, Vec<u8>, Vec<u8>) {
    let mut bytes = vec![marker; TSP2_PRIVATE_NOTE_LOG_ENTRY_BYTES];
    bytes[96..98].copy_from_slice(&1_u16.to_be_bytes());
    bytes[98..106].copy_from_slice(&1_u64.to_be_bytes());
    let entry = Tsp2PrivateNoteLogEntryBytes::from_canonical_bytes(&bytes).unwrap();
    let capsule = vec![marker.wrapping_add(1); 2_048];
    let mut combined = bytes;
    combined.extend_from_slice(&capsule);
    (entry, capsule, combined)
}

fn write_rows(store: &TraiDagStore, bounded: bool) {
    if bounded {
        let mut writer = BoundedRecoveryWriteBatch::new(store);
        for (index, marker) in [(0, 41), (1, 42)] {
            append_private_recovery_row(
                &mut writer,
                SnapshotNamespace::PrivateNoteLog,
                snapshot_note_row_key(index),
                &row(marker).2,
                9,
            )
            .unwrap();
            // Exercise distinct physical batches while preserving the same framing policy.
            writer.flush().unwrap();
        }
        writer.finish().unwrap();
    } else {
        let mut batch = WriteBatch::default();
        let mut writer = RecoveryWriteBatch::new(store, &mut batch);
        for (index, marker) in [(0, 41), (1, 42)] {
            append_private_recovery_row(
                &mut writer,
                SnapshotNamespace::PrivateNoteLog,
                snapshot_note_row_key(index),
                &row(marker).2,
                9,
            )
            .unwrap();
        }
        store.write_sync(batch).unwrap();
    }
}

fn assert_notes(store: &TraiDagStore, masked: bool) {
    for (index, marker) in [(0_u64, 41), (1, 42)] {
        let (entry, capsule, _) = row(marker);
        let note = store.tsp2_note(index).unwrap().unwrap();
        assert_eq!(note.entry, entry);
        assert_eq!(note.capsule, capsule);
        let key = index.to_be_bytes();
        let raw = store
            .db
            .get_cf(&store.cf(schema::CF_TSP2_CAPSULE).unwrap(), key)
            .unwrap()
            .unwrap();
        if masked {
            assert_ne!(raw, capsule);
        } else {
            assert_eq!(raw, capsule);
        }
        // A clear family must remain clear even in a masked destination.
        let raw = store
            .db
            .get_cf(&store.cf(schema::CF_TSP2_NOTE_ENTRY).unwrap(), key)
            .unwrap()
            .unwrap();
        assert_eq!(raw, entry.canonical_bytes());
    }
}

fn roundtrip(bounded: bool) {
    for masked in [false, true] {
        let path = test_directory("bootstrap-private-capsule-mask");
        let open = || {
            if masked {
                TraiDagStore::open_masked(&path, identity(), [17; 32]).unwrap()
            } else {
                TraiDagStore::open(&path, identity()).unwrap()
            }
        };
        let store = open();
        write_rows(&store, bounded);
        assert_notes(&store, masked);
        drop(store);
        let reopened = open();
        assert_notes(&reopened, masked);
        drop(reopened);
        remove_test_directory(path);
    }
}

#[test]
fn buffered_private_recovery_keeps_capsules_readable_after_a_masked_restart() {
    roundtrip(false);
}

#[test]
fn bounded_private_recovery_keeps_capsules_readable_after_a_masked_restart() {
    roundtrip(true);
}

#[test]
fn a_recovered_private_capsule_cannot_be_substituted_or_tampered_after_restart() {
    let path = test_directory("bootstrap-private-capsule-tamper");
    let store = TraiDagStore::open_masked(&path, identity(), [17; 32]).unwrap();
    write_rows(&store, true);
    let column = store.cf(schema::CF_TSP2_CAPSULE).unwrap();
    let first = store
        .db
        .get_cf(&column, 0_u64.to_be_bytes())
        .unwrap()
        .unwrap();
    let mut second = store
        .db
        .get_cf(&column, 1_u64.to_be_bytes())
        .unwrap()
        .unwrap();
    // A well-formed frame from a different leaf cannot authenticate under this leaf's key.
    let mut batch = WriteBatch::default();
    batch.put_cf(&column, 1_u64.to_be_bytes(), first);
    second[9] ^= 1;
    batch.put_cf(&column, 0_u64.to_be_bytes(), second);
    store.write_sync(batch).unwrap();
    drop(column);
    drop(store);
    let reopened = TraiDagStore::open_masked(&path, identity(), [17; 32]).unwrap();
    for index in [0, 1] {
        assert!(matches!(
            reopened.tsp2_note(index),
            Err(super::super::super::Tsp2RowError::Store(
                StoreError::LocalMaskedValue
            ))
        ));
    }
    drop(reopened);
    remove_test_directory(path);
}
