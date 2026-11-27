use super::*;
use tenrai_traidag::{SnapshotNamespace, tsp2::TSP2_PRIVATE_NOTE_LOG_ENTRY_BYTES};

pub(super) fn append_private_recovery_row<W: RecoveryWrite>(
    writer: &mut W,
    namespace: SnapshotNamespace,
    key: Hash384,
    row: &[u8],
    snapshot_height: u64,
) -> Result<(), BootstrapInstallError> {
    match namespace {
        SnapshotNamespace::PrivateNoteLog => {
            let index: [u8; 8] = key.as_bytes()[..8]
                .try_into()
                .map_err(|_| BootstrapInstallError::StateMismatch)?;
            if row.len() <= TSP2_PRIVATE_NOTE_LOG_ENTRY_BYTES {
                return Err(BootstrapInstallError::StateMismatch);
            }
            let (entry, capsule) = row.split_at(TSP2_PRIVATE_NOTE_LOG_ENTRY_BYTES);
            writer.put(schema::CF_TSP2_NOTE_ENTRY, &index, entry)?;
            writer.put(schema::CF_TSP2_CAPSULE, &index, capsule)?;
        }
        SnapshotNamespace::PrivateSpendLog => {
            let index = &key.as_bytes()[..9];
            writer.put(schema::CF_TSP2_NULLIFIER, index, row)?;
            let raw: [u8; 48] = row
                .try_into()
                .map_err(|_| BootstrapInstallError::StateMismatch)?;
            let nullifier = tenrai_traidag::tsp2::Tsp2NoteNullifier::from_hash384(Hash384(raw))
                .map_err(|_| BootstrapInstallError::StateMismatch)?;
            let key = tenrai_traidag::tsp2::Tsp2NullifierKeyRootCheck::key_of(nullifier);
            writer.put(
                schema::CF_TSP2_NULLIFIER_KEYS,
                &super::super::tsp2_nullifier_keys::index_key(key),
                &snapshot_height.to_be_bytes(),
            )?;
        }
        _ => return Err(BootstrapInstallError::StateMismatch),
    }
    Ok(())
}
