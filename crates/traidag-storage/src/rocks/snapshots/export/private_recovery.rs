use super::*;
use rocksdb::{IteratorMode, ReadOptions};
use tenrai_traidag::tsp2::{
    Tsp2NoteLogReplay, Tsp2NoteNullifier, snapshot_note_row_key, snapshot_spend_row_key,
};

impl TraiDagStore {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn private_recovery_frames(
        &self,
        namespace: SnapshotNamespace,
        private: Option<&Tsp2CommittedValues>,
        expected_spends: usize,
        locator: FinalizedStateLocator,
        view: Option<&ReadView<'_>>,
        push: &mut dyn FnMut(SnapshotFrame) -> Result<(), SnapshotExportError>,
    ) -> Result<(), SnapshotExportError> {
        let Some(private) = private else {
            return Ok(());
        };
        if namespace == SnapshotNamespace::PrivateNoteLog {
            let count = u64::try_from(private.note_count())
                .map_err(|_| SnapshotExportError::PrivateRecovery)?;
            let mut replay = Tsp2NoteLogReplay::default();
            for index in 0..count {
                let key = index.to_be_bytes();
                let entry = self
                    .get_value_uncached(schema::CF_TSP2_NOTE_ENTRY, &key, view)?
                    .ok_or(SnapshotExportError::PrivateRecovery)?;
                let capsule = self
                    .get_value_uncached(schema::CF_TSP2_CAPSULE, &key, view)?
                    .ok_or(SnapshotExportError::PrivateRecovery)?;
                let mut row = entry;
                row.extend_from_slice(&capsule);
                let key = snapshot_note_row_key(index);
                replay
                    .accept(self.identity.chain_id(), key, &row)
                    .map_err(|_| SnapshotExportError::PrivateRecovery)?;
                push(SnapshotFrame::new(
                    SnapshotFrameKind::DirectValue,
                    key,
                    row,
                )?)?;
            }
            if !private.holds_note_log(&replay) {
                return Err(SnapshotExportError::PrivateRecovery);
            }
            return Ok(());
        }
        if self
            .tsp2_rows_kept()
            .map_err(|_| SnapshotExportError::PrivateRecovery)?
            .first_spend_height
            != 0
        {
            return Err(SnapshotExportError::PrivateRecovery);
        }
        let column = self.cf(schema::CF_TSP2_NULLIFIER)?;
        let mut reads = ReadOptions::default();
        reads.fill_cache(false);
        if let Some(view) = view {
            view.apply(&mut reads);
        }
        let reader = StateNodeScanReader { store: self, view };
        let mut count = 0usize;
        for entry in self.db.iterator_cf_opt(&column, reads, IteratorMode::Start) {
            let (key, value) = entry.map_err(super::super::StoreError::from)?;
            let bytes: [u8; 9] = key
                .as_ref()
                .try_into()
                .map_err(|_| SnapshotExportError::PrivateRecovery)?;
            let height = u64::from_be_bytes(bytes[..8].try_into().expect("fixed height prefix"));
            if height > locator.height() {
                break;
            }
            if height == 0 {
                return Err(SnapshotExportError::PrivateRecovery);
            }
            let raw: [u8; 48] = value
                .as_ref()
                .try_into()
                .map_err(|_| SnapshotExportError::PrivateRecovery)?;
            let nullifier = Tsp2NoteNullifier::from_hash384(Hash384(raw))
                .map_err(|_| SnapshotExportError::PrivateRecovery)?;
            if !private
                .contains_nullifier(&reader, nullifier)
                .map_err(|_| SnapshotExportError::PrivateRecovery)?
            {
                return Err(SnapshotExportError::PrivateRecovery);
            }
            count += 1;
            if count > expected_spends {
                return Err(SnapshotExportError::PrivateRecovery);
            }
            push(SnapshotFrame::new(
                SnapshotFrameKind::DirectValue,
                snapshot_spend_row_key(height, bytes[8]),
                raw.to_vec(),
            )?)?;
        }
        if count != expected_spends {
            return Err(SnapshotExportError::PrivateRecovery);
        }
        Ok(())
    }
}
