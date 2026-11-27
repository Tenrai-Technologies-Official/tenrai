//! Compact private recovery rows authenticated by a finalized snapshot.

use super::Tsp2PrivateNoteLogEntryBytes;
use super::capsule::{TSP2_CAPSULE_BYTES, Tsp2Capsule, Tsp2CapsuleContext};
use super::note_opening::Tsp2NoteCommitmentContext;
use super::private_note_log::{TSP2_PRIVATE_NOTE_LOG_ENTRY_BYTES, Tsp2PrivateNoteLogState};
use tenrai_primitives::Hash384;
use thiserror::Error;

/// Fixed width of one note entry and its exact encrypted capsule.
pub const TSP2_SNAPSHOT_NOTE_ROW_BYTES: usize =
    TSP2_PRIVATE_NOTE_LOG_ENTRY_BYTES + TSP2_CAPSULE_BYTES;

/// The key of a contiguous note row.
pub fn snapshot_note_row_key(index: u64) -> Hash384 {
    let mut key = [0; 48];
    key[..8].copy_from_slice(&index.to_be_bytes());
    Hash384(key)
}

/// The key of a raw spend row. The root authenticates its nullifier, not its local height.
pub fn snapshot_spend_row_key(height: u64, position: u8) -> Hash384 {
    let mut key = [0; 48];
    key[..8].copy_from_slice(&height.to_be_bytes());
    key[8] = position;
    Hash384(key)
}

/// Failure of a complete compact note-log replay.
#[derive(Debug, Error)]
#[error("snapshot private note row is missing, disordered or malformed")]
pub struct Tsp2NoteLogReplayError;

/// A constant-frontier replay; no note, capsule, secret or proof is retained here.
#[derive(Clone, Debug)]
pub struct Tsp2NoteLogReplay {
    state: Tsp2PrivateNoteLogState,
}

impl Default for Tsp2NoteLogReplay {
    fn default() -> Self {
        Self {
            state: Tsp2PrivateNoteLogState::empty(),
        }
    }
}

impl Tsp2NoteLogReplay {
    /// Checks the next canonical row and returns the only index it may occupy.
    pub fn accept(
        &mut self,
        chain_id: Hash384,
        key: Hash384,
        row: &[u8],
    ) -> Result<u64, Tsp2NoteLogReplayError> {
        let index = u64::try_from(self.state.cursor()).map_err(|_| Tsp2NoteLogReplayError)?;
        if key != snapshot_note_row_key(index) || row.len() != TSP2_SNAPSHOT_NOTE_ROW_BYTES {
            return Err(Tsp2NoteLogReplayError);
        }
        let (entry, capsule) = row.split_at(TSP2_PRIVATE_NOTE_LOG_ENTRY_BYTES);
        let entry = Tsp2PrivateNoteLogEntryBytes::from_canonical_bytes(entry)
            .map_err(|_| Tsp2NoteLogReplayError)?;
        let capsule =
            Tsp2Capsule::from_canonical_bytes(capsule).map_err(|_| Tsp2NoteLogReplayError)?;
        let suite = capsule
            .creation_suite_binding_digest()
            .map_err(|_| Tsp2NoteLogReplayError)?;
        let creation = Tsp2NoteCommitmentContext::from_captured_namespace(chain_id, suite)
            .map_err(|_| Tsp2NoteLogReplayError)?;
        let entry = entry.entry();
        let context = Tsp2CapsuleContext::new(creation, entry.note_commitment())
            .map_err(|_| Tsp2NoteLogReplayError)?;
        if capsule
            .digest(context)
            .map_err(|_| Tsp2NoteLogReplayError)?
            != entry.capsule_digest()
        {
            return Err(Tsp2NoteLogReplayError);
        }
        self.state
            .append(entry)
            .map_err(|_| Tsp2NoteLogReplayError)?;
        Ok(index)
    }

    pub(crate) fn matches_empty(&self) -> bool {
        self.state == Tsp2PrivateNoteLogState::empty()
    }

    pub(crate) fn matches(&self, state: &Tsp2PrivateNoteLogState) -> bool {
        &self.state == state
    }
}

#[cfg(test)]
mod tests;
