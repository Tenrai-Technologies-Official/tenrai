//! The canonical bytes of one note-log entry.

use super::private_note_log::Tsp2PrivateNoteLogEntry;
#[cfg(test)]
use super::tsp2_test_creation_lineage;
use core::fmt;
use thiserror::Error;

/// Fixed width of one opaque canonical TSP-2 private-note-log entry.
pub use super::private_note_log::TSP2_PRIVATE_NOTE_LOG_ENTRY_BYTES;

/// Canonical but opaque local bytes for one TSP-2 private-note-log entry.
///
/// Construction establishes only structural validity. these
/// bytes do not prove that a separately retained capsule belongs to the entry
/// or that either object is part of an authenticated finalized state.
#[derive(Clone, Eq, PartialEq)]
pub struct Tsp2PrivateNoteLogEntryBytes([u8; TSP2_PRIVATE_NOTE_LOG_ENTRY_BYTES]);

impl fmt::Debug for Tsp2PrivateNoteLogEntryBytes {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Tsp2PrivateNoteLogEntryBytes(<canonical local bytes>)")
    }
}

/// Failures while handling opaque TSP-2 private-note-log entry bytes.
#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum Tsp2PrivateNoteLogEntryBytesError {
    #[error("TSP-2 private-note-log entry bytes have the wrong length")]
    WrongLength,
    #[error("TSP-2 private-note-log entry bytes are not structurally canonical")]
    InvalidCanonicalBytes,
}

impl Tsp2PrivateNoteLogEntryBytes {
    /// Parses one structurally canonical local entry without authenticating it.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, Tsp2PrivateNoteLogEntryBytesError> {
        if bytes.len() != TSP2_PRIVATE_NOTE_LOG_ENTRY_BYTES {
            return Err(Tsp2PrivateNoteLogEntryBytesError::WrongLength);
        }
        Tsp2PrivateNoteLogEntry::from_canonical_bytes(bytes)
            .map_err(|_| Tsp2PrivateNoteLogEntryBytesError::InvalidCanonicalBytes)?;
        let bytes = bytes
            .try_into()
            .map_err(|_| Tsp2PrivateNoteLogEntryBytesError::WrongLength)?;
        Ok(Self(bytes))
    }

    /// Returns the fixed-width canonical local bytes.
    pub fn canonical_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Reconstructs the internal entry only for core recovery code.
    ///
    /// Structural decoding alone does not authenticate persisted bytes. The recovery path must
    /// still bind the returned entry to a finality-selected note-tree root and the retained capsule
    /// before it may use it.
    pub(crate) fn entry(&self) -> Tsp2PrivateNoteLogEntry {
        Tsp2PrivateNoteLogEntry::from_canonical_bytes(&self.0)
            .expect("opaque TSP-2 private-note-log entry bytes were canonical at construction")
    }

    /// Wraps an internally derived entry for the opaque storage boundary.
    pub(crate) fn from_entry(entry: Tsp2PrivateNoteLogEntry) -> Self {
        Self(entry.canonical_bytes())
    }
}

#[cfg(test)]
mod tests;
