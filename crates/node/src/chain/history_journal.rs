use crate::chain::snapshot_slot::SLOT_ID_BYTES;
use std::{
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};
use tenrai_platform::{install_file_atomically, replace_file_atomically};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use tenrai_traidag::{
    DecodedFinalizedHeadRecord, FINALIZED_HEAD_RECORD_BYTES, FinalizedHead, GenesisDescriptor,
    RuleSchedule,
};
use thiserror::Error;

pub(crate) const HISTORY_JOURNAL_FILE: &str = "traidag.history-check";
const HISTORY_JOURNAL_TEMPORARY_FILE: &str = ".traidag.history-check.tmp";
const MAGIC: &[u8] = b"TRAI_HISTORY_CHECK_JOURNAL";
const CHECKSUM_DOMAIN: &[u8] = b"TRAI_HISTORY_CHECK_JOURNAL_CHECKSUM";
const RESERVED_BYTES: usize = 7;
pub(crate) const HISTORY_JOURNAL_RECORD_BYTES: usize =
    MAGIC.len() + 1 + RESERVED_BYTES + SLOT_ID_BYTES + 48 + FINALIZED_HEAD_RECORD_BYTES + 48;

const PHASE_OFFSET: usize = MAGIC.len();
const SLOT_ID_OFFSET: usize = PHASE_OFFSET + 1 + RESERVED_BYTES;
const GENESIS_ID_OFFSET: usize = SLOT_ID_OFFSET + SLOT_ID_BYTES;
const ANCHOR_HEAD_OFFSET: usize = GENESIS_ID_OFFSET + 48;
const CHECKSUM_OFFSET: usize = ANCHOR_HEAD_OFFSET + FINALIZED_HEAD_RECORD_BYTES;

/// How far the replay from genesis has come for a node that started from a snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub(crate) enum HistoryCheckPhase {
    /// The history store replays from genesis; nothing in it counts as checked yet.
    Replaying = 1,
    /// The replay reached the snapshot anchor with exactly the anchor's head.
    Verified = 2,
    /// The checked store is being made the active store.
    Activating = 3,
    /// The replay ended on another head at the anchor height; it is never activated.
    Failed = 4,
}

impl HistoryCheckPhase {
    fn decode(value: u8) -> Result<Self, HistoryJournalError> {
        match value {
            1 => Ok(Self::Replaying),
            2 => Ok(Self::Verified),
            3 => Ok(Self::Activating),
            4 => Ok(Self::Failed),
            _ => Err(HistoryJournalError::Malformed),
        }
    }

    const fn may_become(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Replaying, Self::Verified)
                | (Self::Replaying, Self::Failed)
                | (Self::Verified, Self::Activating)
        )
    }
}

/// Durable state of the background history check: which store replays, and the snapshot
/// anchor its replay must reach.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct HistoryJournal {
    phase: HistoryCheckPhase,
    slot_id: [u8; SLOT_ID_BYTES],
    genesis_id: Hash384,
    anchor_head_record: [u8; FINALIZED_HEAD_RECORD_BYTES],
}

#[derive(Debug, Error)]
pub(crate) enum HistoryJournalError {
    #[error("the history check journal is malformed")]
    Malformed,
    #[error("the history check journal checksum is invalid")]
    Checksum,
    #[error("the history check journal belongs to another genesis descriptor")]
    Genesis,
    #[error("the history check journal cannot move from {from:?} to {to:?}")]
    Transition {
        from: HistoryCheckPhase,
        to: HistoryCheckPhase,
    },
    #[error(transparent)]
    Io(#[from] io::Error),
}

impl HistoryJournal {
    pub(crate) fn replaying(
        slot_id: [u8; SLOT_ID_BYTES],
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        anchor_head_record: [u8; FINALIZED_HEAD_RECORD_BYTES],
    ) -> Result<Self, HistoryJournalError> {
        let journal = Self {
            phase: HistoryCheckPhase::Replaying,
            slot_id,
            genesis_id: genesis.genesis_id(),
            anchor_head_record,
        };
        journal.validate_against(genesis, rules)?;
        Ok(journal)
    }

    pub(crate) fn verified(self) -> Result<Self, HistoryJournalError> {
        self.moved_to(HistoryCheckPhase::Verified)
    }

    pub(crate) fn activating(self) -> Result<Self, HistoryJournalError> {
        self.moved_to(HistoryCheckPhase::Activating)
    }

    pub(crate) fn failed(self) -> Result<Self, HistoryJournalError> {
        self.moved_to(HistoryCheckPhase::Failed)
    }

    pub(crate) const fn phase(self) -> HistoryCheckPhase {
        self.phase
    }

    pub(crate) const fn slot_id(self) -> [u8; SLOT_ID_BYTES] {
        self.slot_id
    }

    pub(crate) const fn anchor_head_record(self) -> [u8; FINALIZED_HEAD_RECORD_BYTES] {
        self.anchor_head_record
    }

    pub(crate) fn anchor(self) -> Result<DecodedFinalizedHeadRecord, HistoryJournalError> {
        decode_head(&self.anchor_head_record)
    }

    pub(crate) fn encode(self) -> [u8; HISTORY_JOURNAL_RECORD_BYTES] {
        let mut bytes = [0_u8; HISTORY_JOURNAL_RECORD_BYTES];
        bytes[..MAGIC.len()].copy_from_slice(MAGIC);
        bytes[PHASE_OFFSET] = self.phase as u8;
        bytes[SLOT_ID_OFFSET..GENESIS_ID_OFFSET].copy_from_slice(&self.slot_id);
        bytes[GENESIS_ID_OFFSET..ANCHOR_HEAD_OFFSET].copy_from_slice(self.genesis_id.as_bytes());
        bytes[ANCHOR_HEAD_OFFSET..CHECKSUM_OFFSET].copy_from_slice(&self.anchor_head_record);
        let checksum = sha384_domain_hash(CHECKSUM_DOMAIN, &[&bytes[..CHECKSUM_OFFSET]]);
        bytes[CHECKSUM_OFFSET..].copy_from_slice(checksum.as_bytes());
        bytes
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, HistoryJournalError> {
        if bytes.len() != HISTORY_JOURNAL_RECORD_BYTES || !bytes.starts_with(MAGIC) {
            return Err(HistoryJournalError::Malformed);
        }
        let checksum = sha384_domain_hash(CHECKSUM_DOMAIN, &[&bytes[..CHECKSUM_OFFSET]]);
        if checksum.as_bytes() != &bytes[CHECKSUM_OFFSET..] {
            return Err(HistoryJournalError::Checksum);
        }
        if bytes[PHASE_OFFSET + 1..SLOT_ID_OFFSET]
            .iter()
            .any(|byte| *byte != 0)
        {
            return Err(HistoryJournalError::Malformed);
        }
        let journal = Self {
            phase: HistoryCheckPhase::decode(bytes[PHASE_OFFSET])?,
            slot_id: bytes[SLOT_ID_OFFSET..GENESIS_ID_OFFSET]
                .try_into()
                .map_err(|_| HistoryJournalError::Malformed)?,
            genesis_id: Hash384(
                bytes[GENESIS_ID_OFFSET..ANCHOR_HEAD_OFFSET]
                    .try_into()
                    .map_err(|_| HistoryJournalError::Malformed)?,
            ),
            anchor_head_record: bytes[ANCHOR_HEAD_OFFSET..CHECKSUM_OFFSET]
                .try_into()
                .map_err(|_| HistoryJournalError::Malformed)?,
        };
        journal.validate_structure()?;
        Ok(journal)
    }

    pub(crate) fn validate_against(
        self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
    ) -> Result<(), HistoryJournalError> {
        self.validate_structure()?;
        if self.genesis_id != genesis.genesis_id() {
            return Err(HistoryJournalError::Genesis);
        }
        let anchor = decode_head(&self.anchor_head_record)?;
        if anchor.chain_id() != genesis.chain_id()
            || !rules.expects(anchor.height(), anchor.rules())
        {
            return Err(HistoryJournalError::Malformed);
        }
        Ok(())
    }

    fn moved_to(self, phase: HistoryCheckPhase) -> Result<Self, HistoryJournalError> {
        self.validate_structure()?;
        if !self.phase.may_become(phase) {
            return Err(HistoryJournalError::Transition {
                from: self.phase,
                to: phase,
            });
        }
        Ok(Self { phase, ..self })
    }

    fn validate_structure(self) -> Result<(), HistoryJournalError> {
        if self.slot_id == [0; SLOT_ID_BYTES] {
            return Err(HistoryJournalError::Malformed);
        }
        if decode_head(&self.anchor_head_record)?.height() == 0 {
            return Err(HistoryJournalError::Malformed);
        }
        Ok(())
    }

    /// Only the phase may change, and only forward.
    fn permits_update_to(self, next: Self) -> Result<(), HistoryJournalError> {
        if self.slot_id != next.slot_id
            || self.genesis_id != next.genesis_id
            || self.anchor_head_record != next.anchor_head_record
        {
            return Err(HistoryJournalError::Malformed);
        }
        if self.phase != next.phase && !self.phase.may_become(next.phase) {
            return Err(HistoryJournalError::Transition {
                from: self.phase,
                to: next.phase,
            });
        }
        Ok(())
    }
}

pub(crate) fn path(data_dir: &Path) -> PathBuf {
    data_dir.join(HISTORY_JOURNAL_FILE)
}

pub(crate) fn temporary_path(data_dir: &Path) -> PathBuf {
    data_dir.join(HISTORY_JOURNAL_TEMPORARY_FILE)
}

pub(crate) fn read(data_dir: &Path) -> Result<Option<HistoryJournal>, HistoryJournalError> {
    let path = path(data_dir);
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            Err(HistoryJournalError::Malformed)
        }
        Ok(_) => Ok(Some(HistoryJournal::decode(&read_fixed_regular_file(
            &path,
        )?)?)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

pub(crate) fn validate(
    data_dir: &Path,
    genesis: GenesisDescriptor,
    rules: RuleSchedule,
) -> Result<Option<HistoryJournal>, HistoryJournalError> {
    let journal = read(data_dir)?;
    if let Some(journal) = journal {
        journal.validate_against(genesis, rules)?;
    }
    Ok(journal)
}

/// Writes a new journal, or moves the existing one forward.
pub(crate) fn write(data_dir: &Path, journal: HistoryJournal) -> Result<(), HistoryJournalError> {
    journal.validate_structure()?;
    if let Some(previous) = read(data_dir)? {
        previous.permits_update_to(journal)?;
    }
    remove_stale_temporary(data_dir)?;
    let temporary = temporary_path(data_dir);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)?;
    file.write_all(&journal.encode())?;
    file.sync_all()?;
    drop(file);

    let destination = path(data_dir);
    match fs::symlink_metadata(&destination) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            return Err(HistoryJournalError::Malformed);
        }
        Ok(_) => replace_file_atomically(&temporary, &destination)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            install_file_atomically(&temporary, &destination)?
        }
        Err(error) => return Err(error.into()),
    }
    sync_directory(data_dir)
}

/// Removes the journal after its store was activated or discarded.
pub(crate) fn clear(data_dir: &Path) -> Result<(), HistoryJournalError> {
    match fs::remove_file(path(data_dir)) {
        Ok(()) => sync_directory(data_dir),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn remove_stale_temporary(data_dir: &Path) -> Result<(), HistoryJournalError> {
    let temporary = temporary_path(data_dir);
    match fs::symlink_metadata(&temporary) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            Err(HistoryJournalError::Malformed)
        }
        Ok(_) => {
            fs::remove_file(&temporary)?;
            sync_directory(data_dir)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn read_fixed_regular_file(
    path: &Path,
) -> Result<[u8; HISTORY_JOURNAL_RECORD_BYTES], HistoryJournalError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.len() != HISTORY_JOURNAL_RECORD_BYTES as u64
    {
        return Err(HistoryJournalError::Malformed);
    }
    let mut file = OpenOptions::new().read(true).open(path)?;
    let mut bytes = [0_u8; HISTORY_JOURNAL_RECORD_BYTES];
    file.read_exact(&mut bytes)?;
    let mut trailing = [0_u8; 1];
    if file.read(&mut trailing)? != 0 {
        return Err(HistoryJournalError::Malformed);
    }
    Ok(bytes)
}

fn decode_head(
    record: &[u8; FINALIZED_HEAD_RECORD_BYTES],
) -> Result<DecodedFinalizedHeadRecord, HistoryJournalError> {
    FinalizedHead::decode_record(record).map_err(|_| HistoryJournalError::Malformed)
}

#[cfg(unix)]
fn sync_directory(path: &Path) -> Result<(), HistoryJournalError> {
    fs::File::open(path)?.sync_all()?;
    Ok(())
}

#[cfg(not(unix))]
fn sync_directory(_: &Path) -> Result<(), HistoryJournalError> {
    Ok(())
}

#[cfg(test)]
#[path = "tests/history/journal.rs"]
mod tests;
