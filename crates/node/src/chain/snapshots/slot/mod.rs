use super::recovery_journal::{self, RecoveryJournal, RecoveryJournalError};
use rand_core::{OsRng, RngCore};
use std::{
    collections::BTreeSet,
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock},
};
use tenrai_platform::{
    ExclusiveFileLock, install_file_atomically, lock_exclusive_file, replace_file_atomically,
};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use tenrai_traidag::{FINALIZED_HEAD_RECORD_BYTES, FinalizedHead, GenesisDescriptor, RuleSchedule};
use tenrai_traidag_storage::{RecoveredSnapshotMarker, TraiDagStore};
use thiserror::Error;

mod package_return;
pub(in crate::chain) use package_return::*;
mod preserved;
pub(in crate::chain) use preserved::*;
mod retirement;
pub(in crate::chain) use retirement::*;
mod selector;
use selector::*;

pub(in crate::chain) fn remove_retired_import(slot: &Path) -> Result<(), SnapshotSlotError> {
    remove_optional_owned_directory(&slot.join(super::bootstrap::IMPORTED_PACKAGE))?;
    Ok(())
}

const DATA_DIRECTORY_LOCK: &str = "traidag.node.lock";
const ACTIVE_SLOT_FILE: &str = "traidag.active";
pub(crate) const SLOT_DIRECTORY: &str = "traidag.slots";
const STORE_RETIREMENT_FILE: &str = "traidag.store-retirement";
const STORE_RETIREMENT_TEMPORARY_FILE: &str = ".traidag.store-retirement.tmp";
const RESET_MARKER_FILE: &str = "traidag.reset-in-progress";
const RESET_MARKER_TEMPORARY_FILE: &str = ".traidag.reset-in-progress.tmp";
const RESET_MARKER_BYTES: &[u8; 26] = b"TRAI_RESET_IN_PROGRESS_V1\n";
const SLOT_MAGIC: &[u8] = b"TRAI_ACTIVE_SLOT_V1";
pub(crate) const SLOT_ID_BYTES: usize = 16;
const SLOT_CHECKSUM_DOMAIN: &[u8] = b"TRAI_ACTIVE_SLOT_CHECKSUM_V1";
const SLOT_RECORD_BYTES: usize =
    SLOT_MAGIC.len() + SLOT_ID_BYTES + 48 + FINALIZED_HEAD_RECORD_BYTES + 48 + 48;
const STORE_RETIREMENT_MAGIC: &[u8] = b"TRAI_STORE_RETIREMENT_V1";
const STORE_RETIREMENT_CHECKSUM_DOMAIN: &[u8] = b"TRAI_STORE_RETIREMENT_CHECKSUM_V1";
const STORE_RETIREMENT_RESERVED_BYTES: usize = 14;
const STORE_RETIREMENT_RECORD_BYTES: usize = STORE_RETIREMENT_MAGIC.len()
    + 1
    + 1
    + STORE_RETIREMENT_RESERVED_BYTES
    + SLOT_ID_BYTES
    + SLOT_RECORD_BYTES
    + 48;
const MAX_SLOT_ID_ATTEMPTS: usize = 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct RecoveredSlot {
    id: [u8; SLOT_ID_BYTES],
    genesis_id: Hash384,
    head_record: [u8; FINALIZED_HEAD_RECORD_BYTES],
    manifest_commitment: Hash384,
}

#[expect(
    clippy::large_enum_variant,
    reason = "read once when the store opens; boxing would lose Copy for no gain"
)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ActiveStoreTarget {
    Main,
    Recovered(RecoveredSlot),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StoreRetirementPredecessor {
    Main,
    Recovered([u8; SLOT_ID_BYTES]),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
enum StoreRetirementPhase {
    Prepared = 1,
    LegacyActive = 2,
    Active = 3,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct StoreRetirementRecord {
    phase: StoreRetirementPhase,
    predecessor: StoreRetirementPredecessor,
    successor: RecoveredSlot,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum StoreRetirementStatus {
    None,
    Retired,
    Deferred,
}

/// An unselected slot retained by the recovery journal.
pub(super) struct ResumedSnapshotRecovery {
    journal: RecoveryJournal,
    reservation: RecoveredSlotReservation,
    slot: RecoveredSlot,
}

/// Keeps a data directory exclusive inside this process and across processes.
pub(super) struct DataDirectoryLock {
    _file: ExclusiveFileLock,
    key: PathBuf,
}

impl DataDirectoryLock {
    pub(super) fn directory(&self) -> &Path {
        &self.key
    }
}

#[derive(Debug, Error)]
pub enum SnapshotSlotError {
    #[error("the Tenrai data directory is already used by another process")]
    DataDirectoryBusy,
    #[error("the active snapshot slot selector is malformed")]
    SelectorMalformed,
    #[error("the active snapshot slot selector checksum is invalid")]
    SelectorChecksum,
    #[error("the peer snapshot recovery journal is malformed")]
    RecoveryJournalMalformed,
    #[error("the peer snapshot recovery journal checksum is invalid")]
    RecoveryJournalChecksum,
    #[error("the peer snapshot recovery journal belongs to another genesis descriptor")]
    RecoveryJournalGenesis,
    #[error("the store retirement record is malformed")]
    RetirementMalformed,
    #[error("the store retirement record checksum is invalid")]
    RetirementChecksum,
    #[error("the store retirement record belongs to another genesis descriptor")]
    RetirementGenesis,
    #[error("the store retirement record does not match the active snapshot slot")]
    RetirementTargetMismatch,
    #[error("a previous store retirement is still pending")]
    RetirementInProgress,
    #[error("snapshot recovery requires preserving the predecessor's local validator journals")]
    ValidatorJournalPreservationRequired,
    #[error("the predecessor's validator journals could not be checked: {0}")]
    ValidatorJournalInspection(#[source] tenrai_traidag_storage::StoreError),
    #[error("the predecessor's validator store is halted; it stays in place with its journal")]
    ValidatorJournalHalted,
    #[error("peer snapshot recovery is incomplete; resume recovery or reset the chain database")]
    RecoveryInProgress,
    #[error(
        "a preserved snapshot recovery reached activation; keep the existing store and reset or recover explicitly"
    )]
    PreservedRecoveryActivationBlocked,
    #[error("the database reset is incomplete; run the database reset again")]
    ResetInProgress,
    #[error("the note to hand a snapshot package back is malformed")]
    PackageReturnMalformed,
    #[error("the database reset marker is malformed")]
    ResetMarkerMalformed,
    #[error("a database reset target is a symbolic link or has an unexpected type")]
    ResetTargetType,
    #[error("the snapshot slot directory contains an unrecognized or unsafe entry")]
    SlotContents,
    #[error("the active snapshot slot belongs to another genesis descriptor")]
    SelectorGenesis,
    #[error("the selected snapshot slot is unavailable")]
    SlotUnavailable,
    #[error("the selected snapshot slot is not a regular directory")]
    SlotType,
    #[error("peer bootstrap requires an empty chain database layout")]
    BootstrapTargetNotFresh,
    #[error("the recovered snapshot marker is absent")]
    MarkerMissing,
    #[error("the recovered snapshot marker does not match the active slot selector")]
    MarkerMismatch,
    #[error("could not reserve a fresh snapshot slot name")]
    SlotNameExhausted,
    #[error("operating system randomness is unavailable")]
    Randomness,
    #[error(
        "the checked history store cannot replace the snapshot store; the data directory needs attention"
    )]
    HistoryActivation,
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// Reserves a single unselected recovery slot and removes it if installation fails before
/// selector publication begins.
pub(super) struct RecoveredSlotReservation {
    data_dir: PathBuf,
    id: [u8; SLOT_ID_BYTES],
    cleanup_armed: bool,
}

impl RecoveredSlot {
    pub(super) fn fresh_id(data_dir: &Path) -> Result<[u8; SLOT_ID_BYTES], SnapshotSlotError> {
        let root = slots_root(data_dir);
        fs::create_dir_all(&root)?;
        require_directory(&root)?;
        for _ in 0..MAX_SLOT_ID_ATTEMPTS {
            let mut id = [0_u8; SLOT_ID_BYTES];
            OsRng
                .try_fill_bytes(&mut id)
                .map_err(|_| SnapshotSlotError::Randomness)?;
            if id == [0; SLOT_ID_BYTES] {
                continue;
            }
            match fs::symlink_metadata(root.join(slot_directory_name(id))) {
                Ok(_) => continue,
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(id),
                Err(error) => return Err(error.into()),
            }
        }
        Err(SnapshotSlotError::SlotNameExhausted)
    }

    pub(super) fn bind(
        id: [u8; SLOT_ID_BYTES],
        genesis: GenesisDescriptor,
        marker: RecoveredSnapshotMarker,
    ) -> Result<Self, SnapshotSlotError> {
        let decoded = FinalizedHead::decode_record(&marker.head_record())
            .map_err(|_| SnapshotSlotError::SelectorMalformed)?;
        if decoded.height() == 0 {
            return Err(SnapshotSlotError::SelectorMalformed);
        }
        Ok(Self {
            id,
            genesis_id: genesis.genesis_id(),
            head_record: marker.head_record(),
            manifest_commitment: marker.manifest_commitment(),
        })
    }

    fn from_recovery_journal(
        journal: RecoveryJournal,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
    ) -> Result<Self, SnapshotSlotError> {
        journal
            .validate_against(genesis, rules)
            .map_err(map_recovery_journal_error)?;
        let decoded = FinalizedHead::decode_record(&journal.anchor_head_record())
            .map_err(|_| SnapshotSlotError::RecoveryJournalMalformed)?;
        if decoded.height() == 0 {
            return Err(SnapshotSlotError::RecoveryJournalMalformed);
        }
        Ok(Self {
            id: journal.slot_id(),
            genesis_id: journal.genesis_id(),
            head_record: journal.anchor_head_record(),
            manifest_commitment: journal.manifest_commitment(),
        })
    }

    pub(super) fn database_path(self, data_dir: &Path) -> PathBuf {
        Self::database_path_for_id(data_dir, self.id)
    }

    pub(super) fn database_path_for_id(data_dir: &Path, id: [u8; SLOT_ID_BYTES]) -> PathBuf {
        slots_root(data_dir).join(slot_directory_name(id))
    }

    fn encode(self) -> [u8; SLOT_RECORD_BYTES] {
        let mut bytes = [0_u8; SLOT_RECORD_BYTES];
        let mut offset = 0;
        write(&mut bytes, &mut offset, SLOT_MAGIC);
        write(&mut bytes, &mut offset, &self.id);
        write(&mut bytes, &mut offset, self.genesis_id.as_bytes());
        write(&mut bytes, &mut offset, &self.head_record);
        write(&mut bytes, &mut offset, self.manifest_commitment.as_bytes());
        let checksum = sha384_domain_hash(SLOT_CHECKSUM_DOMAIN, &[&bytes[..offset]]);
        write(&mut bytes, &mut offset, checksum.as_bytes());
        debug_assert_eq!(offset, SLOT_RECORD_BYTES);
        bytes
    }

    fn decode(bytes: &[u8]) -> Result<Self, SnapshotSlotError> {
        if bytes.len() != SLOT_RECORD_BYTES || !bytes.starts_with(SLOT_MAGIC) {
            return Err(SnapshotSlotError::SelectorMalformed);
        }
        let checksum_offset = SLOT_RECORD_BYTES - 48;
        let expected = sha384_domain_hash(SLOT_CHECKSUM_DOMAIN, &[&bytes[..checksum_offset]]);
        if expected.as_bytes() != &bytes[checksum_offset..] {
            return Err(SnapshotSlotError::SelectorChecksum);
        }
        let mut offset = SLOT_MAGIC.len();
        let id = take::<SLOT_ID_BYTES>(bytes, &mut offset)?;
        if id == [0; SLOT_ID_BYTES] {
            return Err(SnapshotSlotError::SelectorMalformed);
        }
        let genesis_id = Hash384(take::<48>(bytes, &mut offset)?);
        let head_record = take::<FINALIZED_HEAD_RECORD_BYTES>(bytes, &mut offset)?;
        let decoded = FinalizedHead::decode_record(&head_record)
            .map_err(|_| SnapshotSlotError::SelectorMalformed)?;
        if decoded.height() == 0 {
            return Err(SnapshotSlotError::SelectorMalformed);
        }
        let manifest_commitment = Hash384(take::<48>(bytes, &mut offset)?);
        let _checksum = take::<48>(bytes, &mut offset)?;
        debug_assert_eq!(offset, SLOT_RECORD_BYTES);
        Ok(Self {
            id,
            genesis_id,
            head_record,
            manifest_commitment,
        })
    }

    pub(super) fn require_store(
        self,
        genesis: GenesisDescriptor,
        head: FinalizedHead,
        marker: Option<RecoveredSnapshotMarker>,
    ) -> Result<(), SnapshotSlotError> {
        if self.genesis_id != genesis.genesis_id() {
            return Err(SnapshotSlotError::SelectorGenesis);
        }
        let marker = marker.ok_or(SnapshotSlotError::MarkerMissing)?;
        let anchor = FinalizedHead::decode_record(&self.head_record)
            .map_err(|_| SnapshotSlotError::SelectorMalformed)?;
        if head.height() < anchor.height()
            || marker.manifest_commitment() != self.manifest_commitment
            || marker.head_record() != self.head_record
        {
            return Err(SnapshotSlotError::MarkerMismatch);
        }
        Ok(())
    }

    pub(super) fn recovery_head_record(self) -> [u8; FINALIZED_HEAD_RECORD_BYTES] {
        self.head_record
    }

    pub(super) const fn id(self) -> [u8; SLOT_ID_BYTES] {
        self.id
    }

    pub(super) const fn manifest_commitment(self) -> Hash384 {
        self.manifest_commitment
    }
}

impl StoreRetirementPhase {
    fn decode(value: u8) -> Result<Self, SnapshotSlotError> {
        match value {
            1 => Ok(Self::Prepared),
            2 => Ok(Self::LegacyActive),
            3 => Ok(Self::Active),
            _ => Err(SnapshotSlotError::RetirementMalformed),
        }
    }
}

impl StoreRetirementRecord {
    fn prepared(predecessor: StoreRetirementPredecessor, successor: RecoveredSlot) -> Self {
        Self {
            phase: StoreRetirementPhase::Prepared,
            predecessor,
            successor,
        }
    }

    fn activate(self) -> Self {
        Self {
            phase: StoreRetirementPhase::Active,
            ..self
        }
    }

    fn encode(self) -> [u8; STORE_RETIREMENT_RECORD_BYTES] {
        let mut bytes = [0_u8; STORE_RETIREMENT_RECORD_BYTES];
        let mut offset = 0;
        write(&mut bytes, &mut offset, STORE_RETIREMENT_MAGIC);
        bytes[offset] = self.phase as u8;
        offset += 1;
        let (kind, predecessor_id) = match self.predecessor {
            StoreRetirementPredecessor::Main => (1_u8, [0; SLOT_ID_BYTES]),
            StoreRetirementPredecessor::Recovered(id) => (2_u8, id),
        };
        bytes[offset] = kind;
        offset += 1;
        offset += STORE_RETIREMENT_RESERVED_BYTES;
        write(&mut bytes, &mut offset, &predecessor_id);
        write(&mut bytes, &mut offset, &self.successor.encode());
        let checksum = sha384_domain_hash(STORE_RETIREMENT_CHECKSUM_DOMAIN, &[&bytes[..offset]]);
        write(&mut bytes, &mut offset, checksum.as_bytes());
        debug_assert_eq!(offset, STORE_RETIREMENT_RECORD_BYTES);
        bytes
    }

    fn decode(bytes: &[u8]) -> Result<Self, SnapshotSlotError> {
        if bytes.len() != STORE_RETIREMENT_RECORD_BYTES
            || !bytes.starts_with(STORE_RETIREMENT_MAGIC)
        {
            return Err(SnapshotSlotError::RetirementMalformed);
        }
        let checksum_offset = STORE_RETIREMENT_RECORD_BYTES - 48;
        let expected = sha384_domain_hash(
            STORE_RETIREMENT_CHECKSUM_DOMAIN,
            &[&bytes[..checksum_offset]],
        );
        if expected.as_bytes() != &bytes[checksum_offset..] {
            return Err(SnapshotSlotError::RetirementChecksum);
        }

        let mut offset = STORE_RETIREMENT_MAGIC.len();
        let phase = StoreRetirementPhase::decode(bytes[offset])?;
        offset += 1;
        let predecessor_kind = bytes[offset];
        offset += 1;
        let reserved = take::<STORE_RETIREMENT_RESERVED_BYTES>(bytes, &mut offset)?;
        if reserved.iter().any(|byte| *byte != 0) {
            return Err(SnapshotSlotError::RetirementMalformed);
        }
        let predecessor_id = take::<SLOT_ID_BYTES>(bytes, &mut offset)?;
        let predecessor = match predecessor_kind {
            1 if predecessor_id == [0; SLOT_ID_BYTES] => StoreRetirementPredecessor::Main,
            2 if predecessor_id != [0; SLOT_ID_BYTES] => {
                StoreRetirementPredecessor::Recovered(predecessor_id)
            }
            _ => return Err(SnapshotSlotError::RetirementMalformed),
        };
        let successor_record = take::<SLOT_RECORD_BYTES>(bytes, &mut offset)?;
        let successor = RecoveredSlot::decode(&successor_record)
            .map_err(|_| SnapshotSlotError::RetirementMalformed)?;
        let _checksum = take::<48>(bytes, &mut offset)?;
        debug_assert_eq!(offset, STORE_RETIREMENT_RECORD_BYTES);

        let record = Self {
            phase,
            predecessor,
            successor,
        };
        record.validate_structure()?;
        Ok(record)
    }

    fn validate_against(self, genesis: GenesisDescriptor) -> Result<(), SnapshotSlotError> {
        self.validate_structure()?;
        if self.successor.genesis_id != genesis.genesis_id() {
            return Err(SnapshotSlotError::RetirementGenesis);
        }
        Ok(())
    }

    fn validate_structure(self) -> Result<(), SnapshotSlotError> {
        if self.successor.id == [0; SLOT_ID_BYTES]
            || matches!(
                self.predecessor,
                StoreRetirementPredecessor::Recovered(id) if id == self.successor.id
            )
        {
            return Err(SnapshotSlotError::RetirementMalformed);
        }
        Ok(())
    }

    fn permits_update_to(self, next: Self) -> Result<(), SnapshotSlotError> {
        self.validate_structure()?;
        next.validate_structure()?;
        if self.predecessor != next.predecessor || self.successor != next.successor {
            return Err(SnapshotSlotError::RetirementMalformed);
        }
        match (self.phase, next.phase) {
            (StoreRetirementPhase::Prepared, StoreRetirementPhase::Prepared)
            | (StoreRetirementPhase::Prepared, StoreRetirementPhase::Active)
            | (StoreRetirementPhase::LegacyActive, StoreRetirementPhase::Active)
            | (StoreRetirementPhase::Active, StoreRetirementPhase::Active) => Ok(()),
            _ => Err(SnapshotSlotError::RetirementMalformed),
        }
    }
}

#[cfg(test)]
#[path = "../../tests/recovery/snapshot_slot.rs"]
mod tests;
