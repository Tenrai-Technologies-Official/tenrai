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

pub(crate) const RECOVERY_JOURNAL_FILE: &str = "traidag.snapshot-recovery";
const RECOVERY_JOURNAL_TEMPORARY_FILE: &str = ".traidag.snapshot-recovery.tmp";
const MAGIC: &[u8] = b"TRAI_SNAPSHOT_RECOVERY_JOURNAL_V1";
const CHECKSUM_DOMAIN: &[u8] = b"TRAI_SNAPSHOT_RECOVERY_JOURNAL_CHECKSUM_V1";
const RESERVED_BYTES: usize = 7;
pub(crate) const RECOVERY_JOURNAL_RECORD_BYTES: usize = MAGIC.len()
    + 1
    + RESERVED_BYTES
    + SLOT_ID_BYTES
    + 48
    + FINALIZED_HEAD_RECORD_BYTES
    + 48
    + 8
    + 48
    + 48;

const PHASE_OFFSET: usize = MAGIC.len();
const PRESERVE_ACTIVE_STORE_OFFSET: usize = PHASE_OFFSET + 1;
const PRESERVED_ACTIVATION_AUTHORIZED_OFFSET: usize = PRESERVE_ACTIVE_STORE_OFFSET + 1;
const SLOT_ID_OFFSET: usize = PHASE_OFFSET + 1 + RESERVED_BYTES;
const GENESIS_ID_OFFSET: usize = SLOT_ID_OFFSET + SLOT_ID_BYTES;
const ANCHOR_HEAD_OFFSET: usize = GENESIS_ID_OFFSET + 48;
const MANIFEST_OFFSET: usize = ANCHOR_HEAD_OFFSET + FINALIZED_HEAD_RECORD_BYTES;
const TARGET_HEIGHT_OFFSET: usize = MANIFEST_OFFSET + 48;
const TARGET_CUT_ID_OFFSET: usize = TARGET_HEIGHT_OFFSET + 8;
const CHECKSUM_OFFSET: usize = TARGET_CUT_ID_OFFSET + 48;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub(crate) enum RecoveryPhase {
    Restoring = 1,
    CatchingUp = 2,
    Ready = 3,
    Activating = 4,
}

/// A remote tip frozen before a staged snapshot recovery starts its tail.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct RecoveryTarget {
    height: u64,
    cut_id: Hash384,
}

impl RecoveryTarget {
    pub(crate) const fn new(height: u64, cut_id: Hash384) -> Self {
        Self { height, cut_id }
    }

    pub(crate) const fn from_head(head: FinalizedHead) -> Self {
        Self::new(head.height(), head.cut_id())
    }

    pub(crate) const fn height(self) -> u64 {
        self.height
    }

    pub(crate) const fn cut_id(self) -> Hash384 {
        self.cut_id
    }

    fn is_set(self) -> bool {
        self.height != 0 && self.cut_id != Hash384::ZERO
    }
}

impl RecoveryPhase {
    fn decode(value: u8) -> Result<Self, RecoveryJournalError> {
        match value {
            1 => Ok(Self::Restoring),
            2 => Ok(Self::CatchingUp),
            3 => Ok(Self::Ready),
            4 => Ok(Self::Activating),
            _ => Err(RecoveryJournalError::Malformed),
        }
    }

    const fn sequence(self) -> u8 {
        self as u8
    }

    const fn requires_target(self) -> bool {
        !matches!(self, Self::Restoring)
    }
}

/// Durable state for a peer-snapshot recovery that has not yet been reconciled.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct RecoveryJournal {
    phase: RecoveryPhase,
    preserve_active_store: bool,
    preserved_activation_authorized: bool,
    slot_id: [u8; SLOT_ID_BYTES],
    genesis_id: Hash384,
    anchor_head_record: [u8; FINALIZED_HEAD_RECORD_BYTES],
    manifest_commitment: Hash384,
    target: RecoveryTarget,
}

#[derive(Debug, Error)]
pub(crate) enum RecoveryJournalError {
    #[error("the peer snapshot recovery journal is malformed")]
    Malformed,
    #[error("the peer snapshot recovery journal checksum is invalid")]
    Checksum,
    #[error("the peer snapshot recovery journal belongs to another genesis descriptor")]
    Genesis,
    #[error(transparent)]
    Io(#[from] io::Error),
}

impl RecoveryJournal {
    pub(crate) fn restoring(
        slot_id: [u8; SLOT_ID_BYTES],
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        anchor_head_record: [u8; FINALIZED_HEAD_RECORD_BYTES],
        manifest_commitment: Hash384,
    ) -> Result<Self, RecoveryJournalError> {
        Self::restoring_with_active_store_policy(
            slot_id,
            genesis,
            rules,
            anchor_head_record,
            manifest_commitment,
            false,
        )
    }

    pub(crate) fn restoring_preserving_active_store(
        slot_id: [u8; SLOT_ID_BYTES],
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        anchor_head_record: [u8; FINALIZED_HEAD_RECORD_BYTES],
        manifest_commitment: Hash384,
    ) -> Result<Self, RecoveryJournalError> {
        Self::restoring_with_active_store_policy(
            slot_id,
            genesis,
            rules,
            anchor_head_record,
            manifest_commitment,
            true,
        )
    }

    fn restoring_with_active_store_policy(
        slot_id: [u8; SLOT_ID_BYTES],
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        anchor_head_record: [u8; FINALIZED_HEAD_RECORD_BYTES],
        manifest_commitment: Hash384,
        preserve_active_store: bool,
    ) -> Result<Self, RecoveryJournalError> {
        let journal = Self {
            phase: RecoveryPhase::Restoring,
            preserve_active_store,
            preserved_activation_authorized: false,
            slot_id,
            genesis_id: genesis.genesis_id(),
            anchor_head_record,
            manifest_commitment,
            target: RecoveryTarget::new(0, Hash384::ZERO),
        };
        journal.validate_against(genesis, rules)?;
        Ok(journal)
    }

    pub(crate) fn catching_up(self, target: RecoveryTarget) -> Result<Self, RecoveryJournalError> {
        self.transition(RecoveryPhase::CatchingUp, target)
    }

    pub(crate) fn ready(self) -> Result<Self, RecoveryJournalError> {
        self.transition(RecoveryPhase::Ready, self.target)
    }

    pub(crate) fn activating(self) -> Result<Self, RecoveryJournalError> {
        self.transition(RecoveryPhase::Activating, self.target)
    }

    /// Commits the point after which a preserved replacement may publish its slot.
    pub(crate) fn authorize_preserved_activation(self) -> Result<Self, RecoveryJournalError> {
        self.validate_structure()?;
        if !self.preserve_active_store
            || self.preserved_activation_authorized
            || self.phase != RecoveryPhase::Ready
        {
            return Err(RecoveryJournalError::Malformed);
        }
        let next = Self {
            preserved_activation_authorized: true,
            ..self
        };
        self.permits_update_to(next)?;
        Ok(next)
    }

    pub(crate) const fn phase(self) -> RecoveryPhase {
        self.phase
    }

    pub(crate) const fn preserves_active_store(self) -> bool {
        self.preserve_active_store
    }

    pub(crate) const fn preserved_activation_authorized(self) -> bool {
        self.preserved_activation_authorized
    }

    pub(crate) const fn slot_id(self) -> [u8; SLOT_ID_BYTES] {
        self.slot_id
    }

    pub(crate) const fn genesis_id(self) -> Hash384 {
        self.genesis_id
    }

    pub(crate) const fn anchor_head_record(self) -> [u8; FINALIZED_HEAD_RECORD_BYTES] {
        self.anchor_head_record
    }

    pub(crate) const fn manifest_commitment(self) -> Hash384 {
        self.manifest_commitment
    }

    pub(crate) fn target(self) -> Option<RecoveryTarget> {
        self.phase.requires_target().then_some(self.target)
    }

    pub(crate) fn encode(self) -> [u8; RECOVERY_JOURNAL_RECORD_BYTES] {
        let mut bytes = [0_u8; RECOVERY_JOURNAL_RECORD_BYTES];
        bytes[..MAGIC.len()].copy_from_slice(MAGIC);
        bytes[PHASE_OFFSET] = self.phase as u8;
        bytes[PRESERVE_ACTIVE_STORE_OFFSET] = u8::from(self.preserve_active_store);
        bytes[PRESERVED_ACTIVATION_AUTHORIZED_OFFSET] =
            u8::from(self.preserved_activation_authorized);
        bytes[SLOT_ID_OFFSET..GENESIS_ID_OFFSET].copy_from_slice(&self.slot_id);
        bytes[GENESIS_ID_OFFSET..ANCHOR_HEAD_OFFSET].copy_from_slice(self.genesis_id.as_bytes());
        bytes[ANCHOR_HEAD_OFFSET..MANIFEST_OFFSET].copy_from_slice(&self.anchor_head_record);
        bytes[MANIFEST_OFFSET..TARGET_HEIGHT_OFFSET]
            .copy_from_slice(self.manifest_commitment.as_bytes());
        bytes[TARGET_HEIGHT_OFFSET..TARGET_CUT_ID_OFFSET]
            .copy_from_slice(&self.target.height.to_be_bytes());
        bytes[TARGET_CUT_ID_OFFSET..CHECKSUM_OFFSET].copy_from_slice(self.target.cut_id.as_bytes());
        let checksum = sha384_domain_hash(CHECKSUM_DOMAIN, &[&bytes[..CHECKSUM_OFFSET]]);
        bytes[CHECKSUM_OFFSET..].copy_from_slice(checksum.as_bytes());
        bytes
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, RecoveryJournalError> {
        if bytes.len() != RECOVERY_JOURNAL_RECORD_BYTES || !bytes.starts_with(MAGIC) {
            return Err(RecoveryJournalError::Malformed);
        }
        let checksum = sha384_domain_hash(CHECKSUM_DOMAIN, &[&bytes[..CHECKSUM_OFFSET]]);
        if checksum.as_bytes() != &bytes[CHECKSUM_OFFSET..] {
            return Err(RecoveryJournalError::Checksum);
        }
        if bytes[PRESERVE_ACTIVE_STORE_OFFSET] > 1
            || bytes[PRESERVED_ACTIVATION_AUTHORIZED_OFFSET] > 1
            || bytes[PRESERVED_ACTIVATION_AUTHORIZED_OFFSET] != 0
                && bytes[PRESERVE_ACTIVE_STORE_OFFSET] == 0
            || bytes[PRESERVED_ACTIVATION_AUTHORIZED_OFFSET + 1..SLOT_ID_OFFSET]
                .iter()
                .any(|byte| *byte != 0)
        {
            return Err(RecoveryJournalError::Malformed);
        }

        let journal = Self {
            phase: RecoveryPhase::decode(bytes[PHASE_OFFSET])?,
            preserve_active_store: bytes[PRESERVE_ACTIVE_STORE_OFFSET] != 0,
            preserved_activation_authorized: bytes[PRESERVED_ACTIVATION_AUTHORIZED_OFFSET] != 0,
            slot_id: bytes[SLOT_ID_OFFSET..GENESIS_ID_OFFSET]
                .try_into()
                .map_err(|_| RecoveryJournalError::Malformed)?,
            genesis_id: Hash384(
                bytes[GENESIS_ID_OFFSET..ANCHOR_HEAD_OFFSET]
                    .try_into()
                    .map_err(|_| RecoveryJournalError::Malformed)?,
            ),
            anchor_head_record: bytes[ANCHOR_HEAD_OFFSET..MANIFEST_OFFSET]
                .try_into()
                .map_err(|_| RecoveryJournalError::Malformed)?,
            manifest_commitment: Hash384(
                bytes[MANIFEST_OFFSET..TARGET_HEIGHT_OFFSET]
                    .try_into()
                    .map_err(|_| RecoveryJournalError::Malformed)?,
            ),
            target: RecoveryTarget::new(
                u64::from_be_bytes(
                    bytes[TARGET_HEIGHT_OFFSET..TARGET_CUT_ID_OFFSET]
                        .try_into()
                        .map_err(|_| RecoveryJournalError::Malformed)?,
                ),
                Hash384(
                    bytes[TARGET_CUT_ID_OFFSET..CHECKSUM_OFFSET]
                        .try_into()
                        .map_err(|_| RecoveryJournalError::Malformed)?,
                ),
            ),
        };
        journal.validate_structure()?;
        Ok(journal)
    }

    pub(crate) fn validate_against(
        self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
    ) -> Result<(), RecoveryJournalError> {
        self.validate_structure()?;
        if self.genesis_id != genesis.genesis_id() {
            return Err(RecoveryJournalError::Genesis);
        }

        let anchor = decode_head(&self.anchor_head_record)?;
        validate_head(anchor, genesis, rules)?;
        Ok(())
    }

    fn transition(
        self,
        phase: RecoveryPhase,
        target: RecoveryTarget,
    ) -> Result<Self, RecoveryJournalError> {
        self.validate_structure()?;
        if phase.sequence() != self.phase.sequence() + 1 {
            return Err(RecoveryJournalError::Malformed);
        }
        let next = Self {
            phase,
            target,
            ..self
        };
        next.validate_structure()?;
        Ok(next)
    }

    fn validate_structure(self) -> Result<(), RecoveryJournalError> {
        if self.slot_id == [0; SLOT_ID_BYTES] {
            return Err(RecoveryJournalError::Malformed);
        }
        if self.preserved_activation_authorized
            && (!self.preserve_active_store
                || !matches!(self.phase, RecoveryPhase::Ready | RecoveryPhase::Activating))
        {
            return Err(RecoveryJournalError::Malformed);
        }
        if self.preserve_active_store
            && self.phase == RecoveryPhase::Activating
            && !self.preserved_activation_authorized
        {
            return Err(RecoveryJournalError::Malformed);
        }
        let anchor = decode_head(&self.anchor_head_record)?;
        if anchor.height() == 0 {
            return Err(RecoveryJournalError::Malformed);
        }

        if self.phase.requires_target() {
            if !self.target.is_set() {
                return Err(RecoveryJournalError::Malformed);
            }
            if self.target.height < anchor.height()
                || (self.target.height == anchor.height() && self.target.cut_id != anchor.cut_id())
            {
                return Err(RecoveryJournalError::Malformed);
            }
        } else if self.target.is_set() {
            return Err(RecoveryJournalError::Malformed);
        }
        Ok(())
    }

    fn permits_update_to(self, next: Self) -> Result<(), RecoveryJournalError> {
        self.validate_structure()?;
        next.validate_structure()?;
        if self.slot_id != next.slot_id
            || self.preserve_active_store != next.preserve_active_store
            || self.genesis_id != next.genesis_id
            || self.anchor_head_record != next.anchor_head_record
            || self.manifest_commitment != next.manifest_commitment
        {
            return Err(RecoveryJournalError::Malformed);
        }
        let authorizing_preserved_activation =
            !self.preserved_activation_authorized && next.preserved_activation_authorized;
        if self.preserved_activation_authorized != next.preserved_activation_authorized
            && (!authorizing_preserved_activation
                || !self.preserve_active_store
                || self.phase != RecoveryPhase::Ready
                || next.phase != RecoveryPhase::Ready)
        {
            return Err(RecoveryJournalError::Malformed);
        }
        if next.phase.sequence() < self.phase.sequence()
            || next.phase.sequence() > self.phase.sequence() + 1
        {
            return Err(RecoveryJournalError::Malformed);
        }
        if next.phase == self.phase && next.target != self.target {
            return Err(RecoveryJournalError::Malformed);
        }
        if self.phase != RecoveryPhase::Restoring && next.target != self.target {
            return Err(RecoveryJournalError::Malformed);
        }
        if self.phase == RecoveryPhase::Ready
            && next.phase == RecoveryPhase::Activating
            && next.target != self.target
        {
            return Err(RecoveryJournalError::Malformed);
        }
        Ok(())
    }
}

pub(crate) fn path(data_dir: &Path) -> PathBuf {
    data_dir.join(RECOVERY_JOURNAL_FILE)
}

pub(crate) fn read(data_dir: &Path) -> Result<Option<RecoveryJournal>, RecoveryJournalError> {
    let path = path(data_dir);
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            Err(RecoveryJournalError::Malformed)
        }
        Ok(_) => Ok(Some(RecoveryJournal::decode(&read_fixed_regular_file(
            &path,
        )?)?)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

pub(crate) fn write(data_dir: &Path, journal: RecoveryJournal) -> Result<(), RecoveryJournalError> {
    journal.validate_structure()?;
    if let Some(previous) = read(data_dir)? {
        previous.permits_update_to(journal)?;
    }

    remove_stale_temporary(data_dir)?;
    let temporary = temporary_path(data_dir);
    let bytes = journal.encode();
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    drop(file);

    let destination = path(data_dir);
    match fs::symlink_metadata(&destination) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            return Err(RecoveryJournalError::Malformed);
        }
        Ok(_) => replace_file_atomically(&temporary, &destination)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            install_file_atomically(&temporary, &destination)?
        }
        Err(error) => return Err(error.into()),
    }
    sync_directory(data_dir)
}

pub(crate) fn clear(data_dir: &Path) -> Result<(), RecoveryJournalError> {
    let Some(_) = read(data_dir)? else {
        return Ok(());
    };
    match fs::remove_file(path(data_dir)) {
        Ok(()) => sync_directory(data_dir),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

pub(crate) fn validate(
    data_dir: &Path,
    genesis: GenesisDescriptor,
    rules: RuleSchedule,
) -> Result<Option<RecoveryJournal>, RecoveryJournalError> {
    let journal = read(data_dir)?;
    if let Some(journal) = journal {
        journal.validate_against(genesis, rules)?;
    }
    Ok(journal)
}

pub(crate) fn temporary_path(data_dir: &Path) -> PathBuf {
    data_dir.join(RECOVERY_JOURNAL_TEMPORARY_FILE)
}

fn remove_stale_temporary(data_dir: &Path) -> Result<(), RecoveryJournalError> {
    let temporary = temporary_path(data_dir);
    match fs::symlink_metadata(&temporary) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            Err(RecoveryJournalError::Malformed)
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
) -> Result<[u8; RECOVERY_JOURNAL_RECORD_BYTES], RecoveryJournalError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.len() != RECOVERY_JOURNAL_RECORD_BYTES as u64
    {
        return Err(RecoveryJournalError::Malformed);
    }
    let mut file = OpenOptions::new().read(true).open(path)?;
    let opened = file.metadata()?;
    if !opened.is_file() || opened.len() != RECOVERY_JOURNAL_RECORD_BYTES as u64 {
        return Err(RecoveryJournalError::Malformed);
    }

    let mut bytes = [0_u8; RECOVERY_JOURNAL_RECORD_BYTES];
    file.read_exact(&mut bytes)?;
    let mut trailing = [0_u8; 1];
    if file.read(&mut trailing)? != 0 {
        return Err(RecoveryJournalError::Malformed);
    }
    Ok(bytes)
}

fn decode_head(
    record: &[u8; FINALIZED_HEAD_RECORD_BYTES],
) -> Result<DecodedFinalizedHeadRecord, RecoveryJournalError> {
    FinalizedHead::decode_record(record).map_err(|_| RecoveryJournalError::Malformed)
}

/// The anchor belongs to this chain and names the rules of its height.
fn validate_head(
    head: DecodedFinalizedHeadRecord,
    genesis: GenesisDescriptor,
    rules: RuleSchedule,
) -> Result<(), RecoveryJournalError> {
    if head.chain_id() != genesis.chain_id() || !rules.expects(head.height(), head.rules()) {
        return Err(RecoveryJournalError::Malformed);
    }
    Ok(())
}

#[cfg(unix)]
fn sync_directory(path: &Path) -> Result<(), RecoveryJournalError> {
    fs::File::open(path)?.sync_all()?;
    Ok(())
}

#[cfg(not(unix))]
fn sync_directory(_: &Path) -> Result<(), RecoveryJournalError> {
    Ok(())
}

#[cfg(test)]
#[path = "../tests/recovery/recovery_journal.rs"]
mod tests;
