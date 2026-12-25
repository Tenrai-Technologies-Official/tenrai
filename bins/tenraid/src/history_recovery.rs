use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};
use tenrai_node::{HistoryRecoveryNotice, StorageMode, StorageStatus, TraiDagChainStore};
use tenrai_primitives::Hash384;
use tenrai_traidag::{FINALIZED_HEAD_RECORD_BYTES, FinalizedHead};
use tokio::sync::broadcast;

const INTENT_FILE: &str = "history-recovery-v1.json";
const INTENT_VERSION: u8 = 5;
const MAX_INTENT_BYTES: u64 = 2_048;
const RETRY_DELAYS_SECONDS: [u64; 7] = [300, 600, 1_200, 2_400, 4_800, 9_600, 21_600];
static NEXT_TEMPORARY: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum RecoveryIntentState {
    Pending,
    Suppressed,
}

/// Recovery handoff derived from the local finalized head. Source peers come from
/// node configuration.
#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct RecoveryIntent {
    version: u8,
    state: RecoveryIntentState,
    attempts: u8,
    retry_after_unix_seconds: u64,
    chain_id: String,
    genesis_id: String,
    finalized_head: String,
    storage_mode: StorageMode,
    history_floor: u64,
    archive_capable: bool,
}

/// Owns the live notification receiver until a controlled restart handoff is needed.
pub(crate) struct HistoryRecoverySupervisor {
    receiver: broadcast::Receiver<HistoryRecoveryNotice>,
    data_dir: PathBuf,
    chain_id: Hash384,
    genesis_id: Hash384,
}

impl HistoryRecoverySupervisor {
    pub(crate) fn new(
        receiver: broadcast::Receiver<HistoryRecoveryNotice>,
        data_dir: PathBuf,
        chain_id: Hash384,
        genesis_id: Hash384,
    ) -> Self {
        Self {
            receiver,
            data_dir,
            chain_id,
            genesis_id,
        }
    }

    /// Waits for an eligible local recovery handoff.
    pub(crate) async fn wait_for_handoff(&mut self, store: &TraiDagChainStore) -> io::Result<()> {
        loop {
            let notice = match self.receiver.recv().await {
                Ok(notice) => notice,
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => {
                    return Err(io::Error::other(
                        "history recovery notification channel closed",
                    ));
                }
            };
            let status = store.storage_status().map_err(io::Error::other)?;
            let head = store.finalized_head().map_err(io::Error::other)?;
            let Some(intent) = RecoveryIntent::from_live_notice(
                self.chain_id,
                self.genesis_id,
                status,
                head,
                notice,
            ) else {
                continue;
            };
            if intent.schedule(&self.data_dir)? {
                return Ok(());
            }
        }
    }
}

/// Consume the matching handoff before networking so a failed recovery does not
/// trigger another automatic restart.
pub(crate) fn take_matching_handoff(
    data_dir: &Path,
    chain_id: Hash384,
    genesis_id: Hash384,
    status: StorageStatus,
    head: FinalizedHead,
) -> io::Result<bool> {
    take_matching_handoff_at(data_dir, chain_id, genesis_id, status, head, unix_seconds())
}

fn take_matching_handoff_at(
    data_dir: &Path,
    chain_id: Hash384,
    genesis_id: Hash384,
    status: StorageStatus,
    head: FinalizedHead,
    now: u64,
) -> io::Result<bool> {
    let path = intent_path(data_dir);
    let Some(intent) = RecoveryIntent::load_current_or_remove_older(&path)? else {
        return Ok(false);
    };
    if !intent.matches_local(chain_id, genesis_id, status, head) {
        remove_intent(&path)?;
        return Ok(false);
    }
    if !intent.due_at_start(now) {
        return Ok(false);
    }
    intent.suppress_at(now).persist(data_dir)?;
    Ok(true)
}

pub(crate) fn has_matching_handoff_context(
    data_dir: &Path,
    chain_id: Hash384,
    genesis_id: Hash384,
) -> io::Result<bool> {
    let path = intent_path(data_dir);
    let Some(intent) = RecoveryIntent::load_current_or_remove_older(&path)? else {
        return Ok(false);
    };
    let matches = intent.version == INTENT_VERSION
        && intent.chain_id == chain_id.to_hex()
        && intent.genesis_id == genesis_id.to_hex();
    if !matches {
        remove_intent(&path)?;
    }
    Ok(matches && intent.due_at_start(unix_seconds()))
}

impl RecoveryIntent {
    fn from_live_notice(
        chain_id: Hash384,
        genesis_id: Hash384,
        status: StorageStatus,
        head: FinalizedHead,
        notice: HistoryRecoveryNotice,
    ) -> Option<Self> {
        let expected_first_unserved_height = notice.local_head.height().checked_add(1)?;
        if head != notice.local_head
            || !status.permits_automatic_history_recovery()
            || status.body_history_floor != notice.local_history_floor
            || notice.local_head.chain_id() != chain_id
            || notice.local_history_floor > notice.local_head.height().saturating_add(1)
            || notice.first_unserved_height != expected_first_unserved_height
        {
            return None;
        }
        let intent = Self {
            version: INTENT_VERSION,
            state: RecoveryIntentState::Pending,
            attempts: 0,
            retry_after_unix_seconds: 0,
            chain_id: chain_id.to_hex(),
            genesis_id: genesis_id.to_hex(),
            finalized_head: hex::encode(notice.local_head.encode()),
            storage_mode: status.mode,
            history_floor: notice.local_history_floor,
            archive_capable: status.archive_capable,
        };
        intent.validate().ok()?;
        Some(intent)
    }

    fn matches_local(
        &self,
        chain_id: Hash384,
        genesis_id: Hash384,
        status: StorageStatus,
        head: FinalizedHead,
    ) -> bool {
        self.version == INTENT_VERSION
            && self.chain_id == chain_id.to_hex()
            && self.genesis_id == genesis_id.to_hex()
            && status.permits_automatic_history_recovery()
            && status.mode == self.storage_mode
            && status.body_history_floor == self.history_floor
            && status.archive_capable == self.archive_capable
            && self.finalized_head == hex::encode(head.encode())
    }

    fn same_recovery(&self, other: &Self) -> bool {
        self.version == other.version
            && self.chain_id == other.chain_id
            && self.genesis_id == other.genesis_id
            && self.finalized_head == other.finalized_head
            && self.storage_mode == other.storage_mode
            && self.history_floor == other.history_floor
            && self.archive_capable == other.archive_capable
    }

    fn suppress_at(mut self, now: u64) -> Self {
        self.attempts = self.attempts.saturating_add(1);
        self.state = RecoveryIntentState::Suppressed;
        self.retry_after_unix_seconds = now.saturating_add(retry_delay_seconds(self.attempts));
        self
    }

    /// Whether a start tries the recovery. One that failed is due again after the shortest wait,
    /// since a restart or an update may have removed what stopped it. That wait keeps a recovery
    /// that ends the process from looping.
    fn due_at_start(&self, now: u64) -> bool {
        match self.state {
            RecoveryIntentState::Pending => true,
            RecoveryIntentState::Suppressed => {
                let tried = self
                    .retry_after_unix_seconds
                    .saturating_sub(retry_delay_seconds(self.attempts));
                now >= tried.saturating_add(RETRY_DELAYS_SECONDS[0])
            }
        }
    }

    /// Returns false while a failed attempt for this local head is cooling down.
    fn schedule(&self, data_dir: &Path) -> io::Result<bool> {
        self.schedule_at(data_dir, unix_seconds())
    }

    fn schedule_at(&self, data_dir: &Path, now: u64) -> io::Result<bool> {
        let path = intent_path(data_dir);
        if let Some(current) = Self::load_current_or_remove_older(&path)?
            && current.same_recovery(self)
        {
            return match current.state {
                RecoveryIntentState::Pending => Ok(true),
                RecoveryIntentState::Suppressed if now < current.retry_after_unix_seconds => {
                    Ok(false)
                }
                RecoveryIntentState::Suppressed => {
                    let mut retry = self.clone();
                    retry.attempts = current.attempts;
                    retry.persist(data_dir)?;
                    Ok(true)
                }
            };
        }
        self.persist(data_dir)?;
        Ok(true)
    }

    fn persist(&self, data_dir: &Path) -> io::Result<()> {
        let path = intent_path(data_dir);
        if Self::load_current_or_remove_older(&path)?
            .as_ref()
            .is_some_and(|current| {
                current.same_recovery(self)
                    && current.state == self.state
                    && current.attempts == self.attempts
                    && current.retry_after_unix_seconds == self.retry_after_unix_seconds
            })
        {
            return Ok(());
        }
        let parent = path.parent().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "history recovery intent has no parent directory",
            )
        })?;
        fs::create_dir_all(parent)?;
        let encoded = serde_json::to_vec(self).map_err(io::Error::other)?;
        let temporary = temporary_path(&path);
        let write = (|| -> io::Result<()> {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temporary)?;
            file.write_all(&encoded)?;
            file.sync_all()?;
            drop(file);
            match fs::symlink_metadata(&path) {
                Ok(_) => tenrai_platform::replace_file_atomically(&temporary, &path),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    tenrai_platform::install_file_atomically(&temporary, &path)
                }
                Err(error) => Err(error),
            }
        })();
        if write.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        write
    }

    #[cfg(test)]
    fn load(path: &Path) -> io::Result<Option<Self>> {
        let Some(intent) = Self::load_unchecked(path)? else {
            return Ok(None);
        };
        intent.validate()?;
        Ok(Some(intent))
    }

    fn load_current_or_remove_older(path: &Path) -> io::Result<Option<Self>> {
        let Some(intent) = Self::load_unchecked(path)? else {
            return Ok(None);
        };
        if intent.is_older() {
            remove_intent(path)?;
            return Ok(None);
        }
        intent.validate()?;
        Ok(Some(intent))
    }

    fn load_unchecked(path: &Path) -> io::Result<Option<Self>> {
        let metadata = match fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "history recovery intent is not a regular file",
            ));
        }
        if metadata.len() > MAX_INTENT_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "history recovery intent exceeds its byte limit",
            ));
        }
        let bytes = fs::read(path)?;
        let intent = serde_json::from_slice::<Self>(&bytes).map_err(io::Error::other)?;
        Ok(Some(intent))
    }

    const fn is_older(&self) -> bool {
        self.version != 0 && self.version < INTENT_VERSION
    }

    fn validate(&self) -> io::Result<()> {
        if self.version != INTENT_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "history recovery intent has an unsupported version",
            ));
        }
        let chain_id = parse_hash(&self.chain_id)?;
        let _ = parse_hash(&self.genesis_id)?;
        let head = decode_head(&self.finalized_head)?;
        if head.chain_id() != chain_id
            || self.history_floor > head.height().saturating_add(1)
            || (self.storage_mode != StorageMode::Archive && self.archive_capable)
            || (self.storage_mode == StorageMode::Archive
                && self.archive_capable
                && self.history_floor != 0)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "history recovery intent does not match its finalized head",
            ));
        }
        match self.state {
            RecoveryIntentState::Pending if self.retry_after_unix_seconds == 0 => {}
            RecoveryIntentState::Suppressed
                if self.attempts != 0 && self.retry_after_unix_seconds != 0 => {}
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "history recovery intent has an invalid retry state",
                ));
            }
        }
        Ok(())
    }
}

fn retry_delay_seconds(attempts: u8) -> u64 {
    let index = usize::from(attempts.saturating_sub(1));
    RETRY_DELAYS_SECONDS[index.min(RETRY_DELAYS_SECONDS.len() - 1)]
}

fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

fn intent_path(data_dir: &Path) -> PathBuf {
    data_dir.join("network").join(INTENT_FILE)
}

fn remove_intent(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "history recovery intent is not a regular file",
            ))
        }
        Ok(_) => fs::remove_file(path),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn parse_hash(value: &str) -> io::Result<Hash384> {
    let hash = Hash384::from_hex(value).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "history recovery intent has a malformed hash",
        )
    })?;
    (hash.to_hex() == value).then_some(hash).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "history recovery intent has a noncanonical hash",
        )
    })
}

fn decode_head(value: &str) -> io::Result<FinalizedHead> {
    if value.len() != FINALIZED_HEAD_RECORD_BYTES * 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "history recovery intent has a malformed finalized head",
        ));
    }
    let bytes = hex::decode(value).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "history recovery intent has a malformed finalized head",
        )
    })?;
    let bytes: [u8; FINALIZED_HEAD_RECORD_BYTES] = bytes.try_into().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "history recovery intent has a malformed finalized head",
        )
    })?;
    FinalizedHead::decode_record(&bytes)
        .map(|record| record.into_head())
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "history recovery intent has an invalid finalized head",
            )
        })
}

fn temporary_path(path: &Path) -> PathBuf {
    let sequence = NEXT_TEMPORARY.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    let name = format!(".{INTENT_FILE}.{nanos}.{}.{}", std::process::id(), sequence);
    path.with_file_name(name)
}

#[cfg(test)]
#[path = "tests/history_recovery.rs"]
mod tests;
