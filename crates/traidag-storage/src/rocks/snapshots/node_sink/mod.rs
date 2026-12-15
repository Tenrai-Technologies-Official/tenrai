use super::crash_point::crash_point;
use super::local_mask::{LOCAL_MASK_FRAME_OVERHEAD, LocalMask};
use rand_core::{OsRng, RngCore};
use rocksdb::{
    BlockBasedIndexType, BlockBasedOptions, Cache, ColumnFamilyDescriptor, DB, DBCompressionType,
    IteratorMode, Options, ReadOptions, WriteBatch, WriteOptions,
};
use std::{
    collections::HashSet,
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    AnchorChangeError, AnchorChangeVisit, AnchorNodeStore, MAX_SNAPSHOT_FRAME_VALUE_BYTES,
    SnapshotStateNodeSink,
    ordered_index::{OrderedIndexError, OrderedIndexNodeReader},
    patricia::{MapError, NodeReader, StateUpdate},
};
use thiserror::Error;

mod anchors;
mod cache;
#[cfg(test)]
mod flush_tests;
mod private_recovery;
mod read_failures;
mod validation;
pub(in crate::rocks) use cache::*;

const CF_STATE_NODES: &str = "state_nodes";
const CF_VISITED: &str = "visited";
/// Nodes verified during stream ingestion.
const CF_WALKED_NODES: &str = "walked_nodes";
const CF_RECORD_ROWS: &str = "record_rows";
/// Anchor changes applied after the snapshot is assembled.
const CF_ANCHOR_CHANGES: &str = "anchor_changes";
/// Rebuilt anchor nodes indexed by their release height.
const CF_ANCHOR_RELEASED: &str = "anchor_released";
/// State-node sink directory inside a reserved snapshot slot.
pub const SNAPSHOT_STATE_NODE_SINK_DIRECTORY: &str = ".snapshot-state-nodes";
const MIN_BATCH_BYTES: usize = MAX_SNAPSHOT_FRAME_VALUE_BYTES + LOCAL_MASK_FRAME_OVERHEAD + 48;
const DEFAULT_BATCH_BYTES: usize = 4 * 1024 * 1024;
const SNAPSHOT_NODE_CACHE_BYTES: usize = 8 * 1024 * 1024;
const VISIT_ENTRY_BYTES: usize = 64;
const WALKED_WRITE_BUFFER_BYTES: usize = 128 * 1024 * 1024;
const WALKED_WRITE_BUFFERS: i32 = 2;
const WALKED_BLOCK_BYTES: usize = 16 * 1024;
const WALKED_FILE_BYTES: u64 = 1024 * 1024 * 1024;
const WALKED_METADATA_BLOCK_BYTES: usize = 16 * 1024;
const WALKED_CACHE_BYTES: usize = 64 * 1024 * 1024;
const WALKED_SCAN_READAHEAD_BYTES: usize = 4 * 1024 * 1024;
/// Defer compaction until all walked nodes have arrived.
const UNLIMITED_RUNS: i32 = 1 << 30;

/// Limits one disk-backed snapshot node import.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RocksSnapshotStateNodeSinkLimits {
    maximum_batch_bytes: usize,
    /// Flush and compaction writes a second at most; none for a node that restores itself.
    write_bytes_per_second: Option<u64>,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum RocksSnapshotStateNodeSinkLimitsError {
    #[error("snapshot node batch is too small for one valid frame")]
    BatchTooSmall,
}

/// Errors from an isolated disk-backed snapshot node sink.
#[derive(Debug, Error)]
pub enum RocksSnapshotStateNodeSinkError {
    #[error("snapshot validation encountered a local state-node read failure")]
    LocalReadFailure,
    #[error("the node is stopping, so the snapshot check ends")]
    Stopped,
    #[error("snapshot node sink destination already exists")]
    DestinationExists,
    #[error("snapshot node sink destination has no parent directory")]
    DestinationParent,
    #[error("snapshot node sink cleanup target is a symbolic link")]
    CleanupTargetSymlink,
    #[error("snapshot node sink cleanup target is not a directory")]
    CleanupTargetNotDirectory,
    #[error("snapshot node sink cannot change phase")]
    InvalidPhase,
    #[error("snapshot node sink lock was poisoned")]
    LockPoisoned,
    #[error("snapshot repeats a state-node address")]
    DuplicateNode,
    #[error("snapshot repeats a private recovery row or raw nullifier")]
    DuplicatePrivateRecovery,
    #[error("snapshot state-node closure is incomplete or contains unreachable nodes")]
    ClosureMismatch,
    #[error("snapshot node store has a malformed state-node key")]
    StoredNodeKey,
    #[error("snapshot node batch byte accounting overflowed")]
    BatchBytesOverflow,
    #[error("snapshot state node is empty or exceeds the frame limit")]
    NodeBytes,
    #[error("snapshot state-node storage frame is invalid")]
    LocalMask,
    #[error("operating-system randomness is unavailable")]
    Randomness,
    #[error("snapshot node counter overflowed")]
    CounterOverflow,
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Rocks(#[from] rocksdb::Error),
}

/// Errors while streaming verified nodes into another fresh store.
#[derive(Debug)]
pub enum RocksSnapshotStateNodeVisitError<E> {
    Sink(RocksSnapshotStateNodeSinkError),
    Visitor(E),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SinkPhase {
    Ingesting,
    Validating,
    Complete,
}

#[derive(Default)]
struct PendingNodes {
    entries: Vec<(Hash384, Vec<u8>)>,
    ids: HashSet<Hash384>,
    bytes: usize,
}

#[derive(Default)]
struct PendingWalked {
    batch: WriteBatch,
    bytes: usize,
}

#[derive(Default)]
struct PendingVisits {
    entries: Vec<Hash384>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct SinkStats {
    nodes: u64,
    bytes: u64,
    state_nodes: u64,
    state_bytes: u64,
}

/// A fresh RocksDB-backed source for one snapshot's authenticated nodes.
pub struct RocksSnapshotStateNodeSink {
    read_failures: read_failures::ReadFailures,
    path: PathBuf,
    db: DB,
    mask: LocalMask,
    limits: RocksSnapshotStateNodeSinkLimits,
    phase: Mutex<SinkPhase>,
    pending_nodes: Mutex<PendingNodes>,
    pending_walked: Mutex<PendingWalked>,
    pending_visits: Mutex<PendingVisits>,
    stats: Mutex<SinkStats>,
    // What the check of the state has read so far.
    checking: Mutex<Option<validation::StateRead>>,
    /// Set when the node stops; a check beside it then ends instead of holding the stop up.
    stop: Option<Arc<AtomicBool>>,
}

impl RocksSnapshotStateNodeSinkLimits {
    pub const fn new(
        maximum_batch_bytes: usize,
    ) -> Result<Self, RocksSnapshotStateNodeSinkLimitsError> {
        if maximum_batch_bytes < MIN_BATCH_BYTES {
            return Err(RocksSnapshotStateNodeSinkLimitsError::BatchTooSmall);
        }
        Ok(Self {
            maximum_batch_bytes,
            write_bytes_per_second: None,
        })
    }

    pub const fn maximum_batch_bytes(self) -> usize {
        self.maximum_batch_bytes
    }

    /// Writes to the disk at most `bytes_per_second` in flushes and compactions, for a check that
    /// runs beside a node's own writing.
    pub const fn writing_at_most(mut self, bytes_per_second: u64) -> Self {
        self.write_bytes_per_second = Some(bytes_per_second);
        self
    }

    pub const fn write_bytes_per_second(self) -> Option<u64> {
        self.write_bytes_per_second
    }
}

impl Default for RocksSnapshotStateNodeSinkLimits {
    fn default() -> Self {
        Self::new(DEFAULT_BATCH_BYTES).expect("default snapshot node batch is valid")
    }
}

impl RocksSnapshotStateNodeSink {
    /// Creates a new isolated RocksDB directory for one snapshot import.
    pub fn create(
        path: impl AsRef<Path>,
        limits: RocksSnapshotStateNodeSinkLimits,
    ) -> Result<Self, RocksSnapshotStateNodeSinkError> {
        let mut mask_key = [0_u8; 32];
        OsRng
            .try_fill_bytes(&mut mask_key)
            .map_err(|_| RocksSnapshotStateNodeSinkError::Randomness)?;
        Self::create_with_mask_key(path, limits, mask_key)
    }

    /// Creates a new isolated RocksDB directory using a caller-owned mask key.
    pub fn create_with_mask_key(
        path: impl AsRef<Path>,
        limits: RocksSnapshotStateNodeSinkLimits,
        mask_key: [u8; 32],
    ) -> Result<Self, RocksSnapshotStateNodeSinkError> {
        let path = path.as_ref();
        require_new_destination(path)?;
        let native_path = super::database_path::existing(path)?;
        let mut options = database_options();
        if let Some(rate) = limits.write_bytes_per_second {
            // The live store and the throttled snapshot check share RocksDB's flush pool.
            // Each schedules one flush at a time.
            rocksdb::Env::new()?.set_high_priority_background_threads(2);
            options.set_ratelimiter(i64::try_from(rate).unwrap_or(i64::MAX), 100_000, 10);
        }
        let db = DB::open_cf_descriptors(&options, native_path.as_ref(), descriptors())?;
        Ok(Self {
            path: path.to_path_buf(),
            read_failures: read_failures::ReadFailures::default(),
            db,
            mask: LocalMask::new(mask_key),
            limits,
            phase: Mutex::new(SinkPhase::Ingesting),
            pending_nodes: Mutex::new(PendingNodes::default()),
            pending_walked: Mutex::new(PendingWalked::default()),
            pending_visits: Mutex::new(PendingVisits::default()),
            stats: Mutex::new(SinkStats::default()),
            checking: Mutex::new(None),
            stop: None,
        })
    }

    /// Ends every later write and read with [`RocksSnapshotStateNodeSinkError::Stopped`] once
    /// `stop` is set, as a node sets it when it stops: the runtime waits for its blocking work.
    pub fn stopping_with(mut self, stop: Arc<AtomicBool>) -> Self {
        self.stop = Some(stop);
        self
    }

    pub(super) fn going_on(&self) -> Result<(), RocksSnapshotStateNodeSinkError> {
        match &self.stop {
            Some(stop) if stop.load(Ordering::Acquire) => {
                Err(RocksSnapshotStateNodeSinkError::Stopped)
            }
            _ => Ok(()),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Closes the temporary database and removes its private directory.
    pub fn close_and_remove(self) -> Result<(), RocksSnapshotStateNodeSinkError> {
        let Self { path, db, .. } = self;
        drop(db);
        remove_sink_directory(&path)
    }

    pub fn node_count(&self) -> Result<u64, RocksSnapshotStateNodeSinkError> {
        Ok(self
            .stats
            .lock()
            .map_err(|_| RocksSnapshotStateNodeSinkError::LockPoisoned)?
            .nodes)
    }

    fn state_counts(&self) -> Result<(u64, u64), RocksSnapshotStateNodeSinkError> {
        let stats = self
            .stats
            .lock()
            .map_err(|_| RocksSnapshotStateNodeSinkError::LockPoisoned)?;
        Ok((stats.state_nodes, stats.state_bytes))
    }

    pub fn node_bytes(&self) -> Result<u64, RocksSnapshotStateNodeSinkError> {
        Ok(self
            .stats
            .lock()
            .map_err(|_| RocksSnapshotStateNodeSinkError::LockPoisoned)?
            .bytes)
    }

    /// Visits each closure-verified node without materializing the node set.
    pub fn for_each_state_node<E>(
        &self,
        mut visit: impl FnMut(Hash384, &[u8]) -> Result<(), E>,
    ) -> Result<(), RocksSnapshotStateNodeVisitError<E>> {
        if self
            .phase()
            .map_err(RocksSnapshotStateNodeVisitError::Sink)?
            != SinkPhase::Complete
        {
            return Err(RocksSnapshotStateNodeVisitError::Sink(
                RocksSnapshotStateNodeSinkError::InvalidPhase,
            ));
        }
        for column in [CF_STATE_NODES, CF_WALKED_NODES] {
            let nodes = self
                .cf(column)
                .map_err(RocksSnapshotStateNodeVisitError::Sink)?;
            let mut reads = ReadOptions::default();
            reads.fill_cache(false);
            reads.set_readahead_size(WALKED_SCAN_READAHEAD_BYTES);
            for entry in self.db.iterator_cf_opt(&nodes, reads, IteratorMode::Start) {
                let (key, value) = entry.map_err(|error| {
                    RocksSnapshotStateNodeVisitError::Sink(RocksSnapshotStateNodeSinkError::Rocks(
                        error,
                    ))
                })?;
                let id = Hash384(key.as_ref().try_into().map_err(|_| {
                    RocksSnapshotStateNodeVisitError::Sink(
                        RocksSnapshotStateNodeSinkError::StoredNodeKey,
                    )
                })?);
                let bytes = self
                    .mask
                    .unframe(id.as_bytes(), value.as_ref())
                    .map_err(|_| {
                        RocksSnapshotStateNodeVisitError::Sink(
                            RocksSnapshotStateNodeSinkError::LocalMask,
                        )
                    })?;
                visit(id, &bytes).map_err(RocksSnapshotStateNodeVisitError::Visitor)?;
            }
        }
        Ok(())
    }

    fn insert(&self, id: Hash384, bytes: &[u8]) -> Result<(), RocksSnapshotStateNodeSinkError> {
        self.require_phase(SinkPhase::Ingesting)?;
        if bytes.is_empty() || bytes.len() > MAX_SNAPSHOT_FRAME_VALUE_BYTES {
            return Err(RocksSnapshotStateNodeSinkError::NodeBytes);
        }
        self.require_unique(id)?;
        let entry_bytes = bytes
            .len()
            .checked_add(LOCAL_MASK_FRAME_OVERHEAD)
            .and_then(|bytes| bytes.checked_add(48))
            .ok_or(RocksSnapshotStateNodeSinkError::BatchBytesOverflow)?;
        let flush_before = {
            let pending = self
                .pending_nodes
                .lock()
                .map_err(|_| RocksSnapshotStateNodeSinkError::LockPoisoned)?;
            pending
                .bytes
                .checked_add(entry_bytes)
                .ok_or(RocksSnapshotStateNodeSinkError::BatchBytesOverflow)?
                > self.limits.maximum_batch_bytes()
                && !pending.entries.is_empty()
        };
        if flush_before {
            self.flush_nodes()?;
        }

        let framed = self
            .mask
            .frame(id.as_bytes(), bytes)
            .map_err(|_| RocksSnapshotStateNodeSinkError::LocalMask)?;
        {
            let mut pending = self
                .pending_nodes
                .lock()
                .map_err(|_| RocksSnapshotStateNodeSinkError::LockPoisoned)?;
            let pending_bytes = pending
                .bytes
                .checked_add(entry_bytes)
                .ok_or(RocksSnapshotStateNodeSinkError::BatchBytesOverflow)?;
            if !pending.ids.insert(id) {
                return Err(RocksSnapshotStateNodeSinkError::DuplicateNode);
            }
            pending.bytes = pending_bytes;
            pending.entries.push((id, framed));
        }
        {
            let mut stats = self
                .stats
                .lock()
                .map_err(|_| RocksSnapshotStateNodeSinkError::LockPoisoned)?;
            stats.nodes = stats
                .nodes
                .checked_add(1)
                .ok_or(RocksSnapshotStateNodeSinkError::CounterOverflow)?;
            let length = u64::try_from(bytes.len())
                .map_err(|_| RocksSnapshotStateNodeSinkError::CounterOverflow)?;
            stats.bytes = stats
                .bytes
                .checked_add(length)
                .ok_or(RocksSnapshotStateNodeSinkError::CounterOverflow)?;
            stats.state_nodes = stats
                .state_nodes
                .checked_add(1)
                .ok_or(RocksSnapshotStateNodeSinkError::CounterOverflow)?;
            stats.state_bytes = stats
                .state_bytes
                .checked_add(length)
                .ok_or(RocksSnapshotStateNodeSinkError::CounterOverflow)?;
        }
        if self
            .pending_nodes
            .lock()
            .map_err(|_| RocksSnapshotStateNodeSinkError::LockPoisoned)?
            .bytes
            == self.limits.maximum_batch_bytes()
        {
            self.flush_nodes()?;
        }
        Ok(())
    }

    /// Each walk yields a node once, so insertion skips the duplicate lookup.
    fn insert_walked(
        &self,
        id: Hash384,
        bytes: &[u8],
    ) -> Result<(), RocksSnapshotStateNodeSinkError> {
        self.require_phase(SinkPhase::Ingesting)?;
        if bytes.is_empty() || bytes.len() > MAX_SNAPSHOT_FRAME_VALUE_BYTES {
            return Err(RocksSnapshotStateNodeSinkError::NodeBytes);
        }
        let framed = self
            .mask
            .frame(id.as_bytes(), bytes)
            .map_err(|_| RocksSnapshotStateNodeSinkError::LocalMask)?;
        let column = self.cf(CF_WALKED_NODES)?;
        let flush = {
            let mut pending = self
                .pending_walked
                .lock()
                .map_err(|_| RocksSnapshotStateNodeSinkError::LockPoisoned)?;
            pending.batch.put_cf(&column, id.as_bytes(), &framed);
            pending.bytes += framed.len() + id.as_bytes().len();
            pending.bytes >= self.limits.maximum_batch_bytes()
        };
        let mut stats = self
            .stats
            .lock()
            .map_err(|_| RocksSnapshotStateNodeSinkError::LockPoisoned)?;
        stats.nodes = stats
            .nodes
            .checked_add(1)
            .ok_or(RocksSnapshotStateNodeSinkError::CounterOverflow)?;
        stats.bytes = stats
            .bytes
            .checked_add(
                u64::try_from(bytes.len())
                    .map_err(|_| RocksSnapshotStateNodeSinkError::CounterOverflow)?,
            )
            .ok_or(RocksSnapshotStateNodeSinkError::CounterOverflow)?;
        drop(stats);
        if flush {
            self.flush_walked()?;
        }
        Ok(())
    }

    /// A restart rebuilds walked nodes from the package.
    fn flush_walked(&self) -> Result<(), RocksSnapshotStateNodeSinkError> {
        let pending = {
            let mut pending = self
                .pending_walked
                .lock()
                .map_err(|_| RocksSnapshotStateNodeSinkError::LockPoisoned)?;
            std::mem::take(&mut *pending)
        };
        if pending.batch.is_empty() {
            return Ok(());
        }
        let mut options = WriteOptions::default();
        options.disable_wal(true);
        self.db.write_opt(pending.batch, &options)?;
        crash_point("sink-nodes");
        Ok(())
    }

    fn flush_nodes(&self) -> Result<(), RocksSnapshotStateNodeSinkError> {
        let pending = {
            let mut pending = self
                .pending_nodes
                .lock()
                .map_err(|_| RocksSnapshotStateNodeSinkError::LockPoisoned)?;
            std::mem::take(&mut *pending)
        };
        if pending.entries.is_empty() {
            return Ok(());
        }
        let column = self.cf(CF_STATE_NODES)?;
        let mut batch = WriteBatch::default();
        for (id, framed) in pending.entries {
            batch.put_cf(&column, id.as_bytes(), framed);
        }
        self.write_sync(batch)
    }

    fn require_unique(&self, id: Hash384) -> Result<(), RocksSnapshotStateNodeSinkError> {
        let pending = self
            .pending_nodes
            .lock()
            .map_err(|_| RocksSnapshotStateNodeSinkError::LockPoisoned)?;
        if pending.ids.contains(&id) {
            return Err(RocksSnapshotStateNodeSinkError::DuplicateNode);
        }
        drop(pending);

        let nodes = self.cf(CF_STATE_NODES)?;
        if self.db.get_cf(&nodes, id.as_bytes())?.is_some() {
            return Err(RocksSnapshotStateNodeSinkError::DuplicateNode);
        }
        Ok(())
    }

    fn cf(
        &self,
        name: &'static str,
    ) -> Result<std::sync::Arc<rocksdb::BoundColumnFamily<'_>>, RocksSnapshotStateNodeSinkError>
    {
        self.db
            .cf_handle(name)
            .ok_or(RocksSnapshotStateNodeSinkError::InvalidPhase)
    }

    fn write_sync(&self, batch: WriteBatch) -> Result<(), RocksSnapshotStateNodeSinkError> {
        let mut options = WriteOptions::default();
        options.set_sync(true);
        self.db.write_opt(batch, &options)?;
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn stored_state_node(
        &self,
        id: Hash384,
    ) -> Result<Option<Vec<u8>>, RocksSnapshotStateNodeSinkError> {
        for column in [CF_STATE_NODES, CF_WALKED_NODES] {
            let nodes = self.cf(column)?;
            if let Some(bytes) = self.db.get_cf(&nodes, id.as_bytes())? {
                return Ok(Some(bytes.to_vec()));
            }
        }
        Ok(None)
    }

    #[cfg(test)]
    pub(super) fn replace_stored_state_node(
        &self,
        id: Hash384,
        bytes: &[u8],
    ) -> Result<(), RocksSnapshotStateNodeSinkError> {
        for column in [CF_STATE_NODES, CF_WALKED_NODES] {
            let nodes = self.cf(column)?;
            if self.db.get_cf(&nodes, id.as_bytes())?.is_some() {
                self.db.put_cf(&nodes, id.as_bytes(), bytes)?;
            }
        }
        Ok(())
    }
}
