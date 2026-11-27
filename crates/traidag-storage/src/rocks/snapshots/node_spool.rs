//! Spool snapshot nodes to disk, then merge them in node-ID order with bounded memory.

use super::bootstrap_export::SnapshotNodeMembership;
use super::snapshot_node_sink::remove_sink_directory;
use rocksdb::{
    BlockBasedOptions, Cache, DB, DBCompressionType, IteratorMode, Options, ReadOptions,
    WriteOptions,
};
use std::{
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
};
use tenrai_primitives::Hash384;
use tenrai_traidag::{SnapshotNodeOutput, patricia::MapError};
use thiserror::Error;

const WRITE_BUFFER_BYTES: usize = 128 * 1024 * 1024;
const WRITE_BUFFERS: i32 = 2;
const BLOCK_CACHE_BYTES: usize = 64 * 1024 * 1024;
const BLOCK_BYTES: usize = 64 * 1024;
const FILE_BYTES: u64 = 1024 * 1024 * 1024;
const SCAN_READAHEAD_BYTES: usize = 4 * 1024 * 1024;
/// Compactions wait for the merge in `seal`; flushed runs may pile up until then.
const UNLIMITED_RUNS: i32 = 1 << 30;

#[derive(Debug, Error)]
pub enum SnapshotNodeSpoolError {
    #[error("snapshot node spool destination already exists")]
    DestinationExists,
    #[error("snapshot node spool destination has no parent directory")]
    DestinationParent,
    #[error("snapshot node spool has a malformed node key")]
    StoredNodeKey,
    #[error("snapshot node spool was read before it was sealed")]
    NotSealed,
    #[error(transparent)]
    Sink(#[from] super::snapshot_node_sink::RocksSnapshotStateNodeSinkError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Rocks(#[from] rocksdb::Error),
}

/// Errors while reading a sealed spool back.
#[derive(Debug)]
pub enum SnapshotNodeSpoolVisitError<E> {
    Spool(SnapshotNodeSpoolError),
    Visitor(E),
}

/// A temporary store for one export, deleted when the export ends.
pub struct SnapshotNodeSpool {
    path: PathBuf,
    db: DB,
    writes: WriteOptions,
    sealed: bool,
}

impl SnapshotNodeSpool {
    pub fn create(path: impl AsRef<Path>) -> Result<Self, SnapshotNodeSpoolError> {
        let path = path.as_ref();
        let parent = path
            .parent()
            .ok_or(SnapshotNodeSpoolError::DestinationParent)?;
        fs::create_dir_all(parent)?;
        match fs::create_dir(path) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                return Err(SnapshotNodeSpoolError::DestinationExists);
            }
            Err(error) => return Err(error.into()),
        }
        let native_path = super::database_path::existing(path)?;
        let db = DB::open(&spool_options(), native_path.as_ref())?;
        // Nothing here outlives the export, so nothing needs to survive a crash.
        let mut writes = WriteOptions::default();
        writes.disable_wal(true);
        Ok(Self {
            path: path.to_path_buf(),
            db,
            writes,
            sealed: false,
        })
    }

    /// Merges what was written, so that it reads back in order and each node once.
    pub fn seal(&mut self) -> Result<(), SnapshotNodeSpoolError> {
        self.db.flush()?;
        self.db.compact_range::<&[u8], &[u8]>(None, None);
        self.sealed = true;
        Ok(())
    }

    /// Visits each node once, by ascending id.
    pub fn for_each_node<E>(
        &self,
        mut visit: impl FnMut(Hash384, &[u8]) -> Result<(), E>,
    ) -> Result<(), SnapshotNodeSpoolVisitError<E>> {
        if !self.sealed {
            return Err(SnapshotNodeSpoolVisitError::Spool(
                SnapshotNodeSpoolError::NotSealed,
            ));
        }
        let mut reads = ReadOptions::default();
        reads.fill_cache(false);
        reads.set_readahead_size(SCAN_READAHEAD_BYTES);
        for entry in self.db.iterator_opt(IteratorMode::Start, reads) {
            let (key, value) = entry.map_err(|error| {
                SnapshotNodeSpoolVisitError::Spool(SnapshotNodeSpoolError::Rocks(error))
            })?;
            let id = Hash384(key.as_ref().try_into().map_err(|_| {
                SnapshotNodeSpoolVisitError::Spool(SnapshotNodeSpoolError::StoredNodeKey)
            })?);
            visit(id, value.as_ref()).map_err(SnapshotNodeSpoolVisitError::Visitor)?;
        }
        Ok(())
    }

    /// Closes the store and removes its directory.
    pub fn close_and_remove(self) -> Result<(), SnapshotNodeSpoolError> {
        let Self { path, db, .. } = self;
        drop(db);
        remove_sink_directory(&path)?;
        Ok(())
    }
}

impl SnapshotNodeOutput for SnapshotNodeSpool {
    /// A walk does not ask the unsorted runs: a node written twice is merged into one by `seal`,
    /// and only the small maps of epoch snapshots share nodes at all.
    fn holds_node(&self, id: Hash384) -> Result<bool, MapError> {
        if !self.sealed {
            return Ok(false);
        }
        self.contains_snapshot_node(&id)
    }

    fn write_node(&mut self, id: Hash384, bytes: &[u8]) -> Result<(), MapError> {
        self.db
            .put_opt(id.as_bytes(), bytes, &self.writes)
            .map_err(|error| MapError::Reader(error.to_string()))
    }
}

impl SnapshotNodeMembership for SnapshotNodeSpool {
    fn contains_snapshot_node(&self, id: &Hash384) -> Result<bool, MapError> {
        self.db
            .get_pinned(id.as_bytes())
            .map(|value| value.is_some())
            .map_err(|error| MapError::Reader(error.to_string()))
    }
}

fn spool_options() -> Options {
    let mut blocks = BlockBasedOptions::default();
    blocks.set_block_size(BLOCK_BYTES);
    blocks.set_block_cache(&Cache::new_lru_cache(BLOCK_CACHE_BYTES));
    blocks.set_cache_index_and_filter_blocks(true);
    blocks.set_bloom_filter(10.0, false);

    let mut options = Options::default();
    options.create_if_missing(true);
    options.set_max_open_files(super::schema::open_files());
    options.set_block_based_table_factory(&blocks);
    options.set_compression_type(DBCompressionType::None);
    options.set_write_buffer_size(WRITE_BUFFER_BYTES);
    options.set_max_write_buffer_number(WRITE_BUFFERS);
    options.set_target_file_size_base(FILE_BYTES);
    options.set_disable_auto_compactions(true);
    options.set_level_zero_file_num_compaction_trigger(UNLIMITED_RUNS);
    options.set_level_zero_slowdown_writes_trigger(UNLIMITED_RUNS);
    options.set_level_zero_stop_writes_trigger(UNLIMITED_RUNS);
    options.set_soft_pending_compaction_bytes_limit(0);
    options.set_hard_pending_compaction_bytes_limit(0);
    options.set_max_subcompactions(2);
    options
}
