use super::StoreError;
use rocksdb::{
    BlockBasedIndexType, BlockBasedOptions, Cache, ColumnFamilyDescriptor, DB, DBCompressionType,
    Options,
};
use std::sync::OnceLock;
use std::{fs, path::Path};

pub(super) const CF_META: &str = "meta";
pub(super) const CF_MANIFEST: &str = "manifest";
pub(super) const CF_WORK_HEADER: &str = "work_header";
pub(super) const CF_WORK_BODY: &str = "work_body";
/// Versioned local projections, separate from canonical work and replay history.
pub(super) const CF_COMPACT_WORK: &str = "compact_work";
pub(super) const CF_WORK_PARENT: &str = "work_parent";
pub(super) const CF_WORK_CHILD: &str = "work_child";
pub(super) const CF_WORK_LOCAL: &str = "work_local";
pub(super) const CF_WORK_AVAILABILITY: &str = "work_availability";
pub(super) const CF_WORK_AVAILABILITY_HISTORY: &str = "work_availability_history";
pub(super) const CF_WORK_REGISTRATION: &str = "work_registration";
pub(super) const CF_WORK_FINALITY: &str = "work_finality";
pub(super) const CF_WORK_ANCHOR: &str = "work_anchor";
pub(super) const CF_CUT: &str = "cut";
pub(super) const CF_CUT_AVAILABILITY: &str = "cut_availability";
pub(super) const CF_VERIFIED_FINALITY: &str = "verified_finality";
pub(super) const CF_CUT_HEIGHT: &str = "cut_height";
pub(super) const CF_CUT_EXECUTION: &str = "cut_execution";
pub(super) const CF_CUT_STATE: &str = "cut_state";
pub(super) const CF_STATE_NODE: &str = "state_node";
pub(super) const CF_STATE_VALUE: &str = "state_value";
/// Releases of state nodes the head no longer holds, by height and by node, so an install can
/// drop what only old states still needed.
pub(super) const CF_STATE_RELEASE: &str = "state_release";
pub(super) const CF_DAA_STATE: &str = "daa_state";
pub(super) const CF_EMISSION_STATE: &str = "emission_state";
pub(super) const CF_QUEUE: &str = "queue";
pub(super) const CF_UTXO_BY_LOCK: &str = "utxo_by_lock";
pub(super) const CF_TX_LOCATION: &str = "tx_location";
pub(super) const CF_TX_LOCATION_HEIGHT: &str = "tx_location_height";
pub(super) const CF_WITNESS_LOCATION: &str = "witness_location";
/// Key-sorted local projection of the committed private nullifier set.
pub(super) const CF_TSP2_NULLIFIER_KEYS: &str = "tsp2_nullifier_keys";
pub(super) const CF_LOCK_HISTORY: &str = "lock_history";
pub(super) const CF_INDEX_META: &str = "index_meta";
pub(super) const CF_RETENTION: &str = "retention";
pub(super) const CF_SAFETY_EVIDENCE: &str = "safety_evidence";
pub(super) const CF_COMMITTEE_MEMBERS: &str = "committee_members";
pub(super) const CF_SIGNER_SAFETY: &str = "signer_safety";
pub(super) const CF_AVAILABILITY_SIGNER_SAFETY: &str = "availability_signer_safety";
pub(super) const CF_PROPOSER_SAFETY: &str = "proposer_safety";
pub(super) const CF_VALIDATOR_OUTBOX: &str = "validator_outbox";
pub(super) const CF_VALIDATOR_PREPARED_PROPOSAL: &str = "validator_prepared_proposal";
pub(super) const CF_CUT_SUMMARY: &str = "cut_summary";
pub(super) const CF_SNAPSHOT_BRIDGE: &str = "snapshot_bridge";
pub(super) const CF_TSP2_ARENA_META: &str = "tsp2_arena_meta";
pub(super) const CF_TSP2_ARENA_CELL: &str = "tsp2_arena_cell";
pub(super) const CF_TSP2_ARENA_BRANCH: &str = "tsp2_arena_branch";
pub(super) const CF_TSP2_ARENA_FREE_RANGE: &str = "tsp2_arena_free_range";
pub(super) const CF_TSP2_ENVELOPE: &str = "tsp2_envelope";
/// Compact TSP-2 finalized-state metadata, indexed by finalized height.
///
/// The column stays empty while private transfers are off.
pub(super) const CF_TSP2_FINALIZED_STATE: &str = "tsp2_finalized_state";
/// Retained, append-only TSP-2 private-note entries.
///
/// The column stays empty while private transfers are off.
pub(super) const CF_TSP2_NOTE_ENTRY: &str = "tsp2_note_entry";
/// Retained TSP-2 private-note tree branches.
///
/// The column stays empty while private transfers are off.
pub(super) const CF_TSP2_NOTE_BRANCH: &str = "tsp2_note_branch";
/// Opaque retained TSP-2 recipient capsules.
///
/// The column stays empty while private transfers are off.
pub(super) const CF_TSP2_CAPSULE: &str = "tsp2_capsule";
/// Retained TSP-2 private-note history metadata.
///
/// The column stays empty while private transfers are off.
pub(super) const CF_TSP2_HISTORY_META: &str = "tsp2_history_meta";

/// The items a cut ran, by item identifier: statement frames and signed registrations. Masked at
/// rest. Pruned nodes drop them below the body-history floor.
pub(super) const CF_TSP2_ITEM: &str = CF_TSP2_ENVELOPE;
/// The canonical item list of each cut that ran private items, by height.
pub(super) const CF_TSP2_CUT_ITEMS: &str = CF_TSP2_FINALIZED_STATE;
/// The nullifiers of each cut, by height and position, for wallets that read them after a restore.
pub(super) const CF_TSP2_NULLIFIER: &str = CF_TSP2_NOTE_BRANCH;

pub(super) const COLUMN_FAMILY_NAMES: [&str; 53] = [
    "default",
    CF_META,
    CF_MANIFEST,
    CF_WORK_HEADER,
    CF_WORK_BODY,
    CF_COMPACT_WORK,
    CF_WORK_PARENT,
    CF_WORK_CHILD,
    CF_WORK_LOCAL,
    CF_WORK_AVAILABILITY,
    CF_WORK_AVAILABILITY_HISTORY,
    CF_WORK_REGISTRATION,
    CF_WORK_FINALITY,
    CF_WORK_ANCHOR,
    CF_CUT,
    CF_CUT_AVAILABILITY,
    CF_VERIFIED_FINALITY,
    CF_CUT_HEIGHT,
    CF_CUT_EXECUTION,
    CF_CUT_STATE,
    CF_STATE_NODE,
    CF_STATE_VALUE,
    CF_DAA_STATE,
    CF_EMISSION_STATE,
    CF_QUEUE,
    CF_UTXO_BY_LOCK,
    CF_TX_LOCATION,
    CF_TX_LOCATION_HEIGHT,
    CF_WITNESS_LOCATION,
    CF_TSP2_NULLIFIER_KEYS,
    CF_LOCK_HISTORY,
    CF_INDEX_META,
    CF_RETENTION,
    CF_SAFETY_EVIDENCE,
    CF_COMMITTEE_MEMBERS,
    CF_SIGNER_SAFETY,
    CF_AVAILABILITY_SIGNER_SAFETY,
    CF_PROPOSER_SAFETY,
    CF_VALIDATOR_OUTBOX,
    CF_VALIDATOR_PREPARED_PROPOSAL,
    CF_CUT_SUMMARY,
    CF_SNAPSHOT_BRIDGE,
    CF_TSP2_ARENA_META,
    CF_TSP2_ARENA_CELL,
    CF_TSP2_ARENA_BRANCH,
    CF_TSP2_ARENA_FREE_RANGE,
    CF_TSP2_ENVELOPE,
    CF_TSP2_FINALIZED_STATE,
    CF_TSP2_NOTE_ENTRY,
    CF_TSP2_NOTE_BRANCH,
    CF_TSP2_CAPSULE,
    CF_TSP2_HISTORY_META,
    CF_STATE_RELEASE,
];

#[path = "schema/file_budget.rs"]
mod file_budget;

pub(super) const SCHEMA_VERSION: &[u8] = b"tenrai-traidag-rocks-state25";

/// Whether a store is there, in the one layout this build runs on; anything else is refused.
pub(super) fn validate_existing_layout(path: &Path) -> Result<bool, StoreError> {
    if path.join("CURRENT").is_file() {
        let native_path = super::database_path::existing(path)?;
        let mut stored = DB::list_cf(&Options::default(), native_path.as_ref())?;
        let mut current: Vec<_> = COLUMN_FAMILY_NAMES.into_iter().map(str::to_owned).collect();
        stored.sort_unstable();
        current.sort_unstable();
        if stored != current {
            return Err(StoreError::Schema);
        }
        return Ok(true);
    }

    if path.exists() && fs::read_dir(path)?.next().transpose()?.is_some() {
        return Err(StoreError::UninitializedDirectory);
    }
    Ok(false)
}

/// Allows a fresh database beside one isolated snapshot sink.
pub(super) fn validate_snapshot_staging_layout(
    path: &Path,
    sink_directory: &str,
) -> Result<(), StoreError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(StoreError::SnapshotStagingRoot);
        }
        Err(error) => return Err(error.into()),
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(StoreError::SnapshotStagingRoot);
    }

    match fs::symlink_metadata(path.join("CURRENT")) {
        Ok(_) => return Err(StoreError::SnapshotStagingRocksLayout),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }

    let mut entries = fs::read_dir(path)?;
    let entry = entries
        .next()
        .transpose()?
        .ok_or(StoreError::SnapshotStagingLayout)?;
    if entries.next().transpose()?.is_some()
        || entry.file_name().as_os_str() != std::ffi::OsStr::new(sink_directory)
    {
        return Err(StoreError::SnapshotStagingLayout);
    }

    let sink = fs::symlink_metadata(entry.path())?;
    if sink.file_type().is_symlink() || !sink.is_dir() {
        return Err(StoreError::SnapshotStagingLayout);
    }
    Ok(())
}

/// Bounds table readers and descriptors even on hosts without a reported file limit.
/// RocksDB reopens evicted tables when needed; retained chain history cannot raise this cap.
pub(super) fn open_files() -> i32 {
    file_budget::for_limit(tenrai_platform::open_file_limit())
}

/// What the file limit leaves a checkpoint opened beside the store, after the store's own tables.
pub(super) fn checkpoint_open_files() -> i32 {
    let own = u64::try_from(open_files()).unwrap_or(0);
    file_budget::for_limit(
        tenrai_platform::open_file_limit().map(|limit| limit.saturating_sub(own)),
    )
}

pub(super) fn options(create: bool, path: &Path) -> (Options, super::BackgroundWrites) {
    let mut options = common_options(create);
    let writes = super::background_io::background_writes(path);
    if writes == super::BackgroundWrites::Direct {
        options.set_use_direct_io_for_flush_and_compaction(true);
        options.set_compaction_readahead_size(2 * 1024 * 1024);
    }
    (options, writes)
}

pub(super) fn read_only_options() -> Options {
    common_options(false)
}

fn common_options(create: bool) -> Options {
    let mut options = Options::default();
    options.create_if_missing(create);
    options.create_missing_column_families(create);
    // Sync WAL contents and the metadata needed to read them.
    options.set_use_fsync(false);
    // No atomic flush, the synced WAL already keeps column families consistent.
    options.set_max_open_files(open_files());
    // A full WAL flushes column families that still hold old entries.
    // More WAL space reduces small flushes and the compactions they trigger.
    options.set_max_total_wal_size(WAL_BYTES);
    // RocksDB starts a new log only when it opens otherwise, and a node stays up for months.
    options.set_max_log_file_size(ROCKS_LOG_FILE_BYTES);
    options.set_keep_log_file_num(10);
    options.set_bytes_per_sync(1024 * 1024);
    // Use a fixed compaction and flush rate. A low auto-tuned rate can stall
    // writes when the next burst fills the memtables.
    options.set_ratelimiter(background_write_bytes_per_second(), 100_000, 10);
    options.set_max_background_jobs(BACKGROUND_JOBS);
    options.set_compression_type(DBCompressionType::Zstd);
    options.set_bottommost_compression_type(DBCompressionType::Zstd);
    options.set_level_compaction_dynamic_level_bytes(true);
    // For measurements only: RocksDB then counts cache hits, reads and bytes, read with
    // `TraiDagStore::rocks_property("rocksdb.options-statistics")`. A measurement build keeps these
    // tickers at a few atomic additions per operation; TENRAI_ROCKS_STATISTICS adds histograms and
    // timers, at some cost per operation.
    let all_statistics = crate::measurement("TENRAI_ROCKS_STATISTICS").is_some();
    if cfg!(feature = "measurement") || all_statistics {
        options.enable_statistics();
        if !all_statistics {
            options.set_statistics_level(rocksdb::statistics::StatsLevel::ExceptHistogramOrTimers);
        }
    }
    options
}

/// Reuse WAL files to reduce filesystem metadata writes.
pub(super) const REUSED_LOG_FILES: usize = 8;

pub(super) fn descriptors() -> Vec<ColumnFamilyDescriptor> {
    descriptors_for(COLUMN_FAMILY_NAMES)
}

fn descriptors_for(names: impl IntoIterator<Item = &'static str>) -> Vec<ColumnFamilyDescriptor> {
    names
        .into_iter()
        .map(|name| {
            let options = column_family_options(name);
            ColumnFamilyDescriptor::new(name, options)
        })
        .collect()
}

pub(super) fn column_family_options(name: &str) -> Options {
    match name {
        CF_STATE_NODE => state_node_options(),
        CF_STATE_RELEASE => state_release_options(),
        CF_WORK_BODY => canonical_body_options(),
        CF_COMPACT_WORK => compact_work_options(),
        CF_TSP2_ITEM | CF_TSP2_CAPSULE => work_body_options(),
        CF_WORK_AVAILABILITY | CF_WORK_AVAILABILITY_HISTORY => busy_column_options(),
        _ => column_options(),
    }
}

/// Keeps what stays pinned per table small: a table of 64 MiB takes under 10 KiB of it.
const METADATA_BLOCK_BYTES: usize = 16 * 1024;
const WAL_BYTES: u64 = 1024 * 1024 * 1024;
const ROCKS_LOG_FILE_BYTES: usize = 64 * 1024 * 1024;
const BACKGROUND_WRITE_BYTES_PER_SECOND: i64 = 256 * 1024 * 1024;

fn background_write_bytes_per_second() -> i64 {
    static NOTED: std::sync::Once = std::sync::Once::new();
    let Some(mib) = crate::measurement_text("TENRAI_ROCKS_BACKGROUND_WRITE_MIB")
        .and_then(|text| text.trim().parse::<i64>().ok())
        .filter(|mib| (8..=1024).contains(mib))
    else {
        return BACKGROUND_WRITE_BYTES_PER_SECOND;
    };
    NOTED.call_once(|| tracing::info!(mib, "flushes and compactions write at most this a second"));
    mib * 1024 * 1024
}

/// Column families written with every cut keep a third memtable, so one still being flushed does
/// not stop the next writes.
const BUSY_WRITE_BUFFERS: i32 = 3;
/// Keep short-lived state nodes in level 0 longer so pruning can reclaim them there.
const STATE_NODE_WRITE_BUFFER_BYTES: usize = 256 * 1024 * 1024;
const BACKGROUND_JOBS: i32 = 4;
/// Most column families take a few entries per cut, so a compaction merges tiny files into a large
/// one; waiting for more of them rewrites the large one half as often.
const L0_COMPACTION_TRIGGER: i32 = 8;
/// Compactions rewrite the live nodes of the oldest quarter of the blob files, and a file there
/// that is half garbage gets a compaction of its own.
const BLOB_GC_AGE_CUTOFF: f64 = 0.25;
const BLOB_GC_FORCE_THRESHOLD: f64 = 0.5;
/// An empty body is a few bytes and stays in the table.
const WORK_BODY_MIN_BLOB_BYTES: u64 = 256;
/// Small historical projections stay with their keys.
const COMPACT_WORK_MIN_BLOB_BYTES: u64 = 768;
/// A release list of a few dozen nodes still fits a table block.
const STATE_RELEASE_MIN_BLOB_BYTES: u64 = 4096;
/// Garbage collection reads the live blobs of an old file in file order, a few hundred bytes each:
/// one read answers hundreds of them. A compaction keeps one such buffer per old file it reads.
const BLOB_COMPACTION_READAHEAD_BYTES: u64 = 64 * 1024;

static BLOCK_CACHE: OnceLock<Cache> = OnceLock::new();

/// Share one RocksDB block cache across column families.
fn block_cache() -> &'static Cache {
    BLOCK_CACHE.get_or_init(|| {
        let configured = super::caches::size(super::caches::store_caches().block_cache_bytes);
        Cache::new_lru_cache(measured_size("TENRAI_BLOCK_CACHE_MIB").unwrap_or(configured))
    })
}

pub(super) fn block_cache_created() -> bool {
    BLOCK_CACHE.get().is_some()
}

/// A size in MiB that a measurement sets in place of the default, or `None`.
pub(super) fn measured_size(name: &str) -> Option<usize> {
    measured_count(name)?.checked_mul(1024 * 1024)
}

/// A size in KiB that a measurement sets in place of the default, or `None`.
pub(super) fn measured_kib(name: &str) -> Option<usize> {
    measured_count(name)?.checked_mul(1024)
}

/// A share from 1 to 100 percent set for a measurement, as a fraction, or `None`.
fn measured_percent(name: &str) -> Option<f64> {
    let percent = u32::try_from(measured_count(name)?).ok()?;
    (percent <= 100).then(|| f64::from(percent) / 100.0)
}

/// A positive count set for a measurement, such as a compaction trigger.
fn measured_count(name: &str) -> Option<usize> {
    crate::measurement_text(name)?
        .parse::<usize>()
        .ok()
        .filter(|count| *count > 0)
}

fn column_options() -> Options {
    let mut blocks = BlockBasedOptions::default();
    blocks.set_block_cache(block_cache());
    blocks.set_cache_index_and_filter_blocks(true);
    blocks.set_pin_l0_filter_and_index_blocks_in_cache(true);
    blocks.set_bloom_filter(10.0, false);
    // Whole filters and indexes can outgrow the block cache.
    // Partition them so a lookup loads only the relevant parts
    // of each table.
    blocks.set_index_type(BlockBasedIndexType::TwoLevelIndexSearch);
    blocks.set_partition_filters(true);
    blocks.set_metadata_block_size(METADATA_BLOCK_BYTES);
    blocks.set_pin_top_level_index_and_filter(true);

    let mut options = Options::default();
    options.set_block_based_table_factory(&blocks);
    options.set_level_zero_file_num_compaction_trigger(L0_COMPACTION_TRIGGER);
    options.set_compression_type(DBCompressionType::Lz4);
    options.set_bottommost_compression_type(DBCompressionType::Zstd);
    options.set_level_compaction_dynamic_level_bytes(true);
    options.set_blob_compaction_readahead_size(BLOB_COMPACTION_READAHEAD_BYTES);
    options
}

fn busy_column_options() -> Options {
    let mut options = column_options();
    options.set_max_write_buffer_number(BUSY_WRITE_BUFFERS);
    options
}

/// Store immutable nodes in blob files. Reserve the block cache for table
/// lookups because decoded nodes already have a dedicated cache.
fn state_node_options() -> Options {
    let mut options = busy_column_options();
    options.set_write_buffer_size(STATE_NODE_WRITE_BUFFER_BYTES);
    options.set_enable_blob_files(true);
    options.set_min_blob_size(64);
    options.set_blob_compression_type(DBCompressionType::None);
    options.set_enable_blob_gc(true);
    options.set_blob_gc_age_cutoff(BLOB_GC_AGE_CUTOFF);
    options.set_blob_gc_force_threshold(BLOB_GC_FORCE_THRESHOLD);
    // Storage profiling overrides for the compaction trigger, memtable size,
    // state-node blob cache and inline value cutoff.
    if let Some(trigger) = measured_count("TENRAI_STATE_NODE_L0_TRIGGER")
        .and_then(|trigger| i32::try_from(trigger).ok())
    {
        // Writes slow down and stop only well past the trigger, as they do at its default.
        options.set_level_zero_file_num_compaction_trigger(trigger);
        options.set_level_zero_slowdown_writes_trigger(trigger.saturating_mul(5) / 2);
        options.set_level_zero_stop_writes_trigger(trigger.saturating_mul(9) / 2);
    }
    if let Some(bytes) = measured_size("TENRAI_STATE_NODE_WRITE_BUFFER_MIB") {
        options.set_write_buffer_size(bytes);
    }
    // Tune blob compaction by the percentage of oldest files to revisit
    // and the percentage of garbage that triggers collection.
    if let Some(percent) = measured_percent("TENRAI_STATE_NODE_BLOB_GC_AGE_PERCENT") {
        options.set_blob_gc_age_cutoff(percent);
    }
    if let Some(percent) = measured_percent("TENRAI_STATE_NODE_BLOB_GC_FORCE_PERCENT") {
        options.set_blob_gc_force_threshold(percent);
    }
    if crate::measurement("TENRAI_STATE_NODE_BLOB_CACHE").is_some() {
        options.set_blob_cache(block_cache());
    }
    // Values next to their keys in the table blocks; garbage collection moves the blobs there.
    if crate::measurement("TENRAI_STATE_NODE_INLINE").is_some() {
        options.set_enable_blob_files(false);
    }
    options
}

/// Keep large release lists in blob files to avoid rewriting them during
/// compaction. They are read once at expiry, in height order. Small records
/// stay inline.
fn state_release_options() -> Options {
    let mut options = column_options();
    options.set_enable_blob_files(true);
    options.set_min_blob_size(STATE_RELEASE_MIN_BLOB_BYTES);
    options.set_blob_compression_type(DBCompressionType::None);
    options
}

fn canonical_body_options() -> Options {
    let mut options = work_body_options();
    if let Some(threshold) = measured_percent("TENRAI_WORK_BODY_BLOB_GC_FORCE_PERCENT") {
        let age_cutoff =
            measured_percent("TENRAI_WORK_BODY_BLOB_GC_AGE_PERCENT").unwrap_or(BLOB_GC_AGE_CUTOFF);
        options.set_enable_blob_gc(true);
        options.set_blob_gc_age_cutoff(age_cutoff);
        options.set_blob_gc_force_threshold(threshold);
    }
    options
}

fn compact_work_options() -> Options {
    let mut options = work_body_options();
    let cutoff = measured_count("TENRAI_COMPACT_WORK_MIN_BLOB_BYTES")
        .and_then(|value| u64::try_from(value).ok())
        .unwrap_or(COMPACT_WORK_MIN_BLOB_BYTES);
    options.set_min_blob_size(cutoff);
    options
}

/// Store large bodies, private proofs, and capsules in blobs so table compactions usually
/// move only keys. The masked values do not compress.
fn work_body_options() -> Options {
    let mut options = busy_column_options();
    options.set_periodic_compaction_seconds(24 * 60 * 60);
    options.set_enable_blob_files(true);
    options.set_min_blob_size(WORK_BODY_MIN_BLOB_BYTES);
    options.set_blob_compression_type(DBCompressionType::None);
    options.set_blob_cache(block_cache());
    options
}
