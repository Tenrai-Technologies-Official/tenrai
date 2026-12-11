use super::*;

impl SnapshotStateNodeSink for RocksSnapshotStateNodeSink {
    type Error = RocksSnapshotStateNodeSinkError;

    fn insert_state_node(&mut self, id: Hash384, bytes: &[u8]) -> Result<(), Self::Error> {
        self.going_on()?;
        self.insert(id, bytes)
    }

    fn insert_walked_node(&mut self, id: Hash384, bytes: &[u8]) -> Result<(), Self::Error> {
        self.going_on()?;
        self.insert_walked(id, bytes)
    }

    fn insert_record_row(&mut self, index: u64, row: &[u8]) -> Result<(), Self::Error> {
        self.going_on()?;
        self.insert_record(index, row)
    }

    fn insert_anchor_change(
        &mut self,
        index: u64,
        key: Hash384,
        value: &[u8],
    ) -> Result<(), Self::Error> {
        self.going_on()?;
        self.insert_anchor_row(index, key, value)
    }

    fn insert_private_recovery_row(
        &mut self,
        namespace: tenrai_traidag::SnapshotNamespace,
        key: Hash384,
        row: &[u8],
    ) -> Result<(), Self::Error> {
        self.going_on()?;
        self.insert_private_row(namespace, key, row)
    }

    fn visit_private_spend_rows(
        &self,
        visit: &mut dyn FnMut(Hash384, &[u8]),
    ) -> Result<(), Self::Error> {
        let result = self
            .visit_private_rows(false, |namespace, key, row| {
                if namespace == tenrai_traidag::SnapshotNamespace::PrivateSpendLog {
                    visit(key, row);
                }
                Ok(())
            })
            .map_err(|error| match error {
                RocksSnapshotStateNodeVisitError::Sink(error)
                | RocksSnapshotStateNodeVisitError::Visitor(error) => error,
            });
        self.note_local_result(result)
    }

    fn begin_closure_check(&self) -> Result<(), Self::Error> {
        self.begin_validation()
    }

    fn require_complete_closure(&self) -> Result<(), Self::Error> {
        self.require_closure()
    }
}

impl AnchorNodeStore for RocksSnapshotStateNodeSink {
    type WriteError = RocksSnapshotStateNodeSinkError;

    fn write_anchor_nodes(
        &self,
        height: u64,
        update: &StateUpdate,
    ) -> Result<(), Self::WriteError> {
        self.going_on()?;
        self.note_local_result(self.write_rebuilt(height, update))
    }
}

impl super::super::SnapshotAnchorNodes for RocksSnapshotStateNodeSink {
    fn visit_anchor_changes(
        &self,
        visit: &mut AnchorChangeVisit<'_>,
    ) -> Result<(), AnchorChangeError> {
        self.visit_anchor_rows(visit)
    }
}

impl RocksSnapshotStateNodeSink {
    /// RocksDB's counters, when `TENRAI_ROCKS_STATISTICS` was set as the sink opened.
    pub fn rocks_statistics(&self) -> Option<String> {
        self.db
            .property_value("rocksdb.options-statistics")
            .ok()
            .flatten()
    }
}

impl NodeReader for RocksSnapshotStateNodeSink {
    fn read_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, MapError> {
        self.going_on()
            .map_err(|error| MapError::Reader(error.to_string()))?;
        self.note_local_result(self.read(id))
            .map_err(|error| MapError::Reader(error.to_string()))
    }
}

impl OrderedIndexNodeReader for RocksSnapshotStateNodeSink {
    fn read_ordered_index_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, OrderedIndexError> {
        self.going_on()
            .map_err(|error| OrderedIndexError::Reader(error.to_string()))?;
        self.note_local_result(self.read(id))
            .map_err(|error| OrderedIndexError::Reader(error.to_string()))
    }
}

pub(super) fn require_new_destination(path: &Path) -> Result<(), RocksSnapshotStateNodeSinkError> {
    let parent = path
        .parent()
        .ok_or(RocksSnapshotStateNodeSinkError::DestinationParent)?;
    fs::create_dir_all(parent)?;
    match fs::create_dir(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {
            Err(RocksSnapshotStateNodeSinkError::DestinationExists)
        }
        Err(error) => Err(error.into()),
    }
}

pub(in crate::rocks) fn remove_sink_directory(
    path: &Path,
) -> Result<(), RocksSnapshotStateNodeSinkError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() {
        return Err(RocksSnapshotStateNodeSinkError::CleanupTargetSymlink);
    }
    if !metadata.is_dir() {
        return Err(RocksSnapshotStateNodeSinkError::CleanupTargetNotDirectory);
    }
    fs::remove_dir_all(path)?;
    Ok(())
}

pub(super) fn database_options() -> Options {
    let mut options = Options::default();

    if crate::measurement("TENRAI_ROCKS_STATISTICS").is_some() {
        options.enable_statistics();
    }
    // Reads past the operating system's file cache, so a measurement sees every block a lookup
    // takes from the disk.
    if crate::measurement("TENRAI_SNAPSHOT_DIRECT_READS").is_some() {
        options.set_use_direct_reads(true);
    }
    options.create_if_missing(true);
    options.create_missing_column_families(true);
    options.set_use_fsync(true);
    options.set_max_open_files(super::super::schema::open_files());
    options.set_compression_type(DBCompressionType::Zstd);
    options
}

pub(super) fn descriptors() -> Vec<ColumnFamilyDescriptor> {
    vec![
        ColumnFamilyDescriptor::new("default", Options::default()),
        ColumnFamilyDescriptor::new(CF_STATE_NODES, state_node_options()),
        ColumnFamilyDescriptor::new(CF_VISITED, Options::default()),
        ColumnFamilyDescriptor::new(CF_WALKED_NODES, walked_node_options()),
        ColumnFamilyDescriptor::new(CF_RECORD_ROWS, Options::default()),
        ColumnFamilyDescriptor::new(private_recovery::CF_PRIVATE_RECOVERY, Options::default()),
        ColumnFamilyDescriptor::new(CF_ANCHOR_CHANGES, Options::default()),
        ColumnFamilyDescriptor::new(CF_ANCHOR_RELEASED, Options::default()),
    ]
}

pub(super) fn state_node_options() -> Options {
    let mut blocks = BlockBasedOptions::default();
    blocks.set_block_cache(snapshot_node_cache());
    blocks.set_cache_index_and_filter_blocks(true);
    blocks.set_bloom_filter(10.0, false);

    let mut options = Options::default();
    options.set_block_based_table_factory(&blocks);
    options.set_compression_type(DBCompressionType::None);
    options
}

/// Use smaller blocks for random lookups during anchor reconstruction.
/// Partition the filters so each read brings only part of the filter into cache.
fn walked_node_options() -> Options {
    let mut blocks = BlockBasedOptions::default();
    blocks.set_block_size(
        super::super::schema::measured_kib("TENRAI_SNAPSHOT_WALKED_BLOCK_KIB")
            .unwrap_or(WALKED_BLOCK_BYTES),
    );
    blocks.set_block_cache(walked_node_cache());
    blocks.set_cache_index_and_filter_blocks(true);
    blocks.set_bloom_filter(10.0, false);
    blocks.set_index_type(BlockBasedIndexType::TwoLevelIndexSearch);
    blocks.set_partition_filters(true);
    blocks.set_metadata_block_size(WALKED_METADATA_BLOCK_BYTES);
    blocks.set_pin_top_level_index_and_filter(true);

    let mut options = Options::default();
    options.set_block_based_table_factory(&blocks);
    options.set_compression_type(DBCompressionType::None);
    options.set_write_buffer_size(WALKED_WRITE_BUFFER_BYTES);
    options.set_max_write_buffer_number(WALKED_WRITE_BUFFERS);
    options.set_target_file_size_base(WALKED_FILE_BYTES);
    options.set_disable_auto_compactions(true);
    options.set_level_zero_file_num_compaction_trigger(UNLIMITED_RUNS);
    options.set_level_zero_slowdown_writes_trigger(UNLIMITED_RUNS);
    options.set_level_zero_stop_writes_trigger(UNLIMITED_RUNS);
    options.set_soft_pending_compaction_bytes_limit(0);
    options.set_hard_pending_compaction_bytes_limit(0);
    options.set_max_subcompactions(2);
    options
}

fn walked_node_cache() -> &'static Cache {
    static CACHE: OnceLock<Cache> = OnceLock::new();
    CACHE.get_or_init(|| Cache::new_lru_cache(WALKED_CACHE_BYTES))
}

fn snapshot_node_cache() -> &'static Cache {
    static CACHE: OnceLock<Cache> = OnceLock::new();
    CACHE.get_or_init(|| Cache::new_lru_cache(SNAPSHOT_NODE_CACHE_BYTES))
}
