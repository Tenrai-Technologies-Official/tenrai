use super::{DecodedStateCache, StateNodeReads, StoreError, TraiDagStore, schema};
use rocksdb::properties;

#[derive(Clone, Debug)]
pub struct StorageMemory {
    pub columns: Vec<ColumnMemory>,
    pub block_cache_bytes: Option<u64>,
    pub block_cache_pinned_bytes: Option<u64>,
    pub block_cache_capacity_bytes: Option<u64>,
    pub decoded_state_cache_bytes: Option<u64>,
    /// The decoded state cache's parts, unless a reader held it while the sample was taken.
    pub decoded_state_cache: Option<DecodedStateCache>,
    pub decoded_state_reads: StateNodeReads,
    pub running_flushes: Option<u64>,
    pub running_compactions: Option<u64>,
    pub state_release: StateReleaseMemory,
}

#[derive(Clone, Copy, Debug)]
pub struct ColumnMemory {
    pub name: &'static str,
    /// Includes unflushed and pinned flushed memtables.
    pub memtable_bytes: Option<u64>,
    /// Includes the active memtable.
    pub unflushed_memtable_bytes: Option<u64>,
    pub active_memtable_bytes: Option<u64>,
    pub table_reader_bytes: Option<u64>,
    pub immutable_memtables: Option<u64>,
}

#[derive(Clone, Copy, Debug)]
pub struct StateReleaseMemory {
    pub history_floor: Option<u64>,
    pub cursor: Option<u64>,
    pub pending_heights: Option<usize>,
    pub deferred_writes: u64,
}

impl TraiDagStore {
    /// Table reader estimates inspect cached readers across the current SST inventory.
    pub fn sample_memory(&self, include_table_readers: bool) -> Result<StorageMemory, StoreError> {
        let mut columns = Vec::with_capacity(schema::COLUMN_FAMILY_NAMES.len());
        for name in schema::COLUMN_FAMILY_NAMES {
            let column = self.cf(name)?;
            let property = |name| self.db.property_int_value_cf(&column, name);
            columns.push(ColumnMemory {
                name,
                memtable_bytes: property(properties::SIZE_ALL_MEM_TABLES)?,
                unflushed_memtable_bytes: property(properties::CUR_SIZE_ALL_MEM_TABLES)?,
                active_memtable_bytes: property(properties::CUR_SIZE_ACTIVE_MEM_TABLE)?,
                table_reader_bytes: if include_table_readers {
                    property(properties::ESTIMATE_TABLE_READERS_MEM)?
                } else {
                    None
                },
                immutable_memtables: property(properties::NUM_IMMUTABLE_MEM_TABLE)?,
            });
        }
        let property = |name| self.db.property_int_value(name);
        Ok(StorageMemory {
            columns,
            // All columns use the same block cache.
            block_cache_bytes: property(properties::BLOCK_CACHE_USAGE)?,
            block_cache_pinned_bytes: property(properties::BLOCK_CACHE_PINNED_USAGE)?,
            block_cache_capacity_bytes: property(properties::BLOCK_CACHE_CAPACITY)?,
            decoded_state_cache_bytes: self.nodes().try_cached_bytes().map(|bytes| bytes as u64),
            decoded_state_cache: self.nodes().try_state(),
            decoded_state_reads: self.nodes().reads(),
            running_flushes: property(properties::NUM_RUNNING_FLUSHES)?,
            running_compactions: property(properties::NUM_RUNNING_COMPACTIONS)?,
            state_release: self.sample_state_release()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{StoreIdentity, rocks::test_support::*};
    use tenrai_primitives::Hash384;

    #[test]
    fn storage_memory_samples_all_columns_and_observes_a_flush() {
        let path = test_directory("memory-sample");
        let identity =
            StoreIdentity::new(Hash384([1; 48]), Hash384([2; 48]), Hash384([3; 48])).unwrap();
        let store = TraiDagStore::open(&path, identity).unwrap();
        let column = store.cf(schema::CF_WORK_BODY).unwrap();
        store
            .db
            .put_cf(&column, b"fixture", vec![0; 256 << 10])
            .unwrap();

        let before = store.sample_memory(false).unwrap();
        assert!(
            before
                .columns
                .iter()
                .map(|row| row.name)
                .eq(schema::COLUMN_FAMILY_NAMES)
        );
        assert!(
            before
                .columns
                .iter()
                .all(|row| row.table_reader_bytes.is_none())
        );
        let body_bytes = |sample: &StorageMemory| {
            sample
                .columns
                .iter()
                .find(|row| row.name == schema::CF_WORK_BODY)
                .unwrap()
                .memtable_bytes
                .unwrap()
        };
        assert!(body_bytes(&before) >= 256 << 10);
        assert!(before.block_cache_capacity_bytes.unwrap() > 0);
        assert_eq!(before.decoded_state_cache_bytes, Some(0));
        assert_eq!(before.state_release.deferred_writes, 0);

        store.db.flush_cf(&column).unwrap();
        let after = store.sample_memory(true).unwrap();
        assert!(body_bytes(&after) < body_bytes(&before));
        assert!(
            after
                .columns
                .iter()
                .all(|row| row.table_reader_bytes.is_some())
        );

        drop(column);
        drop(store);
        remove_test_directory(path);
    }
}
