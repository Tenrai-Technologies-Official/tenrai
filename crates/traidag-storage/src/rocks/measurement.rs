use super::{
    StateNodeReads, StoreError, TraiDagStore, availability_history::AvailabilityHistoryRecord,
    schema,
};

impl TraiDagStore {
    /// Writes every memtable to a table file and compacts each column family once, so a short
    /// measurement counts everything a run wrote.
    pub fn flush_and_compact_for_measurement(&self) -> Result<(), StoreError> {
        for name in schema::COLUMN_FAMILY_NAMES {
            self.db.flush_cf(&self.cf(name)?)?;
        }
        for name in schema::COLUMN_FAMILY_NAMES {
            self.db
                .compact_range_cf(&self.cf(name)?, None::<&[u8]>, None::<&[u8]>);
        }
        Ok(())
    }

    /// The bytes each column family holds in table and blob files; after
    /// [`Self::flush_and_compact_for_measurement`] that is all it holds.
    pub fn column_sizes_for_measurement(&self) -> Result<Vec<(&'static str, u64)>, StoreError> {
        let mut sizes = Vec::with_capacity(schema::COLUMN_FAMILY_NAMES.len());
        for name in schema::COLUMN_FAMILY_NAMES {
            let column = self.cf(name)?;
            let mut bytes = 0;
            for property in [
                "rocksdb.total-sst-files-size",
                "rocksdb.total-blob-file-size",
            ] {
                bytes += self
                    .db
                    .property_int_value_cf(&column, property)?
                    .unwrap_or(0);
            }
            sizes.push((name, bytes));
        }
        Ok(sizes)
    }

    /// A RocksDB property of the whole database, such as `rocksdb.dbstats`.
    pub fn rocks_property(&self, name: &str) -> Option<String> {
        self.db.property_value(name).ok().flatten()
    }

    /// The RocksDB tickers, as `rocksdb.block.cache.data.miss COUNT : 12` in the statistics
    /// dump; none unless a measurement build turned statistics on.
    pub fn rocks_tickers(&self) -> Vec<(String, u64)> {
        let Some(dump) = self.rocks_property("rocksdb.options-statistics") else {
            return Vec::new();
        };
        dump.lines()
            .filter_map(|line| {
                let (name, count) = line.split_once(" COUNT : ")?;
                Some((name.trim().to_owned(), count.trim().parse().ok()?))
            })
            .collect()
    }

    /// A RocksDB property of one column family, such as `rocksdb.cfstats`.
    pub fn rocks_column_property(&self, column: &str, name: &str) -> Option<String> {
        let handle = self.db.cf_handle(column)?;
        self.db.property_value_cf(&handle, name).ok().flatten()
    }

    /// Drops one stored state node, as a damaged store would lack it.
    #[cfg(any(test, feature = "test-support"))]
    pub fn forget_state_node(&self, id: tenrai_primitives::Hash384) -> Result<(), StoreError> {
        self.db
            .delete_cf(&self.cf(schema::CF_STATE_NODE)?, id.as_bytes())?;
        self.state_history.note_node_deletions();
        self.nodes().forget(&[id]);
        Ok(())
    }

    /// Whether the state node `id` is in the store's tables, read past the node cache.
    #[cfg(any(test, feature = "test-support"))]
    pub fn state_node_on_disk_for_measurement(
        &self,
        id: tenrai_primitives::Hash384,
    ) -> Result<bool, StoreError> {
        Ok(self
            .db
            .get_pinned_cf(&self.cf(schema::CF_STATE_NODE)?, id.as_bytes())?
            .is_some())
    }

    /// Empties the node cache, so the next reads go to the tables as after a restart.
    #[cfg(any(test, feature = "test-support"))]
    pub fn clear_node_cache_for_measurement(&self) {
        self.nodes().clear();
    }

    /// Whether the node cache holds the state node `id`.
    #[cfg(any(test, feature = "test-support"))]
    pub fn state_node_cached_for_measurement(&self, id: tenrai_primitives::Hash384) -> bool {
        self.nodes().get(id).is_some()
    }

    /// The node ids the release record of `height` names; none without a record.
    #[cfg(any(test, feature = "test-support"))]
    pub fn state_release_ids_for_measurement(
        &self,
        height: u64,
    ) -> Result<Vec<tenrai_primitives::Hash384>, StoreError> {
        let mut key = [b'r'; 9];
        key[1..].copy_from_slice(&height.to_be_bytes());
        let Some(bytes) = self.db.get_cf(&self.cf(schema::CF_STATE_RELEASE)?, key)? else {
            return Ok(Vec::new());
        };
        let (ids, rest) = bytes.as_chunks::<48>();
        if !rest.is_empty() {
            return Err(StoreError::Corrupt);
        }
        Ok(ids
            .iter()
            .map(|id| tenrai_primitives::Hash384(*id))
            .collect())
    }

    /// The release records the store keeps: each height and how many node ids it names.
    pub fn state_release_counts_for_measurement(&self) -> Result<Vec<(u64, usize)>, StoreError> {
        let column = self.cf(schema::CF_STATE_RELEASE)?;
        let mut records = Vec::new();
        for entry in self.db.iterator_cf(
            &column,
            rocksdb::IteratorMode::From(b"r", rocksdb::Direction::Forward),
        ) {
            let (key, value) = entry?;
            if key.first() != Some(&b'r') {
                break;
            }
            let height = key
                .get(1..9)
                .and_then(|bytes| bytes.try_into().ok())
                .map(u64::from_be_bytes)
                .ok_or(StoreError::Corrupt)?;
            records.push((height, value.len() / 48));
        }
        Ok(records)
    }

    /// The state node reads of live execution since the store opened.
    pub fn state_node_reads_for_measurement(&self) -> StateNodeReads {
        self.nodes().reads()
    }

    /// How many availability history records keep only a count and how many their own work.
    pub fn availability_history_forms(&self) -> Result<(usize, usize), StoreError> {
        let column = self.cf(schema::CF_WORK_AVAILABILITY_HISTORY)?;
        let mut forms = (0, 0);
        for entry in self.db.iterator_cf(&column, rocksdb::IteratorMode::Start) {
            let (key, value) = entry?;
            let value = self
                .unmask_value(
                    schema::CF_WORK_AVAILABILITY_HISTORY,
                    &key,
                    Some(value.to_vec()),
                )?
                .ok_or(StoreError::Corrupt)?;
            if AvailabilityHistoryRecord::is_retained_reference(&value)
                .map_err(|_| StoreError::Corrupt)?
            {
                forms.0 += 1;
            } else {
                forms.1 += 1;
            }
        }
        Ok(forms)
    }
}
