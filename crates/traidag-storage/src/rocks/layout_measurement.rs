//! The state nodes of a copy of a store rewritten into one layout, so the cut path can be
//! measured on the same state laid out another way: compact in blob files, as the store keeps
//! them, or with every value in the table blocks next to its key.

use super::{StoreError, TraiDagStore, schema};
use rocksdb::{BottommostLevelCompaction, CompactOptions};

/// Storage layout for state-node values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StateNodeLayout {
    /// In blob files, as the store keeps them.
    Blobs,
    /// In the table blocks, next to their keys.
    Inline,
}

/// RocksDB properties for disk use and lookup fanout.
const LAYOUT_PROPERTIES: [&str; 12] = [
    "rocksdb.estimate-num-keys",
    "rocksdb.estimate-live-data-size",
    "rocksdb.live-sst-files-size",
    "rocksdb.total-sst-files-size",
    "rocksdb.num-blob-files",
    "rocksdb.live-blob-file-size",
    "rocksdb.live-blob-file-garbage-size",
    "rocksdb.total-blob-file-size",
    "rocksdb.num-files-at-level0",
    "rocksdb.num-files-at-level4",
    "rocksdb.num-files-at-level5",
    "rocksdb.num-files-at-level6",
];

impl TraiDagStore {
    /// Returns the disk metrics supported by this RocksDB column.
    pub fn state_node_layout_for_measurement(&self) -> Vec<(&'static str, u64)> {
        let Some(column) = self.db.cf_handle(schema::CF_STATE_NODE) else {
            return Vec::new();
        };
        LAYOUT_PROPERTIES
            .iter()
            .filter_map(|name| {
                let value = self.db.property_int_value_cf(&column, *name).ok()??;
                Some((*name, value))
            })
            .collect()
    }

    /// Rewrites every state node once, leaving no garbage, with its value moved into `layout`.
    /// For a copy of a store only: it takes as long as writing the whole column, and the store
    /// writes new values to blob files again once it is opened anew.
    pub fn compact_state_nodes_for_measurement(
        &self,
        layout: StateNodeLayout,
    ) -> Result<(), StoreError> {
        let column = self.cf(schema::CF_STATE_NODE)?;
        let blobs = match layout {
            StateNodeLayout::Blobs => "true",
            StateNodeLayout::Inline => "false",
        };
        self.db.set_options_cf(
            &column,
            &[
                ("enable_blob_files", blobs),
                ("enable_blob_garbage_collection", "true"),
                ("blob_garbage_collection_age_cutoff", "1.0"),
            ],
        )?;
        let mut options = CompactOptions::default();
        options.set_exclusive_manual_compaction(true);
        options.set_bottommost_level_compaction(BottommostLevelCompaction::Force);
        self.db
            .compact_range_cf_opt(&column, None::<&[u8]>, None::<&[u8]>, &options);
        Ok(())
    }
}
