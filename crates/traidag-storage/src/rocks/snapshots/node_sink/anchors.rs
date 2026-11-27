use super::{
    CF_ANCHOR_CHANGES, CF_ANCHOR_RELEASED, CF_STATE_NODES, CF_WALKED_NODES,
    RocksSnapshotStateNodeSink, RocksSnapshotStateNodeSinkError, RocksSnapshotStateNodeVisitError,
    SinkPhase, WALKED_SCAN_READAHEAD_BYTES,
};
use rocksdb::{IteratorMode, ReadOptions, WriteBatch, WriteOptions};
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    AnchorChangeError, AnchorChangeVisit, MAX_SNAPSHOT_FRAME_VALUE_BYTES, patricia::StateUpdate,
};

impl RocksSnapshotStateNodeSink {
    /// Stages anchor rows in stream order with the walked nodes.
    pub(super) fn insert_anchor_row(
        &self,
        index: u64,
        key: Hash384,
        value: &[u8],
    ) -> Result<(), RocksSnapshotStateNodeSinkError> {
        self.require_phase(SinkPhase::Ingesting)?;
        if value.is_empty() || value.len() > MAX_SNAPSHOT_FRAME_VALUE_BYTES {
            return Err(RocksSnapshotStateNodeSinkError::NodeBytes);
        }
        let position = index.to_be_bytes();
        let mut row = Vec::with_capacity(key.as_bytes().len() + value.len());
        row.extend_from_slice(key.as_bytes());
        row.extend_from_slice(value);
        let framed = self
            .mask
            .frame(&position, &row)
            .map_err(|_| RocksSnapshotStateNodeSinkError::LocalMask)?;
        let column = self.cf(CF_ANCHOR_CHANGES)?;
        let flush = {
            let mut pending = self
                .pending_walked
                .lock()
                .map_err(|_| RocksSnapshotStateNodeSinkError::LockPoisoned)?;
            pending.batch.put_cf(&column, position, &framed);
            pending.bytes += framed.len() + position.len();
            pending.bytes >= self.limits.maximum_batch_bytes()
        };
        if flush {
            self.flush_walked()?;
        }
        Ok(())
    }

    /// Visits anchor rows in stream order after validation.
    pub(super) fn visit_anchor_rows(
        &self,
        visit: &mut AnchorChangeVisit<'_>,
    ) -> Result<(), AnchorChangeError> {
        let store = |error: RocksSnapshotStateNodeSinkError| {
            self.note_local_error(&error);
            AnchorChangeError::Store(error.to_string())
        };
        if !matches!(
            self.phase().map_err(store)?,
            SinkPhase::Validating | SinkPhase::Complete
        ) {
            return Err(store(RocksSnapshotStateNodeSinkError::InvalidPhase));
        }
        let column = self.cf(CF_ANCHOR_CHANGES).map_err(store)?;
        let mut reads = ReadOptions::default();
        reads.fill_cache(false);
        reads.set_readahead_size(WALKED_SCAN_READAHEAD_BYTES);
        for entry in self.db.iterator_cf_opt(&column, reads, IteratorMode::Start) {
            let (position, framed) =
                entry.map_err(|error| store(RocksSnapshotStateNodeSinkError::Rocks(error)))?;
            let row = self
                .mask
                .unframe(position.as_ref(), framed.as_ref())
                .map_err(|_| store(RocksSnapshotStateNodeSinkError::LocalMask))?;
            if row.len() <= 48 {
                return Err(store(RocksSnapshotStateNodeSinkError::NodeBytes));
            }
            let (key, value) = row.split_at(48);
            let key = Hash384(
                key.try_into()
                    .map_err(|_| store(RocksSnapshotStateNodeSinkError::StoredNodeKey))?,
            );
            visit(key, value)?;
        }
        Ok(())
    }

    /// Saves rebuilt anchor nodes for the next cut and records their release at that height.
    pub(super) fn write_rebuilt(
        &self,
        height: u64,
        update: &StateUpdate,
    ) -> Result<(), RocksSnapshotStateNodeSinkError> {
        if !matches!(self.phase()?, SinkPhase::Validating | SinkPhase::Complete) {
            return Err(RocksSnapshotStateNodeSinkError::InvalidPhase);
        }
        let column = self.cf(CF_WALKED_NODES)?;
        let supplied = self.cf(CF_STATE_NODES)?;
        let released = self.cf(CF_ANCHOR_RELEASED)?;
        let released_at = (height + 1).to_be_bytes();
        let mut batch = WriteBatch::default();
        let mut nodes = 0_u64;
        let mut bytes = 0_u64;
        for (id, node) in update.nodes() {
            if node.is_empty() || node.len() > MAX_SNAPSHOT_FRAME_VALUE_BYTES {
                return Err(RocksSnapshotStateNodeSinkError::NodeBytes);
            }
            if self.db.get_pinned_cf(&column, id.as_bytes())?.is_some()
                || self.db.get_pinned_cf(&supplied, id.as_bytes())?.is_some()
            {
                continue;
            }
            let framed = self
                .mask
                .frame(id.as_bytes(), node)
                .map_err(|_| RocksSnapshotStateNodeSinkError::LocalMask)?;
            batch.put_cf(&column, id.as_bytes(), framed);
            let mut key = Vec::with_capacity(released_at.len() + id.as_bytes().len());
            key.extend_from_slice(&released_at);
            key.extend_from_slice(id.as_bytes());
            batch.put_cf(&released, key, []);
            nodes += 1;
            bytes += u64::try_from(node.len())
                .map_err(|_| RocksSnapshotStateNodeSinkError::CounterOverflow)?;
        }
        if batch.is_empty() {
            return Ok(());
        }
        let mut options = WriteOptions::default();
        options.disable_wal(true);
        self.db.write_opt(batch, &options)?;
        let mut stats = self
            .stats
            .lock()
            .map_err(|_| RocksSnapshotStateNodeSinkError::LockPoisoned)?;
        stats.nodes = stats
            .nodes
            .checked_add(nodes)
            .ok_or(RocksSnapshotStateNodeSinkError::CounterOverflow)?;
        stats.bytes = stats
            .bytes
            .checked_add(bytes)
            .ok_or(RocksSnapshotStateNodeSinkError::CounterOverflow)?;
        Ok(())
    }

    /// Visits released anchor nodes in cut-height order.
    pub fn for_each_anchor_release<E>(
        &self,
        mut visit: impl FnMut(u64, Hash384) -> Result<(), E>,
    ) -> Result<(), RocksSnapshotStateNodeVisitError<E>> {
        let sink = RocksSnapshotStateNodeVisitError::Sink;
        if self.phase().map_err(sink)? != SinkPhase::Complete {
            return Err(sink(RocksSnapshotStateNodeSinkError::InvalidPhase));
        }
        let released = self.cf(CF_ANCHOR_RELEASED).map_err(sink)?;
        for entry in self.db.iterator_cf(&released, IteratorMode::Start) {
            let (key, _) =
                entry.map_err(|error| sink(RocksSnapshotStateNodeSinkError::Rocks(error)))?;
            let (height, id) = key.split_at(8);
            let height = u64::from_be_bytes(
                height
                    .try_into()
                    .map_err(|_| sink(RocksSnapshotStateNodeSinkError::StoredNodeKey))?,
            );
            let id = Hash384(
                id.try_into()
                    .map_err(|_| sink(RocksSnapshotStateNodeSinkError::StoredNodeKey))?,
            );
            visit(height, id).map_err(RocksSnapshotStateNodeVisitError::Visitor)?;
        }
        Ok(())
    }
}
