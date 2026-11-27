use super::{
    CF_STATE_NODES, CF_VISITED, CF_WALKED_NODES, RocksSnapshotStateNodeSink,
    RocksSnapshotStateNodeSinkError, SinkPhase, VISIT_ENTRY_BYTES, crash_point,
};
use rocksdb::{IteratorMode, WriteBatch};
use tenrai_primitives::Hash384;

impl RocksSnapshotStateNodeSink {
    pub(super) fn begin_validation(&self) -> Result<(), RocksSnapshotStateNodeSinkError> {
        let mut phase = self
            .phase
            .lock()
            .map_err(|_| RocksSnapshotStateNodeSinkError::LockPoisoned)?;
        if *phase != SinkPhase::Ingesting {
            return Err(RocksSnapshotStateNodeSinkError::InvalidPhase);
        }
        self.flush_nodes()?;
        self.flush_walked()?;
        let walked = self.cf(CF_WALKED_NODES)?;
        self.db.flush_cf(&walked)?;
        self.db
            .compact_range_cf::<&[u8], &[u8]>(&walked, None, None);
        crash_point("sink-merged");
        let visited = self.cf(CF_VISITED)?;
        if self
            .db
            .iterator_cf(&visited, IteratorMode::Start)
            .next()
            .transpose()?
            .is_some()
        {
            return Err(RocksSnapshotStateNodeSinkError::InvalidPhase);
        }
        *phase = SinkPhase::Validating;
        Ok(())
    }

    pub(super) fn require_closure(&self) -> Result<(), RocksSnapshotStateNodeSinkError> {
        let mut phase = self
            .phase
            .lock()
            .map_err(|_| RocksSnapshotStateNodeSinkError::LockPoisoned)?;
        if *phase != SinkPhase::Validating {
            return Err(RocksSnapshotStateNodeSinkError::InvalidPhase);
        }
        self.flush_visits()?;
        let nodes = self.cf(CF_STATE_NODES)?;
        let visited = self.cf(CF_VISITED)?;
        let mut supplied = self.db.iterator_cf(&nodes, IteratorMode::Start);
        let mut seen = self.db.iterator_cf(&visited, IteratorMode::Start);
        loop {
            let supplied = supplied.next().transpose()?;
            let seen = seen.next().transpose()?;
            match (supplied, seen) {
                (None, None) => break,
                (Some((supplied, _)), Some((seen, _))) if supplied.as_ref() == seen.as_ref() => {}
                _ => return Err(RocksSnapshotStateNodeSinkError::ClosureMismatch),
            }
        }
        *phase = SinkPhase::Complete;
        Ok(())
    }

    pub(super) fn read(
        &self,
        id: Hash384,
    ) -> Result<Option<Vec<u8>>, RocksSnapshotStateNodeSinkError> {
        let phase = self
            .phase
            .lock()
            .map_err(|_| RocksSnapshotStateNodeSinkError::LockPoisoned)?;
        if !matches!(*phase, SinkPhase::Validating | SinkPhase::Complete) {
            return Err(RocksSnapshotStateNodeSinkError::InvalidPhase);
        }
        let nodes = self.cf(CF_STATE_NODES)?;
        let bytes = self
            .db
            .get_cf(&nodes, id.as_bytes())?
            .map(|bytes| self.mask.unframe(id.as_bytes(), bytes.as_ref()))
            .transpose()
            .map_err(|_| RocksSnapshotStateNodeSinkError::LocalMask)?;
        if bytes.is_some() {
            if *phase == SinkPhase::Validating {
                self.record_visit(id)?;
            }
            return Ok(bytes);
        }
        let walked = self.cf(CF_WALKED_NODES)?;
        self.db
            .get_cf(&walked, id.as_bytes())?
            .map(|bytes| self.mask.unframe(id.as_bytes(), bytes.as_ref()))
            .transpose()
            .map_err(|_| RocksSnapshotStateNodeSinkError::LocalMask)
    }

    fn record_visit(&self, id: Hash384) -> Result<(), RocksSnapshotStateNodeSinkError> {
        let flush = {
            let mut pending = self
                .pending_visits
                .lock()
                .map_err(|_| RocksSnapshotStateNodeSinkError::LockPoisoned)?;
            pending.entries.push(id);
            pending.entries.len() >= self.visit_batch_entries()
        };
        if flush {
            self.flush_visits()?;
        }
        Ok(())
    }

    fn flush_visits(&self) -> Result<(), RocksSnapshotStateNodeSinkError> {
        let pending = {
            let mut pending = self
                .pending_visits
                .lock()
                .map_err(|_| RocksSnapshotStateNodeSinkError::LockPoisoned)?;
            std::mem::take(&mut *pending)
        };
        if pending.entries.is_empty() {
            return Ok(());
        }
        let column = self.cf(CF_VISITED)?;
        let mut batch = WriteBatch::default();
        for id in pending.entries {
            batch.put_cf(&column, id.as_bytes(), b"");
        }
        self.write_sync(batch)
    }

    fn visit_batch_entries(&self) -> usize {
        (self.limits.maximum_batch_bytes() / VISIT_ENTRY_BYTES).max(1)
    }
}
