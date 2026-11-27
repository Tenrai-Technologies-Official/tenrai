use super::*;
use tenrai_traidag::SnapshotNamespace;

pub(super) const CF_PRIVATE_RECOVERY: &str = "private_recovery";

impl RocksSnapshotStateNodeSink {
    pub(super) fn require_phase(
        &self,
        expected: SinkPhase,
    ) -> Result<(), RocksSnapshotStateNodeSinkError> {
        (self.phase()? == expected)
            .then_some(())
            .ok_or(RocksSnapshotStateNodeSinkError::InvalidPhase)
    }

    pub(super) fn phase(&self) -> Result<SinkPhase, RocksSnapshotStateNodeSinkError> {
        self.phase
            .lock()
            .map(|phase| *phase)
            .map_err(|_| RocksSnapshotStateNodeSinkError::LockPoisoned)
    }

    pub(super) fn insert_record(
        &self,
        index: u64,
        row: &[u8],
    ) -> Result<(), RocksSnapshotStateNodeSinkError> {
        self.require_phase(SinkPhase::Ingesting)?;
        if row.is_empty() || row.len() > MAX_SNAPSHOT_FRAME_VALUE_BYTES {
            return Err(RocksSnapshotStateNodeSinkError::NodeBytes);
        }
        let key = index.to_be_bytes();
        let framed = self
            .mask
            .frame(&key, row)
            .map_err(|_| RocksSnapshotStateNodeSinkError::LocalMask)?;
        self.db.put_cf(&self.cf(CF_RECORD_ROWS)?, key, framed)?;
        Ok(())
    }

    /// The rows of the record log in index order, once the sink is complete.
    pub fn for_each_record_row<E>(
        &self,
        mut visit: impl FnMut(u64, &[u8]) -> Result<(), E>,
    ) -> Result<(), RocksSnapshotStateNodeVisitError<E>> {
        let sink = RocksSnapshotStateNodeVisitError::Sink;
        if self.phase().map_err(sink)? != SinkPhase::Complete {
            return Err(sink(RocksSnapshotStateNodeSinkError::InvalidPhase));
        }
        let rows = self.cf(CF_RECORD_ROWS).map_err(sink)?;
        for entry in self.db.iterator_cf(&rows, IteratorMode::Start) {
            let (key, value) =
                entry.map_err(|error| sink(RocksSnapshotStateNodeSinkError::Rocks(error)))?;
            let index = <[u8; 8]>::try_from(key.as_ref())
                .map_err(|_| sink(RocksSnapshotStateNodeSinkError::StoredNodeKey))?;
            let row = self
                .mask
                .unframe(&index, value.as_ref())
                .map_err(|_| sink(RocksSnapshotStateNodeSinkError::LocalMask))?;
            visit(u64::from_be_bytes(index), &row)
                .map_err(RocksSnapshotStateNodeVisitError::Visitor)?;
        }
        Ok(())
    }

    pub(super) fn insert_private_row(
        &self,
        namespace: SnapshotNamespace,
        key: Hash384,
        row: &[u8],
    ) -> Result<(), RocksSnapshotStateNodeSinkError> {
        self.require_phase(SinkPhase::Ingesting)?;
        if row.is_empty() || row.len() > MAX_SNAPSHOT_FRAME_VALUE_BYTES {
            return Err(RocksSnapshotStateNodeSinkError::NodeBytes);
        }
        let mut stored_key = [0; 49];
        stored_key[0] = namespace.as_byte();
        stored_key[1..].copy_from_slice(key.as_bytes());
        let column = self.cf(CF_PRIVATE_RECOVERY)?;
        if self.db.get_cf(&column, stored_key)?.is_some() {
            return Err(RocksSnapshotStateNodeSinkError::DuplicatePrivateRecovery);
        }
        let mut batch = WriteBatch::default();
        if namespace == SnapshotNamespace::PrivateSpendLog {
            let mut seen = [b'u'; 49];
            if row.len() != 48 {
                return Err(RocksSnapshotStateNodeSinkError::NodeBytes);
            }
            seen[1..].copy_from_slice(row);
            if self.db.get_cf(&column, seen)?.is_some() {
                return Err(RocksSnapshotStateNodeSinkError::DuplicatePrivateRecovery);
            }
            batch.put_cf(&column, seen, []);
        }
        let framed = self
            .mask
            .frame(&stored_key, row)
            .map_err(|_| RocksSnapshotStateNodeSinkError::LocalMask)?;
        batch.put_cf(&column, stored_key, framed);
        self.db.write(batch)?;
        Ok(())
    }

    /// Streams authenticated recovery rows after validation, without collecting them.
    pub fn for_each_private_recovery_row<E>(
        &self,
        visit: impl FnMut(SnapshotNamespace, Hash384, &[u8]) -> Result<(), E>,
    ) -> Result<(), RocksSnapshotStateNodeVisitError<E>> {
        self.visit_private_rows(true, visit)
    }

    pub(super) fn visit_private_rows<E>(
        &self,
        complete: bool,
        mut visit: impl FnMut(SnapshotNamespace, Hash384, &[u8]) -> Result<(), E>,
    ) -> Result<(), RocksSnapshotStateNodeVisitError<E>> {
        let sink = RocksSnapshotStateNodeVisitError::Sink;
        let phase = self.phase().map_err(sink)?;
        if phase != SinkPhase::Complete && (complete || phase != SinkPhase::Validating) {
            return Err(sink(RocksSnapshotStateNodeSinkError::InvalidPhase));
        }
        let column = self.cf(CF_PRIVATE_RECOVERY).map_err(sink)?;
        for entry in self.db.iterator_cf(&column, IteratorMode::Start) {
            let (key, value) =
                entry.map_err(|e| sink(RocksSnapshotStateNodeSinkError::Rocks(e)))?;
            if key.first() == Some(&b'u') {
                continue;
            }
            let namespace = match key.first() {
                Some(21) => SnapshotNamespace::PrivateNoteLog,
                Some(22) => SnapshotNamespace::PrivateSpendLog,
                _ => return Err(sink(RocksSnapshotStateNodeSinkError::StoredNodeKey)),
            };
            let bytes: [u8; 48] = key
                .get(1..)
                .and_then(|s| s.try_into().ok())
                .ok_or_else(|| sink(RocksSnapshotStateNodeSinkError::StoredNodeKey))?;
            let row = self
                .mask
                .unframe(key.as_ref(), value.as_ref())
                .map_err(|_| sink(RocksSnapshotStateNodeSinkError::LocalMask))?;
            visit(namespace, Hash384(bytes), &row)
                .map_err(RocksSnapshotStateNodeVisitError::Visitor)?;
        }
        Ok(())
    }
}
