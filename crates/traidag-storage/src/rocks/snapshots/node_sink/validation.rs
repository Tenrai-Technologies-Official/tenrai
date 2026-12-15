use super::{
    CF_STATE_NODES, CF_VISITED, CF_WALKED_NODES, LOCAL_MASK_FRAME_OVERHEAD,
    RocksSnapshotStateNodeSink, RocksSnapshotStateNodeSinkError, SinkPhase, VISIT_ENTRY_BYTES,
    crash_point,
};
use crate::{JobProgress, PROGRESS_EVERY, amount_in, progress::duration_text, size_text};
use rocksdb::{IteratorMode, WriteBatch};
use std::path::Path;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::Instant;
use tenrai_primitives::Hash384;

// The check reads some nodes more than once, so what it read is told without a share of the whole.
pub(super) struct StateRead {
    pub(super) bytes: u64,
    started: Instant,
    told: Instant,
}

impl StateRead {
    fn new() -> Self {
        let now = Instant::now();
        Self {
            bytes: 0,
            started: now,
            told: now,
        }
    }

    fn line(&self) -> String {
        amount_in(self.bytes, self.started.elapsed())
    }
}

impl RocksSnapshotStateNodeSink {
    pub(super) fn begin_validation(&self) -> Result<(), RocksSnapshotStateNodeSinkError> {
        let mut phase = self
            .phase
            .lock()
            .map_err(|_| RocksSnapshotStateNodeSinkError::LockPoisoned)?;
        if *phase != SinkPhase::Ingesting {
            return Err(RocksSnapshotStateNodeSinkError::InvalidPhase);
        }
        let merging = Instant::now();
        tracing::info!("merging the state of the snapshot before the check that it is complete");
        self.flush_nodes()?;
        self.flush_walked()?;
        let walked = self.cf(CF_WALKED_NODES)?;
        self.db.flush_cf(&walked)?;
        telling_while(&self.path, merging, || {
            self.db
                .compact_range_cf::<&[u8], &[u8]>(&walked, None, None);
        });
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
        let (_, state_bytes) = self.state_counts()?;
        tracing::info!(
            "merged it in {}; reading the state from its roots, {} of state nodes",
            duration_text(merging.elapsed()),
            size_text(state_bytes)
        );
        *self
            .checking
            .lock()
            .map_err(|_| RocksSnapshotStateNodeSinkError::LockPoisoned)? = Some(StateRead::new());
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
        self.going_on()?;
        self.flush_visits()?;
        if let Some(read) = self
            .checking
            .lock()
            .map_err(|_| RocksSnapshotStateNodeSinkError::LockPoisoned)?
            .take()
        {
            tracing::info!(
                "read the state of the snapshot, {}; confirming that each state node was read",
                read.line()
            );
        }
        // Each stored node is a frame of its bytes with the same overhead.
        let (state_nodes, state_bytes) = self.state_counts()?;
        let framed = state_nodes
            .saturating_mul(LOCAL_MASK_FRAME_OVERHEAD as u64)
            .saturating_add(state_bytes);
        let mut scan = JobProgress::new(framed, 0, PROGRESS_EVERY);
        let nodes = self.cf(CF_STATE_NODES)?;
        let visited = self.cf(CF_VISITED)?;
        let mut supplied = self.db.iterator_cf(&nodes, IteratorMode::Start);
        let mut seen = self.db.iterator_cf(&visited, IteratorMode::Start);
        let mut compared = 0_u64;
        loop {
            let supplied = supplied.next().transpose()?;
            let seen = seen.next().transpose()?;
            match (supplied, seen) {
                (None, None) => break,
                (Some((supplied, value)), Some((seen, _)))
                    if supplied.as_ref() == seen.as_ref() =>
                {
                    compared += 1;
                    if compared.is_multiple_of(4_096) {
                        self.going_on()?;
                    }
                    scan.add(value.len() as u64);
                    if scan.due() {
                        tracing::info!(
                            "confirming that each state node of the snapshot was read: {}",
                            scan.line()
                        );
                    }
                }
                _ => return Err(RocksSnapshotStateNodeSinkError::ClosureMismatch),
            }
        }
        tracing::info!(
            "each state node of the snapshot was read: {} confirmed",
            scan.finished()
        );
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
        if let Some(node) = &bytes {
            if *phase == SinkPhase::Validating {
                self.record_visit(id)?;
                self.note_read(node.len())?;
            }
            return Ok(bytes);
        }
        let walked = self.cf(CF_WALKED_NODES)?;
        let bytes = self
            .db
            .get_cf(&walked, id.as_bytes())?
            .map(|bytes| self.mask.unframe(id.as_bytes(), bytes.as_ref()))
            .transpose()
            .map_err(|_| RocksSnapshotStateNodeSinkError::LocalMask)?;
        if *phase == SinkPhase::Validating
            && let Some(node) = &bytes
        {
            self.note_read(node.len())?;
        }
        Ok(bytes)
    }

    fn note_read(&self, bytes: usize) -> Result<(), RocksSnapshotStateNodeSinkError> {
        let mut checking = self
            .checking
            .lock()
            .map_err(|_| RocksSnapshotStateNodeSinkError::LockPoisoned)?;
        if let Some(read) = checking.as_mut() {
            read.bytes = read.bytes.saturating_add(bytes as u64);
            if read.told.elapsed() >= PROGRESS_EVERY {
                read.told = Instant::now();
                tracing::info!(
                    "checking that the snapshot state is complete: read {}",
                    read.line()
                );
            }
        }
        Ok(())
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

// RocksDB merges in one call without telling how far it came: while it runs, a line every
// PROGRESS_EVERY tells that it goes on and how much the files of the sink hold. Without a thread
// for the lines the merge runs all the same; a merge that panics ends the lines too.
pub(super) fn telling_while(path: &Path, started: Instant, merge: impl FnOnce()) {
    std::thread::scope(|scope| {
        let (going, merged) = mpsc::channel::<()>();
        let teller = std::thread::Builder::new().spawn_scoped(scope, move || {
            while let Err(RecvTimeoutError::Timeout) = merged.recv_timeout(PROGRESS_EVERY) {
                let so_far = duration_text(started.elapsed());
                match directory_bytes(path) {
                    Some(bytes) => tracing::info!(
                        "merging the state of the snapshot: {so_far} so far, its files hold {}",
                        size_text(bytes)
                    ),
                    None => tracing::info!("merging the state of the snapshot: {so_far} so far"),
                }
            }
        });
        if let Err(error) = teller {
            tracing::debug!(%error, "the merge runs without progress lines");
        }
        merge();
        drop(going);
    });
}

// None when a file could not be read, as when the merge removes one meanwhile: no part sum.
fn directory_bytes(path: &Path) -> Option<u64> {
    let mut bytes = 0_u64;
    for entry in std::fs::read_dir(path).ok()? {
        let metadata = entry.ok()?.metadata().ok()?;
        if metadata.is_file() {
            bytes = bytes.saturating_add(metadata.len());
        }
    }
    Some(bytes)
}
