use super::*;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

/// Reader traits erase concrete storage errors into map errors. Preserve local provenance
/// beside the isolated sink so a semantic retry cannot hide a disk or mask failure.
#[derive(Default)]
pub(super) struct ReadFailures(Arc<AtomicBool>);

impl RocksSnapshotStateNodeSink {
    pub fn local_read_failure(&self) -> Arc<AtomicBool> {
        self.read_failures.0.clone()
    }

    pub(super) fn note_local_result<T>(
        &self,
        result: Result<T, RocksSnapshotStateNodeSinkError>,
    ) -> Result<T, RocksSnapshotStateNodeSinkError> {
        if let Err(error) = &result {
            self.note_local_error(error);
        }
        result
    }

    pub(super) fn note_local_error(&self, error: &RocksSnapshotStateNodeSinkError) {
        use RocksSnapshotStateNodeSinkError::*;
        if !matches!(
            error,
            DuplicateNode | DuplicatePrivateRecovery | ClosureMismatch | NodeBytes
        ) {
            self.read_failures.0.store(true, Ordering::Release);
        }
    }
}

#[cfg(test)]
mod tests;
