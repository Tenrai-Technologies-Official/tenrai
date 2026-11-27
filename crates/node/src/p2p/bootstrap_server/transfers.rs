use super::*;
use crate::p2p::node_auth::NodeIdentityId;
use std::sync::{Arc, OnceLock};
use tenrai_primitives::Hash384;
use tenrai_traidag::SnapshotNamespace;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub(crate) struct TransferProgress {
    chain: ChainStore,
    identity: [u8; 32],
    height: u64,
    manifest: Hash384,
    marker: u64,
    bytes: u64,
}

impl TransferProgress {
    /// Only the matching successful transport terminal event reaches this path.
    pub(in crate::p2p) fn delivered(self) {
        let Some(permit) = progress_permit() else {
            return;
        };
        tokio::task::spawn_blocking(move || {
            if let Err(error) = self.chain.store().record_retention_transfer_progress(
                self.chain.genesis(),
                self.identity,
                self.height,
                self.manifest,
                self.marker,
                self.bytes,
            ) {
                tracing::warn!(%error, "snapshot transfer progress could not be persisted");
            }
            drop(permit);
        });
    }
}

/// At most one physical lease-progress write is queued or running process-wide.
/// Busy progress can be omitted safely; it never renews a lease or creates an unbounded queue.
fn progress_writes() -> Arc<Semaphore> {
    static WRITES: OnceLock<Arc<Semaphore>> = OnceLock::new();
    Arc::clone(WRITES.get_or_init(|| Arc::new(Semaphore::new(1))))
}
fn progress_permit() -> Option<OwnedSemaphorePermit> {
    progress_writes().try_acquire_owned().ok()
}
#[cfg(test)]
pub(in crate::p2p) async fn drain_transfer_acknowledgments_for_test(chain: &ChainStore) {
    loop {
        let (pending, running) = chain
            .store()
            .retention_transfer_acknowledgments_for_test()
            .expect("the store acknowledgment queue remains available");
        if pending == 0 && !running {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
}

#[cfg(test)]
pub(in crate::p2p) fn occupy_transfer_progress_for_test() -> OwnedSemaphorePermit {
    progress_permit().expect("the fixture owns the progress lane")
}

pub(in crate::p2p) fn acknowledge_transfer(
    chain: ChainStore,
    identity: NodeIdentityId,
    height: u64,
    cut_id: Hash384,
) {
    let job = match chain.store().try_queue_retention_transfer_acknowledgment(
        chain.genesis(),
        identity.to_bytes(),
        height,
        cut_id,
    ) {
        Ok(Some(job)) => job,
        Ok(None) => return,
        Err(error) => {
            tracing::warn!(%error, "snapshot transfer head could not be queued");
            return;
        }
    };
    tokio::task::spawn_blocking(move || {
        // The actual store and its DB ownership survive cancellation of the public swarm.
        let _physical_owner = chain;
        if let Err(error) = job() {
            tracing::warn!(%error, "snapshot transfer head could not be persisted");
        }
    });
}

impl BootstrapPackageResponder {
    /// Stable append-only private prefixes can rebase without pinning old mutable state.
    /// The first valid mutable request starts a bounded authenticated final-phase lease.
    pub(crate) fn respond_authenticated(
        &self,
        request: BootstrapRequest,
        identity: NodeIdentityId,
        allow_new_transfer: bool,
    ) -> BootstrapResponse {
        if let BootstrapRequest::Artifact(artifact) = &request
            && let Some(package) = self.mutable_package(*artifact)
            && let Some(chain) = &self.stored_bridges
        {
            match chain.store().begin_retention_transfer(
                chain.genesis(),
                identity.to_bytes(),
                package.target.height(),
                package.package.manifest_commitment(),
                allow_new_transfer,
            ) {
                Ok(true) => {}
                Ok(false) => return BootstrapResponse::Reject(BootstrapReject::Unavailable),
                Err(error) => {
                    tracing::warn!(%error, "snapshot final-phase lease could not be admitted");
                    return BootstrapResponse::Reject(BootstrapReject::Busy);
                }
            }
        }
        self.respond(request)
    }

    pub(crate) fn transfer_progress(
        &self,
        identity: NodeIdentityId,
        response: &BootstrapResponse,
    ) -> Option<TransferProgress> {
        let BootstrapResponse::Artifact(chunk) = response else {
            return None;
        };
        let request = chunk.request();
        let package = self.mutable_package(request)?;
        let BootstrapArtifact::Segment { namespace, index } = request.artifact() else {
            return None;
        };
        if index >= 1 << 24 || request.offset() >= 1 << 24 {
            return None;
        }
        let marker =
            ((u64::from(namespace.as_byte()) << 56) | (u64::from(index) << 24) | request.offset())
                .checked_add(1)?;
        Some(TransferProgress {
            chain: self.stored_bridges.clone()?,
            identity: identity.to_bytes(),
            height: package.target.height(),
            manifest: package.package.manifest_commitment(),
            marker,
            bytes: u64::try_from(chunk.bytes().len()).ok()?,
        })
    }

    fn mutable_package(
        &self,
        request: BootstrapArtifactRequest,
    ) -> Option<&ServedBootstrapPackage> {
        let BootstrapArtifact::Segment { namespace, index } = request.artifact() else {
            return None;
        };
        if matches!(
            namespace,
            SnapshotNamespace::PrivateRecordLog
                | SnapshotNamespace::PrivateNoteLog
                | SnapshotNamespace::PrivateSpendLog
        ) {
            return None;
        }
        let package = self.package_for_artifact(request)?;
        request
            .require_segment(package.package.manifest().segment(namespace, index)?)
            .ok()?;
        request.expected_chunk_bytes().ok()?;
        request
            .offset()
            .is_multiple_of(super::super::bootstrap_wire::MAX_BOOTSTRAP_CHUNK_BYTES as u64)
            .then_some(package)
    }
}
