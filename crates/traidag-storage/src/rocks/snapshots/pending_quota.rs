use super::{
    SnapshotArtifactStoreError, StoreError, TraiDagStore,
    pending_snapshot_artifacts::{
        PendingSnapshotArtifactId, pending_snapshot_manifest_prefix,
        pending_snapshot_reservation_key, pending_snapshot_reservation_prefix,
    },
    schema::CF_RETENTION,
};
use rocksdb::{Direction, IteratorMode};
use std::collections::{BTreeMap, BTreeSet};
use tenrai_primitives::Hash384;
use tenrai_traidag::StateSnapshotManifest;

const MAX_PENDING_SNAPSHOT_ARTIFACTS: usize = 4;

/// Local capacity reserved for detached snapshot construction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PendingSnapshotArtifactLimits {
    max_artifacts: usize,
    max_artifact_bytes: u64,
    max_total_bytes: u64,
}

impl PendingSnapshotArtifactLimits {
    pub(crate) fn new(
        max_artifacts: usize,
        max_artifact_bytes: u64,
        max_total_bytes: u64,
    ) -> Result<Self, SnapshotArtifactStoreError> {
        if max_artifacts == 0
            || max_artifacts > MAX_PENDING_SNAPSHOT_ARTIFACTS
            || max_artifact_bytes == 0
            || max_total_bytes == 0
            || max_artifact_bytes > max_total_bytes
        {
            return Err(SnapshotArtifactStoreError::PendingQuotaLimits);
        }
        Ok(Self {
            max_artifacts,
            max_artifact_bytes,
            max_total_bytes,
        })
    }

    pub(super) fn admit(
        self,
        usage: PendingSnapshotUsage,
        artifact_bytes: u64,
    ) -> Result<(), SnapshotArtifactStoreError> {
        if artifact_bytes > self.max_artifact_bytes {
            return Err(SnapshotArtifactStoreError::PendingArtifactByteLimit);
        }
        if usage.artifact_count >= self.max_artifacts {
            return Err(SnapshotArtifactStoreError::PendingArtifactLimit);
        }
        let total = usage
            .reserved_bytes
            .checked_add(artifact_bytes)
            .ok_or(SnapshotArtifactStoreError::PendingQuotaOverflow)?;
        if total > self.max_total_bytes {
            return Err(SnapshotArtifactStoreError::PendingTotalByteLimit);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct PendingSnapshotUsage {
    pub(super) artifact_count: usize,
    pub(super) reserved_bytes: u64,
}

impl PendingSnapshotUsage {
    pub(super) fn release(self, bytes: u64) -> Result<Self, SnapshotArtifactStoreError> {
        Ok(Self {
            artifact_count: self
                .artifact_count
                .checked_sub(1)
                .ok_or(SnapshotArtifactStoreError::PendingQuotaOverflow)?,
            reserved_bytes: self
                .reserved_bytes
                .checked_sub(bytes)
                .ok_or(SnapshotArtifactStoreError::PendingQuotaOverflow)?,
        })
    }
}

impl TraiDagStore {
    pub(super) fn require_pending_snapshot_reservation(
        &self,
        id: PendingSnapshotArtifactId,
        manifest: &StateSnapshotManifest,
    ) -> Result<(), SnapshotArtifactStoreError> {
        let retention = self.cf(CF_RETENTION)?;
        let raw = self
            .db
            .get_cf(&retention, pending_snapshot_reservation_key(id))
            .map_err(StoreError::from)?
            .ok_or(SnapshotArtifactStoreError::PendingReservationMissing)?;
        let reserved = u64::from_be_bytes(
            raw.as_slice()
                .try_into()
                .map_err(|_| SnapshotArtifactStoreError::PendingReservationMalformed)?,
        );
        if reserved != pending_snapshot_declared_bytes(manifest)? {
            return Err(SnapshotArtifactStoreError::PendingReservationMismatch);
        }
        Ok(())
    }

    pub(super) fn pending_snapshot_usage(
        &self,
    ) -> Result<PendingSnapshotUsage, SnapshotArtifactStoreError> {
        let manifests = self.pending_snapshot_ids(pending_snapshot_manifest_prefix())?;
        let reservations = self.pending_snapshot_reservations()?;
        if manifests.len() != reservations.len()
            || manifests.iter().any(|id| !reservations.contains_key(id))
        {
            return Err(SnapshotArtifactStoreError::PendingReservationMismatch);
        }
        let reserved_bytes = reservations.values().try_fold(0_u64, |total, bytes| {
            total
                .checked_add(*bytes)
                .ok_or(SnapshotArtifactStoreError::PendingQuotaOverflow)
        })?;
        Ok(PendingSnapshotUsage {
            artifact_count: manifests.len(),
            reserved_bytes,
        })
    }

    pub(super) fn pending_snapshot_ids(
        &self,
        prefix: Vec<u8>,
    ) -> Result<BTreeSet<Hash384>, SnapshotArtifactStoreError> {
        let retention = self.cf(CF_RETENTION)?;
        let mut ids = BTreeSet::new();
        for entry in self
            .db
            .iterator_cf(&retention, IteratorMode::From(&prefix, Direction::Forward))
        {
            let (key, _) = entry.map_err(StoreError::from)?;
            if !key.starts_with(&prefix) {
                break;
            }
            let suffix = &key[prefix.len()..];
            let id = Hash384(
                suffix
                    .try_into()
                    .map_err(|_| SnapshotArtifactStoreError::PendingReservationMalformed)?,
            );
            ids.insert(id);
            if ids.len() > MAX_PENDING_SNAPSHOT_ARTIFACTS {
                return Err(SnapshotArtifactStoreError::PendingArtifactLimit);
            }
        }
        Ok(ids)
    }

    fn pending_snapshot_reservations(
        &self,
    ) -> Result<BTreeMap<Hash384, u64>, SnapshotArtifactStoreError> {
        let retention = self.cf(CF_RETENTION)?;
        let prefix = pending_snapshot_reservation_prefix();
        let mut reservations = BTreeMap::new();
        for entry in self
            .db
            .iterator_cf(&retention, IteratorMode::From(&prefix, Direction::Forward))
        {
            let (key, value) = entry.map_err(StoreError::from)?;
            if !key.starts_with(&prefix) {
                break;
            }
            let id = Hash384(
                key[prefix.len()..]
                    .try_into()
                    .map_err(|_| SnapshotArtifactStoreError::PendingReservationMalformed)?,
            );
            let bytes = u64::from_be_bytes(
                value
                    .as_ref()
                    .try_into()
                    .map_err(|_| SnapshotArtifactStoreError::PendingReservationMalformed)?,
            );
            if reservations.insert(id, bytes).is_some() {
                return Err(SnapshotArtifactStoreError::PendingReservationMalformed);
            }
            if reservations.len() > MAX_PENDING_SNAPSHOT_ARTIFACTS {
                return Err(SnapshotArtifactStoreError::PendingArtifactLimit);
            }
        }
        Ok(reservations)
    }
}

pub(super) fn pending_snapshot_declared_bytes(
    manifest: &StateSnapshotManifest,
) -> Result<u64, SnapshotArtifactStoreError> {
    manifest
        .segments()
        .iter()
        .try_fold(0_u64, |total, descriptor| {
            total
                .checked_add(u64::from(descriptor.encoded_bytes()))
                .ok_or(SnapshotArtifactStoreError::PendingQuotaOverflow)
        })
}
