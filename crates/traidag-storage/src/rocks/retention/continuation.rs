use super::{RetentionMetadata, StoreError, TraiDagStore, schema::CF_RETENTION};
use rocksdb::WriteBatch;
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    BootstrapContinuation, BootstrapContinuationError, BootstrapContinuationLimits,
};
use thiserror::Error;

/// The continuation of the active retention snapshot, kept so the anchor states it was exported
/// from need not stay on disk. It carries work bodies, so it is masked like them.
pub(super) const CONTINUATION_KEY: &[u8] = b"retention/snapshot-continuation/v1";
/// The snapshot the stored continuation belongs to, its commitment and its length.
pub(super) const BINDING_KEY: &[u8] = b"retention/snapshot-continuation-binding/v1";
const BINDING_BYTES: usize = 48 + 48 + 8;

#[derive(Debug, Error)]
pub(super) enum RetentionContinuationError {
    #[error("the stored snapshot continuation does not match the snapshot it was kept for")]
    Mismatch,
    #[error(transparent)]
    Storage(#[from] StoreError),
    #[error(transparent)]
    Continuation(#[from] BootstrapContinuationError),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ContinuationBinding {
    manifest: Hash384,
    continuation: Hash384,
    length: u64,
}

impl TraiDagStore {
    /// Stages `continuation` as the one of the snapshot with this manifest commitment, in place
    /// of any other.
    pub(super) fn stage_retention_continuation(
        &self,
        batch: &mut WriteBatch,
        manifest: Hash384,
        continuation: &BootstrapContinuation,
    ) -> Result<(), StoreError> {
        let retention = self.cf(CF_RETENTION)?;
        let bytes = continuation.encode()?;
        let binding = ContinuationBinding {
            manifest,
            continuation: continuation.commitment(),
            length: bytes.len() as u64,
        };
        let stored = match &self.masked_values {
            Some(values) => values.frame_value(CF_RETENTION, CONTINUATION_KEY, &bytes)?,
            None => bytes,
        };
        batch.put_cf(&retention, CONTINUATION_KEY, stored);
        batch.put_cf(&retention, BINDING_KEY, binding.encode());
        Ok(())
    }

    /// Stages the removal of a stored continuation that is not the one of this snapshot.
    pub(super) fn stage_stale_retention_continuation_delete(
        &self,
        batch: &mut WriteBatch,
        manifest: Hash384,
    ) -> Result<(), StoreError> {
        if !self
            .retention_continuation_binding()?
            .is_some_and(|binding| binding.manifest == manifest)
        {
            let retention = self.cf(CF_RETENTION)?;
            batch.delete_cf(&retention, CONTINUATION_KEY);
            batch.delete_cf(&retention, BINDING_KEY);
        }
        Ok(())
    }

    /// Whether the snapshot `metadata` names passed its last check with a stored continuation, so
    /// it no longer reads the states it was exported from.
    pub(super) fn keeps_retention_continuation(
        &self,
        metadata: &RetentionMetadata,
    ) -> Result<bool, StoreError> {
        let manifest = metadata.checkpoint().snapshot().manifest_commitment();
        Ok(self
            .retention_continuation_binding()?
            .is_some_and(|binding| binding.manifest == manifest)
            && self.has_retention_recovery_proof(metadata)?)
    }

    /// The stored continuation of the snapshot with this manifest commitment, or `None` when none
    /// is stored for it. A stored one that does not match its binding is an error.
    pub(super) fn stored_retention_continuation(
        &self,
        manifest: Hash384,
        limits: BootstrapContinuationLimits,
    ) -> Result<Option<BootstrapContinuation>, RetentionContinuationError> {
        let Some(binding) = self.retention_continuation_binding()? else {
            return Ok(None);
        };
        if binding.manifest != manifest {
            return Ok(None);
        }
        if binding.length > limits.maximum_encoded_bytes() {
            return Err(BootstrapContinuationError::ByteLimit.into());
        }
        let retention = self.cf(CF_RETENTION)?;
        let stored = self
            .db
            .get_cf(&retention, CONTINUATION_KEY)
            .map_err(StoreError::from)?
            .ok_or(RetentionContinuationError::Mismatch)?;
        let bytes = match &self.masked_values {
            Some(values) => values
                .unframe_value(CF_RETENTION, CONTINUATION_KEY, &stored)
                .map_err(StoreError::from)?,
            None => stored,
        };
        if bytes.len() as u64 != binding.length {
            return Err(RetentionContinuationError::Mismatch);
        }
        let continuation = BootstrapContinuation::decode(&bytes, limits)?;
        if continuation.commitment() != binding.continuation {
            return Err(RetentionContinuationError::Mismatch);
        }
        Ok(Some(continuation))
    }

    /// Flips one byte of the stored snapshot continuation, the way a failing disk would.
    #[cfg(any(test, feature = "test-support"))]
    pub fn damage_retention_continuation(&self) -> Result<bool, StoreError> {
        let retention = self.cf(CF_RETENTION)?;
        let Some(mut stored) = self.db.get_cf(&retention, CONTINUATION_KEY)? else {
            return Ok(false);
        };
        let middle = stored.len() / 2;
        stored[middle] ^= 1;
        self.db.put_cf(&retention, CONTINUATION_KEY, stored)?;
        Ok(true)
    }

    fn retention_continuation_binding(&self) -> Result<Option<ContinuationBinding>, StoreError> {
        let retention = self.cf(CF_RETENTION)?;
        // A binding that does not decode belongs to no snapshot, so nothing relies on it.
        Ok(self
            .db
            .get_cf(&retention, BINDING_KEY)?
            .and_then(|bytes| ContinuationBinding::decode(&bytes)))
    }
}

impl ContinuationBinding {
    fn encode(self) -> [u8; BINDING_BYTES] {
        let mut bytes = [0_u8; BINDING_BYTES];
        bytes[..48].copy_from_slice(self.manifest.as_bytes());
        bytes[48..96].copy_from_slice(self.continuation.as_bytes());
        bytes[96..].copy_from_slice(&self.length.to_be_bytes());
        bytes
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let bytes: &[u8; BINDING_BYTES] = bytes.try_into().ok()?;
        Some(Self {
            manifest: Hash384(bytes[..48].try_into().ok()?),
            continuation: Hash384(bytes[48..96].try_into().ok()?),
            length: u64::from_be_bytes(bytes[96..].try_into().ok()?),
        })
    }
}
