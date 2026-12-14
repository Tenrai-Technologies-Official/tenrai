use super::{StoreError, TraiDagStore, schema};
use rocksdb::{Direction, IteratorMode, WriteBatch};
use tenrai_primitives::Hash384;
use tenrai_traidag::{FinalizedHead, GenesisDescriptor, RuleSchedule};

pub(in crate::rocks) const PROVIDER_PREFIX: &[u8] = b"retention/provider/";
const RETIRED_IMPORT: &[u8] = b"retention/provider/import-retired/v1";
const RECOVERED_CONTINUATION: &[u8] = b"retention/provider/imported-continuation/v1";
const READY_KEY: &[u8] = b"retention/provider/ready/v1";
const REJECTED_PREFIX: &[u8] = b"retention/provider/rejected/v1/";
const INSTALLED_PREFIX: &[u8] = b"retention/provider/installed/v1/";
const BINDING_BYTES: usize = 2 + 8 + 48;
mod transfers;
use transfers::{AckQueue, TransferPins};

#[cfg(test)]
mod tests;

#[derive(Default)]
pub(super) struct ProviderGate {
    required: bool,
    /// This process has installed a responder with a verified package and genesis bridge path.
    anchor: Option<u64>,
    // A replacement must pass the full background check in this process.
    replacement: Option<(u64, Hash384, Hash384)>,
    transfers: TransferPins,
    /// Local pending heads are separate from the durable transfer-pin codec.
    acknowledgments: AckQueue,
}

impl TraiDagStore {
    /// Hold across directory installation, installed binding and package cleanup reconciliation.
    /// Slow package construction and verification run outside this lock.
    pub fn retention_package_lifecycle(&self) -> Result<std::sync::MutexGuard<'_, ()>, StoreError> {
        self.state_history
            .provider_packages
            .lock()
            .map_err(|_| corrupt())
    }
    /// Requires a usable local bootstrap provider before deleting canonical history.
    /// A restart begins unvalidated even when its durable last-publication record exists.
    pub fn require_retention_provider(&self) -> Result<(), StoreError> {
        let mut gate = self.state_history.provider.lock().map_err(|_| corrupt())?;
        gate.required = true;
        Ok(())
    }

    /// The last durably published package, including while this process revalidates it.
    /// Package cleanup must preserve this directory until a replacement is published.
    pub fn retained_provider_package(&self) -> Result<Option<(u64, Hash384)>, StoreError> {
        self.db
            .get_cf(&self.cf(schema::CF_RETENTION)?, READY_KEY)?
            .map(|bytes| decode_binding(&bytes))
            .transpose()
    }

    /// The recovery marker already binds the manifest and head. Keep the matching continuation
    /// in the same slot so a different download cannot supply its bridge data after restart.
    pub fn record_imported_package(
        &self,
        height: u64,
        manifest: Hash384,
        continuation: Hash384,
    ) -> Result<(), StoreError> {
        let _install = self.install_lock.lock().map_err(|_| corrupt())?;
        let cf = self.cf(schema::CF_RETENTION)?;
        let marker = self
            .recovered_snapshot_marker()
            .map_err(|_| corrupt())?
            .ok_or_else(corrupt)?;
        if marker.manifest_commitment() != manifest
            || FinalizedHead::decode_record(&marker.head_record())
                .map_err(|_| corrupt())?
                .height()
                != height
            || self.db.get_cf(&cf, RECOVERED_CONTINUATION)?.is_some()
            || self.import_retired()?
        {
            return Err(corrupt());
        }
        let mut batch = WriteBatch::default();
        batch.put_cf(&cf, installed_key(height), manifest.as_bytes());
        batch.put_cf(&cf, RECOVERED_CONTINUATION, continuation.as_bytes());
        self.write_sync(batch)
    }

    /// A durable binding alone is insufficient during startup revalidation.
    pub fn checked_replacement(&self) -> Result<Option<(u64, Hash384, Hash384)>, StoreError> {
        Ok(self
            .state_history
            .provider
            .lock()
            .map_err(|_| corrupt())?
            .replacement)
    }

    /// Called under the package lifecycle lock after checking the bytes on disk.
    pub fn note_checked_replacement(
        &self,
        height: u64,
        manifest: Hash384,
        continuation: Hash384,
    ) -> Result<(), StoreError> {
        if self.imported_continuation()?.is_some()
            && self.retention_package_installed(height, manifest)?
        {
            self.state_history
                .provider
                .lock()
                .map_err(|_| corrupt())?
                .replacement = Some((height, manifest, continuation));
        }
        Ok(())
    }

    pub fn import_retired(&self) -> Result<bool, StoreError> {
        match self
            .db
            .get_cf(&self.cf(schema::CF_RETENTION)?, RETIRED_IMPORT)?
            .as_deref()
        {
            None => Ok(false),
            Some([1]) => Ok(true),
            _ => Err(corrupt()),
        }
    }

    /// Withdraw the old binding before deleting files. A restart can finish the deletion.
    pub fn retire_imported_package(
        &self,
        replacement: (u64, Hash384, Hash384),
    ) -> Result<bool, StoreError> {
        let _packages = self.retention_package_lifecycle()?;
        let _install = self.install_lock.lock().map_err(|_| corrupt())?;
        let Some(marker) = self.recovered_snapshot_marker().map_err(|_| corrupt())? else {
            return Ok(false);
        };
        let height = FinalizedHead::decode_record(&marker.head_record())
            .map_err(|_| corrupt())?
            .height();
        let (newer, manifest, _) = replacement;
        if newer <= height
            || self.imported_continuation()?.is_none()
            || self.retained_provider_package()? != Some((newer, manifest))
            || !self.retention_package_installed(newer, manifest)?
            || self.retention_provider_rejected(newer, manifest)?
            || self.retained_transfer_packages()?.contains(&height)
        {
            return Ok(false);
        }
        let gate = self.state_history.provider.lock().map_err(|_| corrupt())?;
        if gate.anchor != Some(newer) || gate.replacement != Some(replacement) {
            return Ok(false);
        }
        let cf = self.cf(schema::CF_RETENTION)?;
        let mut batch = WriteBatch::default();
        batch.delete_cf(&cf, installed_key(height));
        batch.delete_cf(&cf, RECOVERED_CONTINUATION);
        batch.put_cf(&cf, RETIRED_IMPORT, [1]);
        self.write_sync(batch)?;
        Ok(true)
    }

    pub fn imported_continuation(&self) -> Result<Option<Hash384>, StoreError> {
        self.db
            .get_cf(&self.cf(schema::CF_RETENTION)?, RECOVERED_CONTINUATION)?
            .map(|bytes| {
                bytes
                    .as_slice()
                    .try_into()
                    .map(Hash384)
                    .map_err(|_| corrupt())
            })
            .transpose()
    }

    /// Records a completed semantic export only after durable directory publication succeeded.
    pub fn record_retention_package_install(
        &self,
        height: u64,
        manifest: Hash384,
    ) -> Result<(), StoreError> {
        let _install = self.install_lock.lock().map_err(|_| corrupt())?;
        let mut batch = WriteBatch::default();
        batch.put_cf(
            &self.cf(schema::CF_RETENTION)?,
            installed_key(height),
            manifest.as_bytes(),
        );
        self.write_sync(batch)
    }

    pub fn retention_package_installed(
        &self,
        height: u64,
        manifest: Hash384,
    ) -> Result<bool, StoreError> {
        Ok(self.installed_retention_manifest(height)? == Some(manifest))
    }

    /// A missing binding can be recovered after a full check. A conflicting one must stay intact.
    pub fn installed_retention_manifest(&self, height: u64) -> Result<Option<Hash384>, StoreError> {
        self.db
            .get_cf(&self.cf(schema::CF_RETENTION)?, installed_key(height))?
            .map(|bytes| {
                bytes
                    .as_slice()
                    .try_into()
                    .map(Hash384)
                    .map_err(|_| corrupt())
            })
            .transpose()
    }

    /// Called only after package verification, genesis bridge verification and responder install.
    pub fn publish_retention_provider(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        target: FinalizedHead,
        manifest: Hash384,
    ) -> Result<(), StoreError> {
        // A package directory cannot disappear between the installed-binding check and ready write.
        let _packages = self.retention_package_lifecycle()?;
        self.finalized_state_at(
            genesis,
            rules,
            super::FinalizedStateLocator::new(
                target.height(),
                target.cut_id(),
                target.state_root(),
            ),
        )
        .map_err(|_| corrupt())?;
        let _install = self.install_lock.lock().map_err(|_| corrupt())?;
        if self.retention_provider_rejected(target.height(), manifest)? {
            return Err(corrupt());
        }
        if !self.retention_package_installed(target.height(), manifest)? {
            return Err(corrupt());
        }
        // Durable raw progress already proves the tail; publication cannot invent missing cuts.
        if self.read_body_history_floor().map_err(|_| corrupt())?
            > target.height().saturating_add(1)
        {
            return Err(corrupt());
        }
        let cf = self.cf(schema::CF_RETENTION)?;
        let mut batch = WriteBatch::default();
        batch.put_cf(&cf, READY_KEY, encode_binding(target.height(), manifest));
        let floor = self
            .read_body_history_floor()
            .map_err(|_| corrupt())?
            .saturating_sub(1);
        // A rejected package below the raw tail can never become eligible again.
        for entry in self
            .db
            .iterator_cf(&cf, IteratorMode::From(REJECTED_PREFIX, Direction::Forward))
        {
            let (key, _) = entry?;
            if !key.starts_with(REJECTED_PREFIX) {
                break;
            }
            let binding = key.get(REJECTED_PREFIX.len()..).ok_or_else(corrupt)?;
            if binding.len() != 8 + 48 {
                return Err(corrupt());
            }
            let height = u64::from_be_bytes(binding[..8].try_into().map_err(|_| corrupt())?);
            if height < floor {
                batch.delete_cf(&cf, key);
            }
        }
        self.write_sync(batch)?;
        self.state_history
            .provider
            .lock()
            .map_err(|_| corrupt())?
            .anchor = Some(target.height());
        Ok(())
    }

    /// A local package read failed. Invalid client requests must never call this method.
    pub fn reject_retention_provider(
        &self,
        height: u64,
        manifest: Hash384,
    ) -> Result<(), StoreError> {
        let _install = self.install_lock.lock().map_err(|_| corrupt())?;
        // Fail closed even if the following durable write encounters a disk failure.
        {
            let mut gate = self.state_history.provider.lock().map_err(|_| corrupt())?;
            gate.anchor = None;
            gate.transfers.reject(height, manifest);
        }
        let mut batch = WriteBatch::default();
        batch.put_cf(
            &self.cf(schema::CF_RETENTION)?,
            rejected_key(height, manifest),
            [1],
        );
        self.write_sync(batch)
    }

    pub fn retention_provider_rejected(
        &self,
        height: u64,
        manifest: Hash384,
    ) -> Result<bool, StoreError> {
        Ok(self
            .db
            .get_cf(
                &self.cf(schema::CF_RETENTION)?,
                rejected_key(height, manifest),
            )?
            .is_some())
    }

    /// Bounded reconciliation also removes rows orphaned by a crash after directory deletion.
    pub fn retain_provider_package_records(&self, heights: &[u64]) -> Result<(), StoreError> {
        let _install = self.install_lock.lock().map_err(|_| corrupt())?;
        let cf = self.cf(schema::CF_RETENTION)?;
        let mut batch = WriteBatch::default();
        let mut removed = 0;
        for prefix in [REJECTED_PREFIX, INSTALLED_PREFIX] {
            for entry in self
                .db
                .iterator_cf(&cf, IteratorMode::From(prefix, Direction::Forward))
                .take(4_096)
            {
                let (key, _) = entry?;
                if !key.starts_with(prefix) {
                    break;
                }
                let binding = key.get(prefix.len()..).ok_or_else(corrupt)?;
                let expected = if prefix == INSTALLED_PREFIX { 8 } else { 56 };
                if binding.len() != expected {
                    return Err(corrupt());
                }
                let height = u64::from_be_bytes(binding[..8].try_into().map_err(|_| corrupt())?);
                if !heights.contains(&height) {
                    batch.delete_cf(&cf, key);
                    removed += 1;
                }
            }
        }
        if removed > 0 {
            self.write_sync(batch)?;
        }
        Ok(())
    }

    /// Called after a package directory was removed; its rejection rows are no longer useful.
    pub fn forget_removed_provider_package(&self, height: u64) -> Result<(), StoreError> {
        let _install = self.install_lock.lock().map_err(|_| corrupt())?;
        let prefix = [REJECTED_PREFIX, &height.to_be_bytes()].concat();
        let cf = self.cf(schema::CF_RETENTION)?;
        let mut batch = WriteBatch::default();
        let installed = installed_key(height);
        let mut removed = self.db.get_cf(&cf, &installed)?.is_some();
        batch.delete_cf(&cf, installed);
        for entry in self
            .db
            .iterator_cf(&cf, IteratorMode::From(&prefix, Direction::Forward))
        {
            let (key, _) = entry?;
            if !key.starts_with(&prefix) {
                break;
            }
            batch.delete_cf(&cf, key);
            removed = true;
        }
        if removed {
            self.write_sync(batch)?;
        }
        Ok(())
    }

    /// An empty replacement responder disables new destruction, preserving the durable binding.
    pub fn defer_retention_provider(&self) -> Result<(), StoreError> {
        self.state_history
            .provider
            .lock()
            .map_err(|_| corrupt())?
            .anchor = None;
        Ok(())
    }

    pub(in crate::rocks) fn retention_provider_floor_cap(&self) -> Result<Option<u64>, StoreError> {
        let gate = self.state_history.provider.lock().map_err(|_| corrupt())?;
        let transfers = gate.transfers.current_caps(self)?.0;
        Ok(gate.required.then(|| {
            gate.anchor
                .map_or(0, |height| height.saturating_add(1))
                .min(transfers.unwrap_or(u64::MAX))
        }))
    }

    /// A served package still needs the target cut itself after its raw replay starts at P+1.
    pub(in crate::rocks) fn retention_provider_compact_floor_cap(
        &self,
    ) -> Result<Option<u64>, StoreError> {
        let gate = self.state_history.provider.lock().map_err(|_| corrupt())?;
        let transfers = gate.transfers.current_caps(self)?.1;
        Ok(gate
            .required
            .then(|| gate.anchor.unwrap_or(0).min(transfers.unwrap_or(u64::MAX))))
    }

    pub(in crate::rocks) fn require_provider_compact_floor(
        &self,
        floor: u64,
    ) -> Result<(), super::super::RetentionStoreError> {
        if self
            .retention_provider_compact_floor_cap()?
            .is_some_and(|cap| floor > cap)
        {
            return Err(super::super::RetentionStoreError::ProviderUnavailable);
        }
        Ok(())
    }

    pub(in crate::rocks) fn require_provider_floor(
        &self,
        floor: u64,
    ) -> Result<(), super::super::RetentionStoreError> {
        if self
            .retention_provider_floor_cap()?
            .is_some_and(|cap| floor > cap)
        {
            return Err(super::super::RetentionStoreError::ProviderUnavailable);
        }
        Ok(())
    }
}

fn encode_binding(height: u64, manifest: Hash384) -> [u8; BINDING_BYTES] {
    let mut bytes = [0; BINDING_BYTES];
    bytes[..2].copy_from_slice(&1_u16.to_be_bytes());
    bytes[2..10].copy_from_slice(&height.to_be_bytes());
    bytes[10..].copy_from_slice(manifest.as_bytes());
    bytes
}

fn decode_binding(bytes: &[u8]) -> Result<(u64, Hash384), StoreError> {
    if bytes.len() != BINDING_BYTES || bytes[..2] != 1_u16.to_be_bytes() {
        return Err(corrupt());
    }
    Ok((
        u64::from_be_bytes(bytes[2..10].try_into().map_err(|_| corrupt())?),
        Hash384(bytes[10..].try_into().map_err(|_| corrupt())?),
    ))
}

fn rejected_key(height: u64, manifest: Hash384) -> Vec<u8> {
    [REJECTED_PREFIX, &height.to_be_bytes(), manifest.as_bytes()].concat()
}

fn installed_key(height: u64) -> Vec<u8> {
    [INSTALLED_PREFIX, &height.to_be_bytes()].concat()
}

fn corrupt() -> StoreError {
    StoreError::Corrupt
}
