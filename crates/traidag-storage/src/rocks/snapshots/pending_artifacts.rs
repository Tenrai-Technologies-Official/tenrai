use super::{
    FinalizedStateLocator, SnapshotArtifactStoreError, StoreError, TraiDagStore,
    pending_snapshot_quota::{
        PendingSnapshotArtifactLimits, PendingSnapshotUsage, pending_snapshot_declared_bytes,
    },
    schema::CF_RETENTION,
    snapshot_artifacts::descriptor_for,
};
use rocksdb::WriteBatch;
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    GenesisDescriptor, MAX_STATE_SNAPSHOT_MANIFEST_BYTES, RuleSchedule, SegmentDescriptor,
    SnapshotSegment, SnapshotSemanticLimits, StateSnapshotManifest, validate_snapshot_semantics,
};

const PENDING_SNAPSHOT_ARTIFACT_PREFIX: &[u8] = b"retention/pending-snapshot-artifact/v1/";
const PENDING_SNAPSHOT_ARTIFACT_MANIFEST: &[u8] = b"manifest/";
const PENDING_SNAPSHOT_ARTIFACT_RESERVATION: &[u8] = b"reservation/";
const PENDING_SNAPSHOT_ARTIFACT_SEGMENT: &[u8] = b"segment/";
const PENDING_SNAPSHOT_ARTIFACT_SEAL: &[u8] = b"seal/";
const PENDING_SNAPSHOT_ARTIFACT_SEMANTIC_SEAL: &[u8] = b"semantic-seal/";
const PENDING_SNAPSHOT_ARTIFACT_SEAL_VERSION: u16 = 1;
const PENDING_SNAPSHOT_ARTIFACT_SEMANTIC_SEAL_VERSION: u16 = 2;
const PENDING_SNAPSHOT_ARTIFACT_SEAL_BYTES: usize = 2 + 48 + 8 + 48 + 48 + 2;

/// Stable handle for an internal detached snapshot artifact.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PendingSnapshotArtifactId(Hash384);

/// A byte-complete artifact. It is not a restore authorization.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct SealedPendingSnapshotArtifact {
    id: PendingSnapshotArtifactId,
    locator: FinalizedStateLocator,
    manifest: StateSnapshotManifest,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PendingSnapshotArtifactSeal {
    id: PendingSnapshotArtifactId,
    anchor_height: u64,
    anchor_cut_id: Hash384,
    state_root: Hash384,
    segment_count: u16,
}

impl PendingSnapshotArtifactId {
    pub(crate) fn from_manifest(manifest: &StateSnapshotManifest) -> Self {
        Self(manifest.commitment())
    }

    pub(crate) const fn commitment(self) -> Hash384 {
        self.0
    }

    pub(super) const fn from_commitment(commitment: Hash384) -> Self {
        Self(commitment)
    }
}

impl SealedPendingSnapshotArtifact {
    pub(crate) const fn id(&self) -> PendingSnapshotArtifactId {
        self.id
    }

    pub(crate) const fn locator(&self) -> FinalizedStateLocator {
        self.locator
    }

    pub(crate) const fn manifest(&self) -> &StateSnapshotManifest {
        &self.manifest
    }

    #[cfg(test)]
    pub(crate) fn segments(&self) -> &[SegmentDescriptor] {
        self.manifest.segments()
    }
}

impl PendingSnapshotArtifactSeal {
    fn for_manifest(id: PendingSnapshotArtifactId, manifest: &StateSnapshotManifest) -> Self {
        Self {
            id,
            anchor_height: manifest.anchor_height(),
            anchor_cut_id: manifest.anchor_cut_id(),
            state_root: manifest.state_root(),
            segment_count: u16::try_from(manifest.segments().len())
                .expect("manifest segment count is bounded"),
        }
    }

    fn decode(bytes: &[u8], expected_version: u16) -> Option<Self> {
        let bytes: &[u8; PENDING_SNAPSHOT_ARTIFACT_SEAL_BYTES] = bytes.try_into().ok()?;
        if u16::from_be_bytes(bytes[0..2].try_into().ok()?) != expected_version {
            return None;
        }
        Some(Self {
            id: PendingSnapshotArtifactId(Hash384(bytes[2..50].try_into().ok()?)),
            anchor_height: u64::from_be_bytes(bytes[50..58].try_into().ok()?),
            anchor_cut_id: Hash384(bytes[58..106].try_into().ok()?),
            state_root: Hash384(bytes[106..154].try_into().ok()?),
            segment_count: u16::from_be_bytes(bytes[154..156].try_into().ok()?),
        })
    }

    fn encode(self, version: u16) -> [u8; PENDING_SNAPSHOT_ARTIFACT_SEAL_BYTES] {
        let mut bytes = [0_u8; PENDING_SNAPSHOT_ARTIFACT_SEAL_BYTES];
        bytes[0..2].copy_from_slice(&version.to_be_bytes());
        bytes[2..50].copy_from_slice(self.id.commitment().as_bytes());
        bytes[50..58].copy_from_slice(&self.anchor_height.to_be_bytes());
        bytes[58..106].copy_from_slice(self.anchor_cut_id.as_bytes());
        bytes[106..154].copy_from_slice(self.state_root.as_bytes());
        bytes[154..156].copy_from_slice(&self.segment_count.to_be_bytes());
        bytes
    }
}

struct RecyclablePendingSnapshotArtifact {
    id: PendingSnapshotArtifactId,
    manifest: StateSnapshotManifest,
    reserved_bytes: u64,
}

impl TraiDagStore {
    /// Starts an immutable detached artifact for a finalized historical state.
    pub(crate) fn begin_pending_snapshot_artifact(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        locator: FinalizedStateLocator,
        manifest: StateSnapshotManifest,
        limits: PendingSnapshotArtifactLimits,
    ) -> Result<PendingSnapshotArtifactId, SnapshotArtifactStoreError> {
        manifest.require_genesis(genesis)?;
        if locator != locator_for_manifest(&manifest) {
            return Err(SnapshotArtifactStoreError::PendingAnchorMismatch);
        }
        let _lifecycle = self
            .snapshot_lifecycle_lock
            .lock()
            .map_err(|_| SnapshotArtifactStoreError::LockPoisoned)?;
        self.validate_pending_snapshot_anchor(genesis, rules, &manifest)?;

        let id = PendingSnapshotArtifactId::from_manifest(&manifest);
        let encoded_manifest = manifest.encode();
        let _guard = self
            .pending_snapshot_lock
            .lock()
            .map_err(|_| SnapshotArtifactStoreError::LockPoisoned)?;
        self.assert_genesis_descriptor(genesis)?;
        let retention = self.cf(CF_RETENTION)?;
        let key = pending_snapshot_manifest_key(id);
        match self.db.get_cf(&retention, &key).map_err(StoreError::from)? {
            Some(existing) if existing.as_slice() == encoded_manifest.as_slice() => {
                self.require_pending_snapshot_reservation(id, &manifest)?;
                Ok(id)
            }
            Some(_) => Err(SnapshotArtifactStoreError::PendingArtifactConflict),
            None => {
                if self
                    .db
                    .get_cf(&retention, pending_snapshot_seal_key(id))
                    .map_err(StoreError::from)?
                    .is_some()
                {
                    return Err(SnapshotArtifactStoreError::PendingArtifactConflict);
                }
                let (reserved, recycled) =
                    self.plan_pending_snapshot_admission(genesis, locator, &manifest, limits)?;
                let mut batch = WriteBatch::default();
                for artifact in recycled {
                    self.stage_pending_snapshot_artifact_delete(&mut batch, &artifact)?;
                }
                batch.put_cf(&retention, key, encoded_manifest);
                batch.put_cf(
                    &retention,
                    pending_snapshot_reservation_key(id),
                    reserved.to_be_bytes(),
                );
                self.write_sync(batch)?;
                Ok(id)
            }
        }
    }

    fn plan_pending_snapshot_admission(
        &self,
        genesis: GenesisDescriptor,
        locator: FinalizedStateLocator,
        manifest: &StateSnapshotManifest,
        limits: PendingSnapshotArtifactLimits,
    ) -> Result<(u64, Vec<RecyclablePendingSnapshotArtifact>), SnapshotArtifactStoreError> {
        let reserved = pending_snapshot_declared_bytes(manifest)?;
        limits.admit(PendingSnapshotUsage::default(), reserved)?;
        let mut usage = self.pending_snapshot_usage()?;
        if limits.admit(usage, reserved).is_ok() {
            return Ok((reserved, Vec::new()));
        }

        let mut candidates = Vec::new();
        let active = self.active_snapshot_artifact_id()?;
        let retained = self.retained_snapshot_commitment(genesis)?;
        for commitment in self.pending_snapshot_ids(pending_snapshot_manifest_prefix())? {
            let id = PendingSnapshotArtifactId::from_commitment(commitment);
            if Some(id) == active || Some(id.commitment()) == retained {
                continue;
            }
            let existing = self.require_pending_snapshot_manifest(genesis, id)?;
            self.require_pending_snapshot_reservation(id, &existing)?;
            match self.require_pending_snapshot_seal(id, &existing) {
                Ok(()) => {}
                Err(SnapshotArtifactStoreError::PendingSealMissing) => continue,
                Err(error) => return Err(error),
            }
            match self.require_pending_snapshot_semantic_seal(id, &existing) {
                Ok(()) => {}
                Err(SnapshotArtifactStoreError::PendingSemanticSealMissing) => continue,
                Err(error) => return Err(error),
            }
            if snapshot_is_not_newer_than(&existing, locator) {
                candidates.push(RecyclablePendingSnapshotArtifact {
                    id,
                    reserved_bytes: pending_snapshot_declared_bytes(&existing)?,
                    manifest: existing,
                });
            }
        }
        candidates.sort_by_key(|artifact| {
            (
                artifact.manifest.anchor_height(),
                artifact.manifest.anchor_cut_id(),
                artifact.id.commitment(),
            )
        });

        let mut recycled = Vec::new();
        for artifact in candidates {
            usage = usage.release(artifact.reserved_bytes)?;
            recycled.push(artifact);
            if limits.admit(usage, reserved).is_ok() {
                return Ok((reserved, recycled));
            }
        }
        limits.admit(usage, reserved)?;
        Ok((reserved, recycled))
    }

    pub(crate) fn incomplete_pending_snapshot_locators(
        &self,
        genesis: GenesisDescriptor,
    ) -> Result<Vec<FinalizedStateLocator>, SnapshotArtifactStoreError> {
        let _guard = self
            .pending_snapshot_lock
            .lock()
            .map_err(|_| SnapshotArtifactStoreError::LockPoisoned)?;
        let mut locators = Vec::new();
        for commitment in self.pending_snapshot_ids(pending_snapshot_manifest_prefix())? {
            let id = PendingSnapshotArtifactId::from_commitment(commitment);
            let manifest = self.require_pending_snapshot_manifest(genesis, id)?;
            self.require_pending_snapshot_reservation(id, &manifest)?;
            match self.require_pending_snapshot_seal(id, &manifest) {
                Ok(()) => match self.require_pending_snapshot_semantic_seal(id, &manifest) {
                    Ok(()) => continue,
                    Err(SnapshotArtifactStoreError::PendingSemanticSealMissing) => {}
                    Err(error) => return Err(error),
                },
                Err(SnapshotArtifactStoreError::PendingSealMissing) => {}
                Err(error) => return Err(error),
            }
            let locator = locator_for_manifest(&manifest);
            if !locators.contains(&locator) {
                locators.push(locator);
            }
        }
        locators.sort_by_key(|locator| (locator.height(), locator.cut_id(), locator.state_root()));
        Ok(locators)
    }

    fn stage_pending_snapshot_artifact_delete(
        &self,
        batch: &mut WriteBatch,
        artifact: &RecyclablePendingSnapshotArtifact,
    ) -> Result<(), SnapshotArtifactStoreError> {
        let retention = self.cf(CF_RETENTION)?;
        batch.delete_cf(&retention, pending_snapshot_manifest_key(artifact.id));
        batch.delete_cf(&retention, pending_snapshot_reservation_key(artifact.id));
        for descriptor in artifact.manifest.segments() {
            batch.delete_cf(
                &retention,
                pending_snapshot_segment_key(artifact.id, *descriptor),
            );
        }
        batch.delete_cf(&retention, pending_snapshot_seal_key(artifact.id));
        batch.delete_cf(&retention, pending_snapshot_semantic_seal_key(artifact.id));
        Ok(())
    }

    /// Appends one manifest-bound segment before the artifact is sealed.
    pub(crate) fn append_pending_snapshot_segment(
        &self,
        genesis: GenesisDescriptor,
        id: PendingSnapshotArtifactId,
        segment: &SnapshotSegment,
    ) -> Result<(), SnapshotArtifactStoreError> {
        let _guard = self
            .pending_snapshot_lock
            .lock()
            .map_err(|_| SnapshotArtifactStoreError::LockPoisoned)?;
        self.assert_genesis_descriptor(genesis)?;
        let manifest = self.require_pending_snapshot_manifest(genesis, id)?;
        self.require_pending_snapshot_reservation(id, &manifest)?;
        let descriptor = descriptor_for(manifest.segments(), segment)
            .ok_or(SnapshotArtifactStoreError::SegmentUndeclared)?;
        segment.require_descriptor(descriptor)?;

        let retention = self.cf(CF_RETENTION)?;
        if self
            .db
            .get_cf(&retention, pending_snapshot_seal_key(id))
            .map_err(StoreError::from)?
            .is_some()
        {
            return Err(SnapshotArtifactStoreError::PendingArtifactSealed);
        }
        let key = pending_snapshot_segment_key(id, descriptor);
        match self.db.get_cf(&retention, &key).map_err(StoreError::from)? {
            Some(existing) if existing.as_slice() == segment.bytes() => Ok(()),
            Some(_) => Err(SnapshotArtifactStoreError::PendingSegmentConflict),
            None => {
                let mut batch = WriteBatch::default();
                batch.put_cf(&retention, key, segment.bytes());
                self.write_sync(batch)?;
                Ok(())
            }
        }
    }

    /// Seals a detached artifact only after every declared segment verifies.
    pub(crate) fn seal_pending_snapshot_artifact(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        id: PendingSnapshotArtifactId,
    ) -> Result<(), SnapshotArtifactStoreError> {
        self.assert_genesis_descriptor(genesis)?;
        let manifest = self.require_pending_snapshot_manifest(genesis, id)?;
        self.validate_pending_snapshot_anchor(genesis, rules, &manifest)?;
        self.verify_pending_snapshot_segments(id, &manifest)?;

        let _guard = self
            .pending_snapshot_lock
            .lock()
            .map_err(|_| SnapshotArtifactStoreError::LockPoisoned)?;
        let locked_manifest = self.require_pending_snapshot_manifest(genesis, id)?;
        if locked_manifest != manifest {
            return Err(SnapshotArtifactStoreError::PendingArtifactConflict);
        }
        self.require_pending_snapshot_reservation(id, &locked_manifest)?;

        let retention = self.cf(CF_RETENTION)?;
        let expected = PendingSnapshotArtifactSeal::for_manifest(id, &locked_manifest);
        let key = pending_snapshot_seal_key(id);
        match self.db.get_cf(&retention, &key).map_err(StoreError::from)? {
            Some(raw)
                if PendingSnapshotArtifactSeal::decode(
                    &raw,
                    PENDING_SNAPSHOT_ARTIFACT_SEAL_VERSION,
                ) == Some(expected) =>
            {
                Ok(())
            }
            Some(_) => Err(SnapshotArtifactStoreError::PendingSealMismatch),
            None => {
                let mut batch = WriteBatch::default();
                batch.put_cf(
                    &retention,
                    key,
                    expected.encode(PENDING_SNAPSHOT_ARTIFACT_SEAL_VERSION),
                );
                self.write_sync(batch)
                    .map_err(SnapshotArtifactStoreError::from)
            }
        }
    }

    /// Adds the semantic seal after validating the durable artifact in isolation.
    pub(crate) fn seal_pending_snapshot_artifact_semantics(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        id: PendingSnapshotArtifactId,
        limits: SnapshotSemanticLimits,
    ) -> Result<(), SnapshotArtifactStoreError> {
        let artifact = self.load_sealed_pending_snapshot_artifact(genesis, rules, id)?;
        let segments = self.load_pending_snapshot_segments(id, artifact.manifest())?;
        validate_snapshot_semantics(rules, artifact.manifest(), &segments, limits)?;
        self.validate_pending_snapshot_anchor(genesis, rules, artifact.manifest())?;

        let _guard = self
            .pending_snapshot_lock
            .lock()
            .map_err(|_| SnapshotArtifactStoreError::LockPoisoned)?;
        let manifest = self.require_pending_snapshot_manifest(genesis, id)?;
        if manifest != *artifact.manifest() {
            return Err(SnapshotArtifactStoreError::PendingArtifactConflict);
        }
        self.require_pending_snapshot_reservation(id, &manifest)?;
        self.require_pending_snapshot_seal(id, &manifest)?;

        let retention = self.cf(CF_RETENTION)?;
        let expected = PendingSnapshotArtifactSeal::for_manifest(id, &manifest);
        let key = pending_snapshot_semantic_seal_key(id);
        match self.db.get_cf(&retention, &key).map_err(StoreError::from)? {
            Some(raw)
                if PendingSnapshotArtifactSeal::decode(
                    &raw,
                    PENDING_SNAPSHOT_ARTIFACT_SEMANTIC_SEAL_VERSION,
                ) == Some(expected) =>
            {
                Ok(())
            }
            Some(_) => Err(SnapshotArtifactStoreError::PendingSemanticSealMismatch),
            None => {
                let mut batch = WriteBatch::default();
                batch.put_cf(
                    &retention,
                    key,
                    expected.encode(PENDING_SNAPSHOT_ARTIFACT_SEMANTIC_SEAL_VERSION),
                );
                self.write_sync(batch)?;
                Ok(())
            }
        }
    }

    /// Loads a sealed artifact after rechecking its historical anchor and segments.
    pub(crate) fn load_sealed_pending_snapshot_artifact(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        id: PendingSnapshotArtifactId,
    ) -> Result<SealedPendingSnapshotArtifact, SnapshotArtifactStoreError> {
        self.assert_genesis_descriptor(genesis)?;
        let manifest = self.require_pending_snapshot_manifest(genesis, id)?;
        self.validate_pending_snapshot_anchor(genesis, rules, &manifest)?;
        let locator = locator_for_manifest(&manifest);

        {
            let _guard = self
                .pending_snapshot_lock
                .lock()
                .map_err(|_| SnapshotArtifactStoreError::LockPoisoned)?;
            let locked_manifest = self.require_pending_snapshot_manifest(genesis, id)?;
            if locked_manifest != manifest {
                return Err(SnapshotArtifactStoreError::PendingArtifactConflict);
            }
            self.require_pending_snapshot_reservation(id, &locked_manifest)?;
            self.require_pending_snapshot_seal(id, &locked_manifest)?;
        }
        self.verify_pending_snapshot_segments(id, &manifest)?;
        Ok(SealedPendingSnapshotArtifact {
            id,
            locator,
            manifest,
        })
    }

    /// Loads an artifact only when both immutable seals are present.
    pub(crate) fn load_semantically_sealed_pending_snapshot_artifact(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        id: PendingSnapshotArtifactId,
    ) -> Result<SealedPendingSnapshotArtifact, SnapshotArtifactStoreError> {
        let artifact = self.load_sealed_pending_snapshot_artifact(genesis, rules, id)?;
        self.require_pending_snapshot_semantic_seal(id, artifact.manifest())?;
        Ok(artifact)
    }

    /// Returns false when a pending artifact is incomplete or fails commitment checks.
    #[cfg(test)]
    pub(crate) fn verify_pending_snapshot_artifact(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        id: PendingSnapshotArtifactId,
    ) -> Result<bool, SnapshotArtifactStoreError> {
        match self.load_sealed_pending_snapshot_artifact(genesis, rules, id) {
            Ok(_) => Ok(true),
            Err(
                SnapshotArtifactStoreError::PendingArtifactMissing
                | SnapshotArtifactStoreError::PendingSealMissing
                | SnapshotArtifactStoreError::PendingSealMismatch
                | SnapshotArtifactStoreError::SegmentMissing
                | SnapshotArtifactStoreError::SegmentInvalid,
            ) => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Reads a declared segment after binding the handle to durable metadata.
    #[cfg(test)]
    pub(crate) fn read_sealed_pending_snapshot_segment(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        artifact: &SealedPendingSnapshotArtifact,
        descriptor: SegmentDescriptor,
    ) -> Result<SnapshotSegment, SnapshotArtifactStoreError> {
        if !artifact.manifest.segments().contains(&descriptor) {
            return Err(SnapshotArtifactStoreError::SegmentUndeclared);
        }
        self.assert_genesis_descriptor(genesis)?;
        self.validate_pending_snapshot_anchor(genesis, rules, &artifact.manifest)?;
        let _guard = self
            .pending_snapshot_lock
            .lock()
            .map_err(|_| SnapshotArtifactStoreError::LockPoisoned)?;
        let manifest = self.require_pending_snapshot_manifest(genesis, artifact.id)?;
        if manifest != artifact.manifest {
            return Err(SnapshotArtifactStoreError::PendingArtifactConflict);
        }
        self.require_pending_snapshot_reservation(artifact.id, &manifest)?;
        self.require_pending_snapshot_seal(artifact.id, &manifest)?;
        self.load_pending_snapshot_segment(artifact.id, descriptor)
    }

    /// Deletes an incomplete local artifact and releases its reserved capacity.
    #[cfg(test)]
    pub(crate) fn discard_pending_snapshot_artifact(
        &self,
        genesis: GenesisDescriptor,
        id: PendingSnapshotArtifactId,
    ) -> Result<(), SnapshotArtifactStoreError> {
        let _guard = self
            .pending_snapshot_lock
            .lock()
            .map_err(|_| SnapshotArtifactStoreError::LockPoisoned)?;
        self.assert_genesis_descriptor(genesis)?;
        let manifest = self.require_pending_snapshot_manifest(genesis, id)?;
        self.require_pending_snapshot_reservation(id, &manifest)?;
        let retention = self.cf(CF_RETENTION)?;
        if self
            .db
            .get_cf(&retention, pending_snapshot_seal_key(id))
            .map_err(StoreError::from)?
            .is_some()
        {
            return Err(SnapshotArtifactStoreError::PendingArtifactSealed);
        }
        let mut batch = WriteBatch::default();
        batch.delete_cf(&retention, pending_snapshot_manifest_key(id));
        batch.delete_cf(&retention, pending_snapshot_reservation_key(id));
        for descriptor in manifest.segments() {
            batch.delete_cf(&retention, pending_snapshot_segment_key(id, *descriptor));
        }
        self.write_sync(batch)?;
        Ok(())
    }

    fn validate_pending_snapshot_anchor(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        manifest: &StateSnapshotManifest,
    ) -> Result<(), SnapshotArtifactStoreError> {
        let locator = locator_for_manifest(manifest);
        let state = self.finalized_state_at(genesis, rules, locator)?;
        if state.locator() != locator {
            return Err(SnapshotArtifactStoreError::PendingAnchorMismatch);
        }
        if state.state() != manifest.state() {
            return Err(SnapshotArtifactStoreError::PendingStateMismatch);
        }
        Ok(())
    }

    fn require_pending_snapshot_manifest(
        &self,
        genesis: GenesisDescriptor,
        id: PendingSnapshotArtifactId,
    ) -> Result<StateSnapshotManifest, SnapshotArtifactStoreError> {
        let retention = self.cf(CF_RETENTION)?;
        let bytes = self
            .db
            .get_cf(&retention, pending_snapshot_manifest_key(id))
            .map_err(StoreError::from)?
            .ok_or(SnapshotArtifactStoreError::PendingArtifactMissing)?;
        if bytes.len() > MAX_STATE_SNAPSHOT_MANIFEST_BYTES {
            return Err(SnapshotArtifactStoreError::PendingManifestTooLarge);
        }
        let manifest = StateSnapshotManifest::decode(&bytes, genesis)?;
        if PendingSnapshotArtifactId::from_manifest(&manifest) != id {
            return Err(SnapshotArtifactStoreError::PendingArtifactIdMismatch);
        }
        Ok(manifest)
    }

    fn require_pending_snapshot_seal(
        &self,
        id: PendingSnapshotArtifactId,
        manifest: &StateSnapshotManifest,
    ) -> Result<(), SnapshotArtifactStoreError> {
        let retention = self.cf(CF_RETENTION)?;
        let raw = self
            .db
            .get_cf(&retention, pending_snapshot_seal_key(id))
            .map_err(StoreError::from)?
            .ok_or(SnapshotArtifactStoreError::PendingSealMissing)?;
        if PendingSnapshotArtifactSeal::decode(&raw, PENDING_SNAPSHOT_ARTIFACT_SEAL_VERSION)
            != Some(PendingSnapshotArtifactSeal::for_manifest(id, manifest))
        {
            return Err(SnapshotArtifactStoreError::PendingSealMismatch);
        }
        Ok(())
    }

    fn require_pending_snapshot_semantic_seal(
        &self,
        id: PendingSnapshotArtifactId,
        manifest: &StateSnapshotManifest,
    ) -> Result<(), SnapshotArtifactStoreError> {
        let retention = self.cf(CF_RETENTION)?;
        let raw = self
            .db
            .get_cf(&retention, pending_snapshot_semantic_seal_key(id))
            .map_err(StoreError::from)?
            .ok_or(SnapshotArtifactStoreError::PendingSemanticSealMissing)?;
        if PendingSnapshotArtifactSeal::decode(
            &raw,
            PENDING_SNAPSHOT_ARTIFACT_SEMANTIC_SEAL_VERSION,
        ) != Some(PendingSnapshotArtifactSeal::for_manifest(id, manifest))
        {
            return Err(SnapshotArtifactStoreError::PendingSemanticSealMismatch);
        }
        Ok(())
    }

    fn verify_pending_snapshot_segments(
        &self,
        id: PendingSnapshotArtifactId,
        manifest: &StateSnapshotManifest,
    ) -> Result<(), SnapshotArtifactStoreError> {
        for descriptor in manifest.segments() {
            self.load_pending_snapshot_segment(id, *descriptor)?;
        }
        Ok(())
    }

    pub(super) fn load_pending_snapshot_segments(
        &self,
        id: PendingSnapshotArtifactId,
        manifest: &StateSnapshotManifest,
    ) -> Result<Vec<SnapshotSegment>, SnapshotArtifactStoreError> {
        manifest
            .segments()
            .iter()
            .map(|descriptor| self.load_pending_snapshot_segment(id, *descriptor))
            .collect()
    }

    fn load_pending_snapshot_segment(
        &self,
        id: PendingSnapshotArtifactId,
        descriptor: SegmentDescriptor,
    ) -> Result<SnapshotSegment, SnapshotArtifactStoreError> {
        let retention = self.cf(CF_RETENTION)?;
        let bytes = self
            .db
            .get_cf(&retention, pending_snapshot_segment_key(id, descriptor))
            .map_err(StoreError::from)?
            .ok_or(SnapshotArtifactStoreError::SegmentMissing)?;
        let segment = SnapshotSegment::new(descriptor.namespace(), descriptor.index(), bytes)
            .map_err(|_| SnapshotArtifactStoreError::SegmentInvalid)?;
        segment
            .require_descriptor(descriptor)
            .map_err(|_| SnapshotArtifactStoreError::SegmentInvalid)?;
        Ok(segment)
    }
}

fn snapshot_is_not_newer_than(
    manifest: &StateSnapshotManifest,
    locator: FinalizedStateLocator,
) -> bool {
    manifest.anchor_height() < locator.height()
        || (manifest.anchor_height() == locator.height()
            && manifest.anchor_cut_id() == locator.cut_id()
            && manifest.state_root() == locator.state_root())
}

fn locator_for_manifest(manifest: &StateSnapshotManifest) -> FinalizedStateLocator {
    FinalizedStateLocator::new(
        manifest.anchor_height(),
        manifest.anchor_cut_id(),
        manifest.state_root(),
    )
}

pub(super) fn pending_snapshot_manifest_key(id: PendingSnapshotArtifactId) -> Vec<u8> {
    pending_snapshot_key(PENDING_SNAPSHOT_ARTIFACT_MANIFEST, id, &[])
}

pub(super) fn pending_snapshot_manifest_prefix() -> Vec<u8> {
    pending_snapshot_prefix(PENDING_SNAPSHOT_ARTIFACT_MANIFEST)
}

pub(super) fn pending_snapshot_reservation_key(id: PendingSnapshotArtifactId) -> Vec<u8> {
    pending_snapshot_key(PENDING_SNAPSHOT_ARTIFACT_RESERVATION, id, &[])
}

pub(super) fn pending_snapshot_reservation_prefix() -> Vec<u8> {
    pending_snapshot_prefix(PENDING_SNAPSHOT_ARTIFACT_RESERVATION)
}

pub(super) fn pending_snapshot_segment_key(
    id: PendingSnapshotArtifactId,
    descriptor: SegmentDescriptor,
) -> Vec<u8> {
    let mut suffix = [0_u8; 5];
    suffix[0] = descriptor.namespace().as_byte();
    suffix[1..].copy_from_slice(&descriptor.index().to_be_bytes());
    pending_snapshot_key(PENDING_SNAPSHOT_ARTIFACT_SEGMENT, id, &suffix)
}

pub(super) fn pending_snapshot_seal_key(id: PendingSnapshotArtifactId) -> Vec<u8> {
    pending_snapshot_key(PENDING_SNAPSHOT_ARTIFACT_SEAL, id, &[])
}

fn pending_snapshot_semantic_seal_key(id: PendingSnapshotArtifactId) -> Vec<u8> {
    pending_snapshot_key(PENDING_SNAPSHOT_ARTIFACT_SEMANTIC_SEAL, id, &[])
}

fn pending_snapshot_key(kind: &[u8], id: PendingSnapshotArtifactId, suffix: &[u8]) -> Vec<u8> {
    let mut key =
        Vec::with_capacity(PENDING_SNAPSHOT_ARTIFACT_PREFIX.len() + kind.len() + 48 + suffix.len());
    key.extend_from_slice(PENDING_SNAPSHOT_ARTIFACT_PREFIX);
    key.extend_from_slice(kind);
    key.extend_from_slice(id.commitment().as_bytes());
    key.extend_from_slice(suffix);
    key
}

fn pending_snapshot_prefix(kind: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(PENDING_SNAPSHOT_ARTIFACT_PREFIX.len() + kind.len());
    key.extend_from_slice(PENDING_SNAPSHOT_ARTIFACT_PREFIX);
    key.extend_from_slice(kind);
    key
}
