use super::*;

impl TraiDagStore {
    /// Returns the oldest height whose Work bodies are still locally available.
    pub fn retained_body_history_floor(
        &self,
        genesis: GenesisDescriptor,
    ) -> Result<u64, RetentionStoreError> {
        let _guard = self
            .install_lock
            .lock()
            .map_err(|_| RetentionStoreError::LockPoisoned)?;
        self.retained_body_history_floor_locked(genesis)
    }

    /// Reads the retention boundary without waiting behind an install.
    pub fn try_retained_body_history_floor(
        &self,
        genesis: GenesisDescriptor,
    ) -> Result<u64, RetentionStoreError> {
        let _guard = self.install_lock.try_lock().map_err(|error| match error {
            TryLockError::WouldBlock => RetentionStoreError::Busy,
            TryLockError::Poisoned(_) => RetentionStoreError::LockPoisoned,
        })?;
        self.retained_body_history_floor_locked(genesis)
    }

    /// Returns the durable boundary below which replay history is not served.
    pub fn history_serving_anchor_floor(
        &self,
        genesis: GenesisDescriptor,
    ) -> Result<u64, RetentionStoreError> {
        let _guard = self
            .install_lock
            .lock()
            .map_err(|_| RetentionStoreError::LockPoisoned)?;
        self.history_serving_anchor_floor_locked(genesis)
    }

    /// Advances the served-history boundary after retained replay data is unavailable.
    pub fn record_history_serving_anchor_floor(
        &self,
        genesis: GenesisDescriptor,
        height: u64,
    ) -> Result<u64, RetentionStoreError> {
        let _guard = self
            .install_lock
            .lock()
            .map_err(|_| RetentionStoreError::LockPoisoned)?;
        self.record_history_serving_anchor_floor_locked(genesis, height)
    }

    /// Tries to advance the served-history boundary without waiting behind an install.
    pub fn try_record_history_serving_anchor_floor(
        &self,
        genesis: GenesisDescriptor,
        height: u64,
    ) -> Result<u64, RetentionStoreError> {
        let _guard = self.install_lock.try_lock().map_err(|error| match error {
            TryLockError::WouldBlock => RetentionStoreError::Busy,
            TryLockError::Poisoned(_) => RetentionStoreError::LockPoisoned,
        })?;
        self.record_history_serving_anchor_floor_locked(genesis, height)
    }

    fn retained_body_history_floor_locked(
        &self,
        genesis: GenesisDescriptor,
    ) -> Result<u64, RetentionStoreError> {
        let Some(metadata) = self.read_retention_metadata(genesis)? else {
            return Ok(0);
        };
        let finalized = self.require_retention_genesis(genesis)?;
        self.validate_retention_metadata(&metadata, genesis, Some(finalized))?;
        let floor = self.read_body_history_floor()?;
        if floor
            > metadata
                .checkpoint()
                .floors()
                .floor(RetentionDataKind::Bodies)
        {
            return Err(RetentionStoreError::BodyHistoryFloorBeyondCheckpoint);
        }
        Ok(floor)
    }

    fn history_serving_anchor_floor_locked(
        &self,
        genesis: GenesisDescriptor,
    ) -> Result<u64, RetentionStoreError> {
        let finalized = self.require_retention_genesis(genesis)?;
        let floor = self.read_history_serving_anchor_floor()?;
        if floor == 0 {
            return Ok(0);
        }
        if floor > finalized.height() {
            return Err(RetentionStoreError::HistoryServingAnchorFloorBeyondHead);
        }
        Ok(floor)
    }

    fn record_history_serving_anchor_floor_locked(
        &self,
        genesis: GenesisDescriptor,
        height: u64,
    ) -> Result<u64, RetentionStoreError> {
        let finalized = self.require_retention_genesis(genesis)?;
        if height > finalized.height() {
            return Err(RetentionStoreError::HistoryServingAnchorFloorBeyondHead);
        }
        let current = self.read_history_serving_anchor_floor()?;
        if current > finalized.height() {
            return Err(RetentionStoreError::HistoryServingAnchorFloorBeyondHead);
        }
        if height <= current {
            return Ok(current);
        }

        let mut batch = WriteBatch::default();
        batch.put_cf(
            &self.cf(CF_RETENTION)?,
            HISTORY_SERVING_ANCHOR_FLOOR_KEY,
            height.to_be_bytes(),
        );
        self.write_sync(batch)?;
        Ok(height)
    }

    pub(in crate::rocks) fn require_retention_genesis(
        &self,
        genesis: GenesisDescriptor,
    ) -> Result<DecodedFinalizedHeadRecord, RetentionStoreError> {
        self.assert_genesis_descriptor(genesis)?;
        let bytes = self
            .db
            .get_cf(&self.cf(schema::CF_META)?, FINALIZED_HEAD_KEY)
            .map_err(StoreError::from)?
            .ok_or(StoreError::FinalizedHeadMissing)?;
        let finalized = tenrai_traidag::FinalizedHead::decode_record(&bytes)
            .map_err(|_| StoreError::FinalizedHeadMalformed)
            .map_err(RetentionStoreError::from)?;
        self.require_indexed_retention_head(genesis, finalized)?;
        Ok(finalized)
    }

    pub(in crate::rocks) fn read_retention_metadata(
        &self,
        genesis: GenesisDescriptor,
    ) -> Result<Option<RetentionMetadata>, RetentionStoreError> {
        let retention = self.cf(CF_RETENTION)?;
        let checkpoint = self
            .db
            .get_cf(&retention, CHECKPOINT_KEY)
            .map_err(StoreError::from)?;
        let manifest = self
            .db
            .get_cf(&retention, SNAPSHOT_MANIFEST_KEY)
            .map_err(StoreError::from)?;
        let (checkpoint, manifest) = match (checkpoint, manifest) {
            (Some(checkpoint), manifest) => {
                (RetentionCheckpoint::from_bytes(&checkpoint)?, manifest)
            }
            (None, None) => return Ok(None),
            (None, Some(_)) => return Err(RetentionStoreError::IncompletePair),
        };
        let Some(manifest) = manifest else {
            if checkpoint.snapshot().manifest_commitment()
                != head_only_commitment(checkpoint.snapshot().state_root())
            {
                return Err(RetentionStoreError::IncompletePair);
            }
            return Ok(Some(RetentionMetadata::head_only(checkpoint)));
        };
        if manifest.len() > MAX_STATE_SNAPSHOT_MANIFEST_BYTES {
            return Err(RetentionStoreError::ManifestTooLarge);
        }

        Ok(Some(RetentionMetadata::new(
            checkpoint,
            StateSnapshotManifest::decode(&manifest, genesis)?,
        )))
    }

    pub(in crate::rocks) fn read_body_history_floor(&self) -> Result<u64, RetentionStoreError> {
        self.read_body_history_floor_with(&rocksdb::ReadOptions::default())
    }

    pub(in crate::rocks) fn read_body_history_floor_with(
        &self,
        reads: &rocksdb::ReadOptions,
    ) -> Result<u64, RetentionStoreError> {
        let retention = self.cf(CF_RETENTION)?;
        let Some(bytes) = self
            .db
            .get_cf_opt(&retention, BODY_HISTORY_FLOOR_KEY, reads)
            .map_err(StoreError::from)?
        else {
            return Ok(0);
        };
        let bytes: [u8; 8] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| RetentionStoreError::BodyHistoryFloorMalformed)?;
        Ok(u64::from_be_bytes(bytes))
    }

    pub(in crate::rocks) fn read_history_serving_anchor_floor(
        &self,
    ) -> Result<u64, RetentionStoreError> {
        let retention = self.cf(CF_RETENTION)?;
        let Some(bytes) = self
            .db
            .get_cf(&retention, HISTORY_SERVING_ANCHOR_FLOOR_KEY)
            .map_err(StoreError::from)?
        else {
            return Ok(0);
        };
        let bytes: [u8; 8] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| RetentionStoreError::HistoryServingAnchorFloorMalformed)?;
        Ok(u64::from_be_bytes(bytes))
    }

    pub(in crate::rocks) fn retained_snapshot_commitment(
        &self,
        genesis: GenesisDescriptor,
    ) -> Result<Option<tenrai_primitives::Hash384>, RetentionStoreError> {
        self.assert_genesis_descriptor(genesis)?;
        Ok(self
            .read_retention_metadata(genesis)?
            .map(|metadata| metadata.checkpoint().snapshot().manifest_commitment()))
    }

    pub(in crate::rocks) fn validate_retention_metadata(
        &self,
        metadata: &RetentionMetadata,
        genesis: GenesisDescriptor,
        finalized: Option<DecodedFinalizedHeadRecord>,
    ) -> Result<(), RetentionStoreError> {
        let checkpoint = metadata.checkpoint();
        checkpoint.require_identity(self.identity)?;
        if let Some(manifest) = metadata.manifest() {
            manifest.require_genesis(genesis)?;
            if checkpoint.protocol_version() != manifest.protocol_version() {
                return Err(RetentionStoreError::ProtocolMismatch);
            }
            if checkpoint.snapshot().manifest_commitment() != manifest.commitment() {
                return Err(RetentionStoreError::ManifestCommitmentMismatch);
            }
            if checkpoint.snapshot().height() != manifest.anchor_height() {
                return Err(RetentionStoreError::AnchorHeightMismatch);
            }
            if checkpoint.snapshot().cut_id() != manifest.anchor_cut_id() {
                return Err(RetentionStoreError::AnchorCutMismatch);
            }
            if checkpoint.snapshot().state_root() != manifest.state_root() {
                return Err(RetentionStoreError::AnchorStateMismatch);
            }
        } else if checkpoint.snapshot().manifest_commitment()
            != head_only_commitment(checkpoint.snapshot().state_root())
        {
            return Err(RetentionStoreError::ManifestCommitmentMismatch);
        }
        if let Some(finalized) = finalized {
            checkpoint.require_not_after_finalized_head(finalized)?;
        }
        self.require_durable_checkpoint_head(genesis, checkpoint)?;

        let anchor = checkpoint.snapshot();
        let indexed_cut = self
            .db
            .get_cf(
                &self.cf(schema::CF_CUT_HEIGHT)?,
                anchor.height().to_be_bytes(),
            )
            .map_err(StoreError::from)?
            .ok_or(RetentionStoreError::DurableAnchorHeightMissing)?;
        if indexed_cut.as_slice() != anchor.cut_id().as_bytes() {
            return Err(RetentionStoreError::DurableAnchorHeightMismatch);
        }

        let durable_state = self
            .db
            .get_cf(&self.cf(schema::CF_CUT_STATE)?, anchor.cut_id().as_bytes())
            .map_err(StoreError::from)?
            .ok_or(RetentionStoreError::DurableAnchorStateMissing)?;
        let matches = match metadata.manifest() {
            Some(manifest) => durable_state.as_slice() == manifest.state().encode().as_slice(),
            None => {
                StateCommitment::from_bytes(&durable_state)
                    .map_err(|_| RetentionStoreError::DurableAnchorStateMismatch)?
                    .root()
                    == anchor.state_root()
            }
        };
        if !matches {
            return Err(RetentionStoreError::DurableAnchorStateMismatch);
        }
        Ok(())
    }

    fn require_durable_checkpoint_head(
        &self,
        genesis: GenesisDescriptor,
        checkpoint: RetentionCheckpoint,
    ) -> Result<(), RetentionStoreError> {
        let indexed_cut = self
            .db
            .get_cf(
                &self.cf(schema::CF_CUT_HEIGHT)?,
                checkpoint.finalized_height().to_be_bytes(),
            )
            .map_err(StoreError::from)?
            .ok_or(RetentionStoreError::DurableCheckpointHeightMissing)?;
        if indexed_cut.as_slice() != checkpoint.finalized_cut_id().as_bytes() {
            return Err(RetentionStoreError::DurableCheckpointHeightMismatch);
        }

        if checkpoint.finalized_height() == 0 {
            let genesis_head = genesis.finalized_head();
            if checkpoint.chain_id() != genesis_head.chain_id()
                || checkpoint.protocol_version() != genesis_head.protocol_version()
                || checkpoint.params_hash() != genesis_head.params_hash()
                || checkpoint.finalized_cut_id() != genesis_head.cut_id()
                || checkpoint.finalized_state_root() != genesis_head.state_root()
            {
                return Err(RetentionStoreError::DurableCheckpointGenesisMismatch);
            }
        } else {
            let raw_finality = self
                .db
                .get_cf(
                    &self.cf(CF_VERIFIED_FINALITY)?,
                    checkpoint.finalized_cut_id().as_bytes(),
                )
                .map_err(StoreError::from)?
                .ok_or(RetentionStoreError::DurableCheckpointFinalityMissing)?;
            let finalized = tenrai_traidag::FinalizedHead::decode_record(&raw_finality)
                .map_err(|_| RetentionStoreError::DurableCheckpointFinalityMalformed)?;
            if finalized.chain_id() != checkpoint.chain_id()
                || finalized.protocol_version() != checkpoint.protocol_version()
                || finalized.params_hash() != checkpoint.params_hash()
                || finalized.height() != checkpoint.finalized_height()
                || finalized.cut_id() != checkpoint.finalized_cut_id()
                || finalized.state_root() != checkpoint.finalized_state_root()
            {
                return Err(RetentionStoreError::DurableCheckpointFinalityMismatch);
            }
        }
        Ok(())
    }

    pub(in crate::rocks) fn require_indexed_retention_head(
        &self,
        genesis: GenesisDescriptor,
        finalized: DecodedFinalizedHeadRecord,
    ) -> Result<(), RetentionStoreError> {
        let indexed_cut = self
            .db
            .get_cf(
                &self.cf(schema::CF_CUT_HEIGHT)?,
                finalized.height().to_be_bytes(),
            )
            .map_err(StoreError::from)?
            .ok_or(RetentionStoreError::CurrentHeadHeightMissing)?;
        if indexed_cut.as_slice() != finalized.cut_id().as_bytes() {
            return Err(RetentionStoreError::CurrentHeadHeightMismatch);
        }

        if finalized.height() == 0 {
            if finalized.encode() != *genesis.head_record() {
                return Err(RetentionStoreError::CurrentHeadGenesisMismatch);
            }
        } else {
            let raw_finality = self
                .db
                .get_cf(
                    &self.cf(CF_VERIFIED_FINALITY)?,
                    finalized.cut_id().as_bytes(),
                )
                .map_err(StoreError::from)?
                .ok_or(RetentionStoreError::CurrentHeadFinalityMissing)?;
            let durable = tenrai_traidag::FinalizedHead::decode_record(&raw_finality)
                .map_err(|_| RetentionStoreError::CurrentHeadFinalityMalformed)?;
            if durable.encode() != finalized.encode() {
                return Err(RetentionStoreError::CurrentHeadFinalityMismatch);
            }
        }

        let raw_state = self
            .db
            .get_cf(
                &self.cf(schema::CF_CUT_STATE)?,
                finalized.cut_id().as_bytes(),
            )
            .map_err(StoreError::from)?
            .ok_or(RetentionStoreError::CurrentHeadStateMissing)?;
        let state = tenrai_traidag::StateCommitment::from_bytes(&raw_state)
            .map_err(|_| RetentionStoreError::CurrentHeadStateMalformed)?;
        if state.height() != finalized.height()
            || state.root() != finalized.state_root()
            || state.params_hash() != finalized.params_hash()
            || state.protocol_version() != finalized.protocol_version()
        {
            return Err(RetentionStoreError::CurrentHeadStateMismatch);
        }
        // Use the TSP-2 root only at heights with private transfers enabled.
        if state.compute_root() != disabled_compute_root()
            && !self
                .private_from
                .is_some_and(|from| finalized.height() >= from)
        {
            return Err(RetentionStoreError::CurrentHeadTsp2ComputeRoot);
        }
        Ok(())
    }
}
