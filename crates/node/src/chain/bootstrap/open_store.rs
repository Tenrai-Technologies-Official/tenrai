use super::*;
use crate::p2p::persistence_mask::{load_persistence_mask_key, persistence_mask_key_path};

enum OpenMode {
    Start(StorageConfig),
    Inspect,
}

impl ChainStore {
    /// Opens the default storage mode.
    pub fn open(
        data_dir: impl AsRef<Path>,
        manifest: &GenesisManifest,
    ) -> Result<Self, ChainStoreError> {
        Self::open_with_storage_mode(data_dir, manifest, StorageConfig::default())
    }

    pub fn open_with_storage_mode(
        data_dir: impl AsRef<Path>,
        manifest: &GenesisManifest,
        storage_config: StorageConfig,
    ) -> Result<Self, ChainStoreError> {
        let (rules, genesis) = manifest.build()?;
        Self::open_from_genesis(data_dir, rules, genesis, storage_config)
    }

    /// Opens storage from an already validated genesis state.
    pub fn open_from_genesis(
        data_dir: impl AsRef<Path>,
        rules: RuleSchedule,
        genesis: GenesisState,
        storage_config: StorageConfig,
    ) -> Result<Self, ChainStoreError> {
        let mut session = Self::begin_session(data_dir, rules, genesis)?;
        session.open(storage_config)
    }

    /// Checks whether a preserved recovery must resume before opening storage.
    pub fn has_authorized_preserved_snapshot_recovery(
        data_dir: impl AsRef<Path>,
        rules: RuleSchedule,
        genesis: GenesisState,
    ) -> Result<bool, ChainStoreError> {
        let session = Self::begin_session(data_dir, rules, genesis)?;
        session.has_authorized_preserved_snapshot_recovery()
    }

    /// Reserves a data directory for one checked store opening sequence.
    pub(crate) fn begin_session(
        data_dir: impl AsRef<Path>,
        rules: RuleSchedule,
        genesis: GenesisState,
    ) -> Result<ChainStoreSession, ChainStoreError> {
        validate_opening_genesis(rules, &genesis)?;
        let data_dir = data_dir.as_ref();
        fs::create_dir_all(data_dir)
            .map_err(|error| ChainStoreError::DataDirectory(error.to_string()))?;
        let data_directory_lock = snapshot_slot::acquire_data_directory_lock(data_dir)?;
        let persistence_mask_key = load_or_create_persistence_mask_key(data_dir)
            .map_err(|source| ChainStoreError::PersistenceMask { source })?;
        Ok(ChainStoreSession {
            data_dir: data_dir.to_path_buf(),
            rules,
            genesis,
            persistence_mask_key,
            data_directory_lock: Some(data_directory_lock),
        })
    }

    /// Lists only the chain database layouts a database reset may remove.
    pub fn database_reset_targets(data_dir: impl AsRef<Path>) -> Vec<PathBuf> {
        snapshot_slot::database_reset_targets(data_dir.as_ref())
    }

    /// Reset chain storage under the data-directory lock and preserve peer and identity
    /// files. Leave a retry marker if the reset stops partway through.
    pub fn reset_database_layout(
        data_dir: impl AsRef<Path>,
    ) -> Result<Vec<PathBuf>, ChainStoreError> {
        let data_dir = data_dir.as_ref();
        fs::create_dir_all(data_dir)
            .map_err(|error| ChainStoreError::DataDirectory(error.to_string()))?;
        Ok(snapshot_slot::reset_database_layout(data_dir)?)
    }

    /// The reset a fresh node's snapshot start falls back to: it leaves the data directory alone
    /// if a journal, a selected slot, a store retirement or a store appeared there. Returns
    /// whether it reset.
    pub(crate) fn reset_fresh_database_layout(
        data_dir: impl AsRef<Path>,
    ) -> Result<bool, ChainStoreError> {
        let data_dir = data_dir.as_ref();
        fs::create_dir_all(data_dir)
            .map_err(|error| ChainStoreError::DataDirectory(error.to_string()))?;
        Ok(snapshot_slot::reset_fresh_database_layout(data_dir)?.is_some())
    }

    /// Installs a checked snapshot in a fresh slot, then switches the active slot atomically.
    pub fn restore_from_verified_snapshot(
        data_dir: impl AsRef<Path>,
        rules: RuleSchedule,
        genesis: GenesisState,
        storage_config: StorageConfig,
        recovery: VerifiedBootstrapRecovery,
    ) -> Result<Self, ChainStoreError> {
        let mut session = Self::begin_session(data_dir, rules, genesis)?;
        session.restore_from_verified_snapshot(storage_config, recovery)
    }

    /// Installs a locally verified retention snapshot in a fresh active slot.
    pub fn restore_from_verified_local_snapshot(
        data_dir: impl AsRef<Path>,
        rules: RuleSchedule,
        genesis: GenesisState,
        storage_config: StorageConfig,
        recovery: VerifiedLocalSnapshotRecovery,
    ) -> Result<Self, ChainStoreError> {
        let mut session = Self::begin_session(data_dir, rules, genesis)?;
        session.restore_from_verified_local_snapshot(storage_config, recovery)
    }

    /// Check the selected database without initializing a store or resuming maintenance.
    pub fn inspect_head(
        data_dir: &Path,
        manifest: &GenesisManifest,
    ) -> Result<FinalizedHead, ChainStoreError> {
        let (rules, genesis) = manifest.build()?;
        validate_opening_genesis(rules, &genesis)?;
        let key_path = persistence_mask_key_path(data_dir);
        if !key_path.is_file() {
            return Err(ChainStoreError::DataDirectory(
                "no existing store with a local persistence key at this path".into(),
            ));
        }
        let lock = snapshot_slot::acquire_data_directory_lock(data_dir)?;
        let key = load_persistence_mask_key(&key_path)
            .map_err(|source| ChainStoreError::PersistenceMask { source })?;
        let target = snapshot_slot::resolve_active_store(data_dir, genesis.descriptor(), rules)?;
        Self::open_at_path(
            data_dir,
            target,
            rules,
            genesis,
            OpenMode::Inspect,
            key.copy_bytes(),
            lock,
        )?
        .finalized_head()
    }

    pub(super) fn open_from_genesis_at_path(
        data_dir: &Path,
        target: ActiveStoreTarget,
        rules: RuleSchedule,
        genesis: GenesisState,
        storage_config: StorageConfig,
        persistence_mask_key: [u8; 32],
        data_directory_lock: Arc<snapshot_slot::DataDirectoryLock>,
    ) -> Result<Self, ChainStoreError> {
        Self::open_at_path(
            data_dir,
            target,
            rules,
            genesis,
            OpenMode::Start(storage_config),
            persistence_mask_key,
            data_directory_lock,
        )
    }

    fn open_at_path(
        data_dir: &Path,
        target: ActiveStoreTarget,
        rules: RuleSchedule,
        genesis: GenesisState,
        mode: OpenMode,
        persistence_mask_key: [u8; 32],
        data_directory_lock: Arc<snapshot_slot::DataDirectoryLock>,
    ) -> Result<Self, ChainStoreError> {
        let storage_config = match mode {
            OpenMode::Start(config) => config,
            OpenMode::Inspect => StorageConfig::default(),
        };
        if matches!(target, ActiveStoreTarget::Recovered(_)) {
            require_snapshot_recovery_storage(storage_config)?;
        } else {
            storage_config.validate()?;
        }
        let (trusted_checkpoint, genesis_state) = validate_opening_genesis(rules, &genesis)?;
        let database_path = match target {
            ActiveStoreTarget::Main => data_dir.join(CHAIN_DATABASE_DIRECTORY),
            ActiveStoreTarget::Recovered(slot) => slot.database_path(data_dir),
        };
        let store = match mode {
            OpenMode::Start(_) => {
                let nodes = GenesisStateNodes::new(genesis.nodes().to_vec())?;
                TraiDagStore::open_with_genesis_state_masked(
                    &database_path,
                    rules,
                    genesis.bundle(),
                    &nodes,
                    persistence_mask_key,
                )?
            }
            OpenMode::Inspect => TraiDagStore::open_for_inspection(
                &database_path,
                rules,
                genesis.bundle(),
                persistence_mask_key,
            )?,
        };
        let recovery_snapshot_anchor = if let ActiveStoreTarget::Recovered(slot) = target {
            let finalized_head = store.finalized_head(genesis.descriptor(), rules)?;
            slot.require_store(
                genesis.descriptor(),
                finalized_head,
                store.recovered_snapshot_marker()?,
            )?;
            let anchor = FinalizedHead::decode_record(&slot.recovery_head_record())
                .map_err(|_| SnapshotSlotError::SelectorMalformed)?
                .into_head();
            let recorded = store
                .finalized_state_at(
                    genesis.descriptor(),
                    rules,
                    FinalizedStateLocator::new(
                        anchor.height(),
                        anchor.cut_id(),
                        anchor.state_root(),
                    ),
                )?
                .head();
            if recorded.encode() != slot.recovery_head_record() {
                return Err(SnapshotSlotError::MarkerMismatch.into());
            }
            // The snapshot head is the first head this slot can use for direct catch-up.
            Some(anchor)
        } else {
            None
        };
        let storage_status = storage_status(
            &store,
            rules,
            genesis.descriptor(),
            storage_config,
            recovery_snapshot_anchor,
        )?;
        if let OpenMode::Start(_) = mode {
            keep_state_history(&store, rules, genesis.descriptor(), storage_config)?;
        }
        let history_serving_anchor_floor = Arc::new(AtomicU64::new(
            store.history_serving_anchor_floor(genesis.descriptor())?,
        ));
        let deferred_expiry = match mode {
            OpenMode::Start(_) => deferred_expiry(&store, storage_config),
            OpenMode::Inspect => None,
        };
        let chain = Self {
            _deferred_expiry: deferred_expiry,
            rules,
            genesis: genesis.descriptor(),
            genesis_state,
            store,
            database_path,
            storage_config,
            storage_status,
            recovery_snapshot_anchor,
            history_serving_anchor_floor,
            trusted_checkpoint,
            checkpoint_reached: Arc::new(AtomicBool::new(false)),
            _data_directory_lock: data_directory_lock,
        };
        chain.verify_trusted_checkpoint()?;
        Ok(chain)
    }

    pub const fn rules(&self) -> RuleSchedule {
        self.rules
    }

    pub const fn genesis(&self) -> GenesisDescriptor {
        self.genesis
    }

    pub const fn genesis_state(&self) -> ResolvedFinalizedState {
        self.genesis_state
    }

    pub(crate) const fn store(&self) -> &TraiDagStore {
        &self.store
    }

    /// Cancel snapshot exports and full-state scans.
    pub fn stop_whole_state_walks(&self) {
        self.store.stop_whole_state_walks();
    }

    /// The finalized height and the roots of the UTXO, block status and key tries, in the order
    /// the preload walks them and a saved shallow part keeps them.
    fn shallow_roots(
        &self,
    ) -> Result<
        (
            u64,
            [(
                tenrai_traidag::patricia::PatriciaConfig,
                tenrai_primitives::Hash384,
            ); 3],
        ),
        ChainStoreError,
    > {
        use tenrai_traidag::patricia::maps::{BLOCK_STATUS_MAP, KEY_REGISTRY_MAP, UTXO_MAP};
        let view = self.store.finalized_state(self.genesis, self.rules)?;
        let state = view.state();
        Ok((
            view.head().height(),
            [
                (UTXO_MAP, state.utxo().root()),
                (BLOCK_STATUS_MAP, state.block_status_root()),
                (KEY_REGISTRY_MAP, state.key_registry_root()),
            ],
        ))
    }

    /// Where the shallow part of the cache is kept between runs: beside the store in the standard
    /// layout, nowhere for any other.
    pub fn shallow_trie_file(&self) -> Option<PathBuf> {
        if self.database_path.file_name()? != CHAIN_DATABASE_DIRECTORY {
            return None;
        }
        Some(
            self.database_path
                .parent()?
                .join("state-cache")
                .join("shallow-nodes.bin"),
        )
    }

    /// Keeps the cached upper levels of the finalized tries in `path`, for the next start.
    pub fn save_shallow_trie(
        &self,
        path: &Path,
        stop: &std::sync::atomic::AtomicBool,
    ) -> std::io::Result<tenrai_traidag_storage::SavedShallow> {
        let (height, roots) = self.shallow_roots().map_err(std::io::Error::other)?;
        if let Some(directory) = path.parent() {
            std::fs::create_dir_all(directory)?;
        }
        self.store.save_shallow_trie(&roots, height, path, stop)
    }

    /// Puts the upper levels a run before kept in `path` back into the cache; none without a
    /// file.
    pub fn load_shallow_trie(
        &self,
        path: &Path,
        stop: &std::sync::atomic::AtomicBool,
    ) -> std::io::Result<tenrai_traidag_storage::SavedShallow> {
        let (height, roots) = self.shallow_roots().map_err(std::io::Error::other)?;
        let configs = roots.map(|(config, _)| config);
        match self.store.load_shallow_trie(&configs, height, path, stop) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Default::default()),
            loaded => loaded,
        }
    }

    /// Warm the decoded cache for the current UTXO, block status and key tries.
    pub fn preload_shallow_trie(
        &self,
        stop: &std::sync::atomic::AtomicBool,
    ) -> Result<tenrai_traidag_storage::ShallowPreload, ChainStoreError> {
        let (_, roots) = self.shallow_roots()?;
        let newest = || {
            let state = self
                .store
                .finalized_state(self.genesis, self.rules)
                .ok()?
                .state();
            Some(vec![
                state.utxo().root(),
                state.block_status_root(),
                state.key_registry_root(),
            ])
        };
        Ok(self.store.preload_shallow_trie(&roots, &newest, stop))
    }

    /// The RocksDB tickers, where a measurement build keeps statistics.
    pub fn rocks_tickers(&self) -> Vec<(String, u64)> {
        self.store.rocks_tickers()
    }

    pub fn sample_memory(
        &self,
        include_table_readers: bool,
    ) -> Result<crate::StorageMemory, tenrai_traidag_storage::StoreError> {
        self.store.sample_memory(include_table_readers)
    }

    pub(crate) fn imported_package_path(&self) -> PathBuf {
        self.database_path.join(IMPORTED_PACKAGE)
    }

    pub(crate) fn clean_retired_import(&self) -> std::io::Result<()> {
        if self.store.import_retired().map_err(std::io::Error::other)? {
            snapshot_slot::remove_retired_import(&self.database_path)
                .map_err(std::io::Error::other)?;
        }
        Ok(())
    }

    pub(crate) fn open_imported_package(
        &self,
        limits: tenrai_traidag_storage::BootstrapBundlePackageLimits,
    ) -> Result<LocalMaskedBootstrapBundlePackage, ChainStoreError> {
        let path = persistence_mask_key_path(self._data_directory_lock.directory());
        let key = load_persistence_mask_key(&path)
            .map_err(|source| ChainStoreError::PersistenceMask { source })?;
        Ok(LocalMaskedBootstrapBundlePackage::load(
            self.imported_package_path(),
            key.copy_bytes(),
            self.genesis,
            self.rules,
            limits,
        )?)
    }

    /// Path to the active RocksDB store.
    pub fn database_path(&self) -> &Path {
        &self.database_path
    }

    pub fn background_writes(&self) -> crate::BackgroundWrites {
        self.store.background_writes()
    }

    pub(crate) const fn storage_config(&self) -> StorageConfig {
        self.storage_config
    }

    /// Reports the earliest finalized cut whose body remains locally available.
    pub fn storage_status(&self) -> Result<StorageStatus, ChainStoreError> {
        self.storage_status_with(|| self.store.retained_body_history_floor(self.genesis))
    }

    pub(crate) fn try_storage_status(&self) -> Result<StorageStatus, ChainStoreError> {
        self.storage_status_with(|| self.store.try_retained_body_history_floor(self.genesis))
    }

    fn storage_status_with(
        &self,
        read_floor: impl FnOnce() -> Result<u64, RetentionStoreError>,
    ) -> Result<StorageStatus, ChainStoreError> {
        let mut status = self.storage_status;
        let serving_anchor_floor = self.history_serving_anchor_floor.load(Ordering::Acquire);
        let retained_floor = if matches!(status.mode, StorageMode::Full | StorageMode::Pruned) {
            read_floor()?
        } else {
            0
        };
        status.body_history_floor = effective_body_history_floor(
            self.recovery_snapshot_anchor.map(FinalizedHead::height),
            retained_floor,
            serving_anchor_floor,
        );
        if status.archive_capable && serving_anchor_floor != 0 {
            status.archive_capable = false;
        }
        Ok(status)
    }

    /// Lowest finalized head from which this node can serve a direct certified range.
    pub(crate) fn sync_history_anchor_floor(&self) -> Result<u64, ChainStoreError> {
        Ok(effective_sync_history_anchor_floor(
            self.recovery_snapshot_anchor.map(FinalizedHead::height),
            self.store.retained_body_history_floor(self.genesis)?,
            self.history_serving_anchor_floor.load(Ordering::Acquire),
        ))
    }

    /// Reads the sync boundary without waiting behind a storage install.
    pub(crate) fn try_sync_history_anchor_floor(&self) -> Result<u64, ChainStoreError> {
        Ok(effective_sync_history_anchor_floor(
            self.recovery_snapshot_anchor.map(FinalizedHead::height),
            self.store.try_retained_body_history_floor(self.genesis)?,
            self.history_serving_anchor_floor.load(Ordering::Acquire),
        ))
    }

    pub(crate) fn archive_capable(&self) -> bool {
        self.storage_status.archive_capable
            && self.history_serving_anchor_floor.load(Ordering::Acquire) == 0
    }

    /// Recovery eligibility does not depend on the retained body floor.
    pub(crate) fn permits_automatic_history_recovery(&self) -> bool {
        let mut status = self.storage_status;
        status.archive_capable = self.archive_capable();
        status.permits_automatic_history_recovery()
    }

    /// Only a stored cut can be unservable; every range ends at a height without one yet.
    fn holds_cut_at(&self, height: u64) -> Result<bool, ChainStoreError> {
        Ok(height != 0 && self.store.cut_id_at_height(height)?.is_some())
    }

    /// Records a verified gap in retained replay history.
    pub(crate) fn note_unservable_history(&self, height: u64) -> Result<(), ChainStoreError> {
        if !self.holds_cut_at(height)? {
            return Ok(());
        }
        self.history_serving_anchor_floor
            .fetch_max(height, Ordering::AcqRel);
        let floor = self
            .store
            .record_history_serving_anchor_floor(self.genesis, height)?;
        self.history_serving_anchor_floor
            .fetch_max(floor, Ordering::AcqRel);
        Ok(())
    }

    /// Records a verified gap without waiting behind a storage install.
    #[cfg(test)]
    pub(crate) fn try_note_unservable_history(&self, height: u64) -> Result<(), ChainStoreError> {
        if !self.holds_cut_at(height)? {
            return Ok(());
        }
        self.history_serving_anchor_floor
            .fetch_max(height, Ordering::AcqRel);
        let floor = self
            .store
            .try_record_history_serving_anchor_floor(self.genesis, height)?;
        self.history_serving_anchor_floor
            .fetch_max(floor, Ordering::AcqRel);
        Ok(())
    }

    /// Reads the finalized head without waiting behind a snapshot install.
    pub(crate) fn try_finalized_head(&self) -> Result<FinalizedHead, ChainStoreError> {
        Ok(self.store.try_finalized_head(self.genesis, self.rules)?)
    }

    pub fn finalized_head(&self) -> Result<FinalizedHead, ChainStoreError> {
        Ok(self.store.finalized_head(self.genesis, self.rules)?)
    }

    pub(crate) fn finalized_head_for_finality(&self) -> Result<FinalizedHead, ChainStoreError> {
        Ok(self
            .store
            .finalized_head_for_finality(self.genesis, self.rules)?)
    }

    /// Returns an anchor derived from this store's already verified finalized state.
    pub fn verified_snapshot_anchor(&self) -> Result<VerifiedSnapshotAnchor, ChainStoreError> {
        let state = self.store.finalized_state(self.genesis, self.rules)?;
        Ok(VerifiedSnapshotAnchor::from_local_finalized_state(
            self.genesis,
            state.resolved(),
        )?)
    }

    /// Prevents a restored slot from signing before local anti-equivocation state exists.
    pub fn require_validator_safety_state(&self) -> Result<(), ChainStoreError> {
        if self.store.recovered_snapshot_marker()?.is_some() {
            return Err(ChainStoreError::ValidatorSafetyRecoveryRequired);
        }
        Ok(())
    }

    /// A store restored from a snapshot knows nothing of what a key signed before it, so a key
    /// signs a bridge there only under the journal it started there.
    pub(crate) fn require_safe_bridge_signer(
        &self,
        public_key: &[u8; ML_DSA65_PUBLIC_KEY_BYTES],
    ) -> Result<(), ChainStoreError> {
        if self.store.recovered_snapshot_marker()?.is_some()
            && !self.store.has_validator_signer_continuity(public_key)?
        {
            return Err(ChainStoreError::ValidatorSafetyRecoveryRequired);
        }
        Ok(())
    }

    /// Require a signer journal for any previously active key. A snapshot restore has
    /// no local vote history, so it can initialize a journal only for a new key.
    pub(crate) fn require_validator_signer_continuity(
        &self,
        public_key: &[u8; ML_DSA65_PUBLIC_KEY_BYTES],
    ) -> Result<(), ChainStoreError> {
        if self.store.has_validator_signer_continuity(public_key)? {
            return Ok(());
        }

        let head = self.finalized_head()?;
        if !self.key_is_safe_to_initialize(public_key, head)? {
            return Err(if self.store.recovered_snapshot_marker()?.is_some() {
                ChainStoreError::ValidatorSafetyRecoveryRequired
            } else {
                ChainStoreError::ValidatorSignerContinuityRequired
            });
        }
        self.store
            .require_validator_signer_continuity(public_key, true)?;
        Ok(())
    }

    /// Prepare a genesis signer's journal with explicit operator confirmation.
    /// Normal startup cannot initialize it for a registered key.
    pub fn prepare_genesis_validator_signer_continuity(
        &self,
        public_key: &[u8; ML_DSA65_PUBLIC_KEY_BYTES],
    ) -> Result<(), ChainStoreError> {
        self.require_validator_safety_state()?;
        let head = self.finalized_head()?;
        if head.height() != 0 {
            return Err(ChainStoreError::ValidatorSignerGenesisPreparationHeight {
                height: head.height(),
            });
        }
        if head != self.genesis.finalized_head() {
            return Err(ChainStoreError::ValidatorSignerGenesisHeadMismatch);
        }

        let view = self.store.finalized_state(self.genesis, self.rules)?;
        if view.head() != head {
            return Err(ChainStoreError::ValidatorSignerGenesisHeadMismatch);
        }
        let active = view
            .successor_committee()?
            .active()
            .iter()
            .any(|validator| validator.consensus_public_key == *public_key);
        if !active {
            return Err(ChainStoreError::ValidatorSignerGenesisKeyNotActive);
        }
        if self.store.has_validator_signer_continuity(public_key)? {
            return Err(ChainStoreError::ValidatorSignerContinuityAlreadyPrepared);
        }
        self.store
            .require_validator_signer_continuity(public_key, true)?;
        Ok(())
    }

    fn key_is_safe_to_initialize(
        &self,
        public_key: &[u8; ML_DSA65_PUBLIC_KEY_BYTES],
        head: FinalizedHead,
    ) -> Result<bool, ChainStoreError> {
        let view = self.store.finalized_state(self.genesis, self.rules)?;
        if view.head() != head {
            return Ok(false);
        }
        let state = view.state();
        let stakes = PosState::from_roots(
            state.validator_registry_root(),
            state.stake_state_root(),
            state.pending_exit_root(),
        )?;
        let limits = self.rules.widest().epoch_snapshot_limits();
        let validators = stakes.validator_records(
            &view.state_nodes(),
            WalkLimits::new(
                limits.max_nodes_per_map() as usize,
                limits.max_validator_records() as usize,
            ),
        )?;
        let epoch = self
            .rules
            .at(head.height())
            .epoch_rules()
            .epoch_at_finalized_height(head.height());
        Ok(key_is_safe_to_initialize_from_records(
            public_key,
            epoch,
            &validators,
        ))
    }

    /// The height of the checkpoint this node was built with; it reads that cut when it opens.
    pub(crate) fn trusted_checkpoint_height(&self) -> Option<u64> {
        self.trusted_checkpoint
            .map(|checkpoint| checkpoint.height())
    }

    /// Rejects a successor that would cross the compiled checkpoint incorrectly.
    pub(crate) fn require_trusted_checkpoint_head(
        &self,
        head: FinalizedHead,
    ) -> Result<(), ChainStoreError> {
        let Some(checkpoint) = self.trusted_checkpoint else {
            return Ok(());
        };

        if head.height() < checkpoint.height() {
            return Ok(());
        }
        if head.height() == checkpoint.height() {
            return checkpoint.require_head(head).map_err(ChainStoreError::from);
        }
        if self.checkpoint_reached.load(Ordering::Acquire) {
            Ok(())
        } else {
            Err(ChainStoreError::TrustedCheckpointNotReached {
                height: checkpoint.height(),
            })
        }
    }

    /// Marks the checkpoint only after its exact cut is durable.
    pub(crate) fn mark_trusted_checkpoint_installed(
        &self,
        head: FinalizedHead,
    ) -> Result<(), ChainStoreError> {
        self.require_trusted_checkpoint_head(head)?;
        if self
            .trusted_checkpoint
            .is_some_and(|checkpoint| checkpoint.height() == head.height())
        {
            self.checkpoint_reached.store(true, Ordering::Release);
        }
        Ok(())
    }

    pub(super) fn verify_trusted_checkpoint(&self) -> Result<(), ChainStoreError> {
        let Some(checkpoint) = self.trusted_checkpoint else {
            return Ok(());
        };
        let current = self.finalized_head()?;
        if current.height() < checkpoint.height() {
            return Ok(());
        }

        let locator = self
            .store
            .finalized_locator_at(self.genesis, self.rules, checkpoint.height())?
            .ok_or(ChainStoreError::TrustedCheckpointMissing {
                height: checkpoint.height(),
            })?;
        let recorded = self
            .store
            .finalized_state_at(self.genesis, self.rules, locator)?
            .head();
        checkpoint.require_head(recorded)?;
        self.checkpoint_reached.store(true, Ordering::Release);
        Ok(())
    }
}
