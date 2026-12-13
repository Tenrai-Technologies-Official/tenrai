use super::*;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("RocksDB error: {0}")]
    Rocks(#[from] rocksdb::Error),
    #[error("the storage durability barrier is poisoned")]
    DurabilityLockPoisoned,
    #[error("storage directory is not an initialized RocksDB directory")]
    UninitializedDirectory,
    #[error("snapshot staging root is not a non-symbolic-link directory")]
    SnapshotStagingRoot,
    #[error("snapshot staging root already contains a RocksDB layout")]
    SnapshotStagingRocksLayout,
    #[error("snapshot staging root must contain exactly one isolated state-node sink")]
    SnapshotStagingLayout,
    #[error("stored schema is not supported by this node")]
    Schema,
    #[error("storage is missing required column family {0}")]
    MissingColumnFamily(&'static str),
    #[error("stored metadata is malformed or incomplete")]
    Corrupt,
    #[error("the record of pending state releases is unavailable")]
    PendingReleases,
    #[error("stored chain ID does not match the configured network")]
    WrongChainId,
    #[error("stored genesis hash does not match the configured network")]
    WrongGenesis,
    #[error("stored parameter hash does not match the configured network")]
    WrongParameters,
    #[error("storage values are locally masked but no local mask key was supplied")]
    LocalMaskKeyRequired,
    #[error(
        "existing unmasked storage must be reset or resynchronized before local masking is enabled"
    )]
    LocalMaskResetRequired,
    #[error("local value-mask metadata is missing, incomplete, or invalid")]
    LocalMaskMetadata,
    #[error("operating system randomness is unavailable for local value masking")]
    LocalMaskRandomness,
    #[error("a locally masked value is malformed or does not authenticate")]
    LocalMaskedValue,
    #[error("configured genesis descriptor cannot form a store identity: {0}")]
    Identity(#[from] IdentityError),
    #[error("storage is missing its immutable genesis head")]
    GenesisHeadMissing,
    #[error("stored immutable genesis head is malformed")]
    GenesisHeadMalformed,
    #[error("stored immutable genesis head does not match the configured descriptor")]
    GenesisHeadMismatch,
    #[error("storage is missing its current finalized head")]
    FinalizedHeadMissing,
    #[error("stored current finalized head is malformed")]
    FinalizedHeadMalformed,
    #[error("stored height-zero finalized head does not match the immutable genesis head")]
    FinalizedHeadGenesisMismatch,
    #[error("stored current finalized head does not match the descriptor chain ID")]
    FinalizedHeadChainId,
    #[error("validator journal recovery requires the same finalized head in both stores")]
    ValidatorRecoveryHead,
    #[error("validator journal record differs in the replacement store")]
    ValidatorRecoveryConflict,
    #[error("archive verification checkpoint is invalid: {0}")]
    ArchiveCheckpoint(#[from] ArchiveVerificationCheckpointError),
    #[error("storage directory cannot be read: {0}")]
    Io(#[from] std::io::Error),
}

impl From<LocalMaskedValueError> for StoreError {
    fn from(_: LocalMaskedValueError) -> Self {
        Self::LocalMaskedValue
    }
}

/// Persistent boundary for the certified TRAIDAG state machine.
#[derive(Clone)]
pub struct TraiDagStore {
    pub(super) db: Arc<DB>,
    background_writes: BackgroundWrites,
    pub(super) identity: StoreIdentity,
    pub(super) masked_values: Option<Arc<LocalMaskedValues>>,
    pub(super) install_lock: Arc<Mutex<()>>,
    pub(super) lock_index_mutation: Arc<Mutex<()>>,
    pub(super) pending_snapshot_lock: Arc<Mutex<()>>,
    pub(super) snapshot_lifecycle_lock: Arc<Mutex<()>>,
    pub(super) snapshot_export_lock: Arc<Mutex<()>>,
    pub(super) snapshot_bridge_lock: Arc<Mutex<()>>,
    pub(super) validator_journal_lock: Arc<super::journal_lock::JournalLock>,
    pub(super) availability_journal_lock: Arc<super::journal_lock::JournalLock>,
    /// Serializes WAL barriers, including synced writes, before any caller publishes a vote.
    pub(super) durability_lock: Arc<Mutex<()>>,
    /// Set while the log holds records that no synced write has covered yet.
    pub(super) logged: Arc<AtomicBool>,
    /// The sequence through which every write to the log is on disk.
    pub(super) durable_through: Arc<AtomicU64>,
    /// The newest sequence of a background write that waits for a shared barrier.
    pub(super) unsynced_through: Arc<AtomicU64>,
    /// The highest height whose voted work may still be on disk, 0 when none is.
    pub(super) voted_work_up_to: Arc<AtomicU64>,
    pub(super) nodes: Arc<NodeCache>,
    pub(super) state_history: Arc<state_release::StateHistory>,
    /// The first height whose rules run private transfers, when the store was opened under rules
    /// that schedule them: from there on a head carries a TSP-2 compute root.
    pub(super) private_from: Option<u64>,
    /// The newest epoch end whose package has read the anchor states below it in this process.
    pub(super) package_anchors_read: Arc<AtomicU64>,
    /// Cut checks and installs that wait for or hold the install lock.
    pub(super) cuts_in_store: Arc<AtomicUsize>,
    /// Location scans in a row that an install overtook before they could write.
    pub(super) location_scan_collisions: Arc<AtomicUsize>,
    /// Work on a cut whose reads the node waits for, from running it ahead to its install.
    pub(super) cut_reads: Arc<AtomicUsize>,
    /// The turns long walks of a view take to read while a cut reads.
    pub(super) walk_turns: Arc<super::cut_reads::WalkTurns>,
    /// Last slow write shared with background readers.
    pub(super) slow_syncs: Arc<super::cut_reads::SlowSyncs>,
    /// Whether the node keeps the address index; reads of it are refused while it does not.
    pub(super) address_index: Arc<AtomicBool>,
    /// The last installed cuts, held for the address index.
    pub(super) index_hold: Arc<index_hold::IndexHold>,
    /// Set once the node stops, so a walk of a whole state ends instead of holding the stop up.
    pub(super) stopping: Arc<AtomicBool>,
    /// Set on an export checkpoint whose package the node gives up; its own, not the store's.
    pub(super) export_stopping: Arc<AtomicBool>,
    /// The registration queue last decoded and checked, with the stored bytes it came from.
    pub(super) checked_queue: Arc<Mutex<Option<Arc<finalized_state::CheckedQueue>>>>,
    #[cfg(any(test, feature = "test-support"))]
    pub(super) package_view_hook: Arc<Mutex<Option<PackageViewHook>>>,
    #[cfg(any(test, feature = "test-support"))]
    pub(super) package_test: Arc<PackageTestSettings>,
}

/// Test overrides shared by the store and its checkpoints.
#[cfg(any(test, feature = "test-support"))]
#[derive(Default)]
pub(super) struct PackageTestSettings {
    /// Segment size limit in bytes. Zero selects the default.
    pub(super) segment_bytes: AtomicUsize,
    /// Stop after this many complete output segments.
    pub(super) stop_after: AtomicUsize,
    /// Number of output segments reused by the last export.
    pub(super) went_on_after: AtomicUsize,
}

/// Runs once while a package export holds its view, so a test can change the store meanwhile.
#[cfg(any(test, feature = "test-support"))]
type PackageViewHook = Box<dyn FnOnce() + Send>;

/// What one cached node costs beside its bytes: the map slot of its 48-byte key, the shared
/// buffer's header and the allocator's rounding.
const STATE_NODE_ENTRY_OVERHEAD: usize = 144;

/// Apply decoded cache budgets, including measurement overrides when enabled.
fn state_node_cache() -> NodeCache {
    let caches = super::caches::store_caches();
    let bytes = schema::measured_size("TENRAI_STATE_NODE_CACHE_MIB")
        .unwrap_or(super::caches::size(caches.decoded_state_cache_bytes));
    // A measurement may give the shallow part another budget, 0 for none, and another depth.
    let shallow = crate::measurement_text("TENRAI_STATE_NODE_SHALLOW_MIB")
        .and_then(|mib| mib.parse::<usize>().ok())
        .map_or(
            super::caches::size(caches.shallow_trie_cache_bytes),
            |mib| mib.saturating_mul(1024 * 1024),
        );
    let depth = crate::measurement_text("TENRAI_STATE_NODE_SHALLOW_DEPTH")
        .and_then(|depth| depth.parse::<u16>().ok())
        .unwrap_or(caches.shallow_trie_depth);
    NodeCache::new(
        bytes / STATE_NODE_ENTRY_OVERHEAD,
        bytes,
        STATE_NODE_ENTRY_OVERHEAD,
    )
    .with_shallow_part(shallow, depth)
}

impl TraiDagStore {
    /// Holds the real install boundary while a concurrent caller is exercised.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_install_lock_for_test<T>(&self, action: impl FnOnce() -> T) -> T {
        let _guard = self
            .install_lock
            .lock()
            .expect("test install lock is healthy");
        action()
    }

    /// Acquires an opaque capability for one store's certified-cut lock.
    ///
    /// Guarded validation paths use this instead of a bare `MutexGuard` so a
    /// guard obtained from a different store cannot authorize their reads.
    pub(crate) fn acquire_install_lock(&self) -> Result<StoreInstallLockGuard<'_>, ()> {
        install_lock_capability::acquire(self)
    }

    pub(crate) fn nodes(&self) -> &NodeCache {
        &self.nodes
    }

    pub fn background_writes(&self) -> BackgroundWrites {
        self.background_writes
    }

    /// Open an initialized masked database without creating files or repairing genesis records.
    pub fn open_for_inspection(
        path: &Path,
        rules: tenrai_traidag::RuleSchedule,
        bundle: &tenrai_traidag::GenesisStateBundle,
        mask_key: [u8; 32],
    ) -> Result<Self, GenesisStateBootstrapError> {
        if !schema::validate_existing_layout(path)? {
            return Err(StoreError::UninitializedDirectory.into());
        }
        let identity =
            StoreIdentity::from_genesis(bundle.descriptor()).map_err(StoreError::from)?;
        let native_path = super::database_path::existing(path).map_err(StoreError::from)?;
        let db = DB::open_cf_descriptors_read_only(
            &schema::read_only_options(),
            native_path.as_ref(),
            schema::descriptors(),
            false,
        )?;
        let mask = Self::load_masked_values(&db, mask_key)?;
        let mut store = Self::from_open_database(
            Arc::new(db),
            identity,
            Some(Arc::new(mask)),
            BackgroundWrites::Buffered,
        );
        store.assert_identity(identity)?;
        store.private_from = rules.private_transfers_from();
        store.verify_genesis_state(rules, bundle)?;
        store.finalized_state(bundle.descriptor(), rules)?;
        Ok(store)
    }

    /// Checks clear mask metadata without loading or creating a local mask key.
    pub fn local_value_mask_metadata_present(path: impl AsRef<Path>) -> Result<bool, StoreError> {
        let path = path.as_ref();
        if !schema::validate_existing_layout(path)? {
            return Ok(false);
        }
        let native_path = super::database_path::existing(path)?;
        let db = DB::open_cf_descriptors(
            &schema::options(false, path).0,
            native_path.as_ref(),
            schema::descriptors(),
        )?;
        Self::local_value_mask_metadata_present_in(&db)
    }
}

impl TraiDagStore {
    #[cfg(test)]
    pub(crate) fn open(
        path: impl AsRef<Path>,
        identity: StoreIdentity,
    ) -> Result<Self, StoreError> {
        let (store, existed) = Self::open_with_identity(path, identity)?;
        if !existed {
            store.initialize(None)?;
        }
        Ok(store)
    }

    #[cfg(test)]
    pub(crate) fn open_masked(
        path: impl AsRef<Path>,
        identity: StoreIdentity,
        mask_key: [u8; 32],
    ) -> Result<Self, StoreError> {
        let (store, existed) = Self::open_with_identity_masked(path, identity, mask_key)?;
        if !existed {
            store.initialize(None)?;
        }
        Ok(store)
    }

    /// Test-only head bootstrap.
    #[cfg(test)]
    pub(crate) fn open_with_genesis(
        path: impl AsRef<Path>,
        genesis: GenesisDescriptor,
    ) -> Result<Self, StoreError> {
        let identity = StoreIdentity::from_genesis(genesis)?;
        let (store, existed) = Self::open_with_identity(path, identity)?;
        if !existed {
            store.initialize(Some(genesis))?;
        }
        store.assert_genesis_descriptor(genesis)?;
        Ok(store)
    }

    pub(super) fn open_with_identity(
        path: impl AsRef<Path>,
        identity: StoreIdentity,
    ) -> Result<(Self, bool), StoreError> {
        Self::open_with_identity_and_mask(path, identity, None)
    }

    pub(crate) fn open_with_identity_masked(
        path: impl AsRef<Path>,
        identity: StoreIdentity,
        mask_key: [u8; 32],
    ) -> Result<(Self, bool), StoreError> {
        Self::open_with_identity_and_mask(path, identity, Some(mask_key))
    }

    fn open_with_identity_and_mask(
        path: impl AsRef<Path>,
        identity: StoreIdentity,
        mask_key: Option<[u8; 32]>,
    ) -> Result<(Self, bool), StoreError> {
        let path = path.as_ref();
        let exists = schema::validate_existing_layout(path)?;
        let native_path = super::database_path::for_open(path)?;
        let (mut options, background_writes) = schema::options(!exists, path);
        // Snapshot restore bypasses the WAL, which RocksDB disallows with log recycling.
        if exists {
            options.set_recycle_log_file_num(schema::REUSED_LOG_FILES);
        }
        let db = Arc::new(DB::open_cf_descriptors(
            &options,
            native_path.as_ref(),
            schema::descriptors(),
        )?);
        let masked_values = match mask_key {
            Some(mask_key) if exists => Some(Arc::new(Self::load_masked_values(&db, mask_key)?)),
            Some(mask_key) => Some(Arc::new(Self::new_masked_values(mask_key)?)),
            None => None,
        };
        let store = Self::from_open_database(db, identity, masked_values, background_writes);
        if exists {
            store.assert_identity(identity)?;
            if store.masked_values.is_none() {
                store.assert_unmasked_value_mode()?;
            }
        }
        Ok((store, exists))
    }

    pub(super) fn open_from_snapshot_staging_with_identity(
        path: impl AsRef<Path>,
        identity: StoreIdentity,
    ) -> Result<Self, StoreError> {
        Self::open_from_snapshot_staging_with_identity_and_mask(path, identity, None)
    }

    pub(crate) fn open_from_snapshot_staging_with_identity_masked(
        path: impl AsRef<Path>,
        identity: StoreIdentity,
        mask_key: [u8; 32],
    ) -> Result<Self, StoreError> {
        Self::open_from_snapshot_staging_with_identity_and_mask(path, identity, Some(mask_key))
    }

    fn open_from_snapshot_staging_with_identity_and_mask(
        path: impl AsRef<Path>,
        identity: StoreIdentity,
        mask_key: Option<[u8; 32]>,
    ) -> Result<Self, StoreError> {
        let path = path.as_ref();
        schema::validate_snapshot_staging_layout(path, SNAPSHOT_STATE_NODE_SINK_DIRECTORY)?;
        let native_path = super::database_path::existing(path)?;
        let (options, background_writes) = schema::options(true, path);
        let db = Arc::new(DB::open_cf_descriptors(
            &options,
            native_path.as_ref(),
            schema::descriptors(),
        )?);
        let masked_values = mask_key
            .map(Self::new_masked_values)
            .transpose()?
            .map(Arc::new);
        Ok(Self::from_open_database(
            db,
            identity,
            masked_values,
            background_writes,
        ))
    }

    pub(super) fn from_open_database(
        db: Arc<DB>,
        identity: StoreIdentity,
        masked_values: Option<Arc<LocalMaskedValues>>,
        background_writes: BackgroundWrites,
    ) -> Self {
        let voted_work_up_to = Arc::new(AtomicU64::new(voted_work::newest_voted_height(&db)));
        let state_history = Arc::new(state_release::StateHistory::open(&db));
        Self {
            db,
            background_writes,
            identity,
            masked_values,
            install_lock: Arc::new(Mutex::new(())),
            lock_index_mutation: Arc::new(Mutex::new(())),
            pending_snapshot_lock: Arc::new(Mutex::new(())),
            snapshot_lifecycle_lock: Arc::new(Mutex::new(())),
            snapshot_export_lock: Arc::new(Mutex::new(())),
            snapshot_bridge_lock: Arc::new(Mutex::new(())),
            validator_journal_lock: Arc::default(),
            availability_journal_lock: Arc::default(),
            durability_lock: Arc::new(Mutex::new(())),
            logged: Arc::default(),
            durable_through: Arc::default(),
            unsynced_through: Arc::default(),
            voted_work_up_to,
            nodes: Arc::new(state_node_cache()),
            state_history,
            private_from: None,
            package_anchors_read: Arc::default(),
            cuts_in_store: Arc::default(),
            location_scan_collisions: Arc::default(),
            cut_reads: Arc::default(),
            walk_turns: Arc::default(),
            slow_syncs: Arc::default(),
            address_index: Arc::new(AtomicBool::new(true)),
            index_hold: Arc::default(),
            stopping: Arc::default(),
            export_stopping: Arc::default(),
            checked_queue: Arc::default(),
            #[cfg(any(test, feature = "test-support"))]
            package_view_hook: Arc::default(),
            #[cfg(any(test, feature = "test-support"))]
            package_test: Arc::default(),
        }
    }

    /// The newest epoch end whose package has read the anchor states below it; those states need
    /// not wait for that package any longer.
    pub fn package_anchors_read(&self) -> u64 {
        self.package_anchors_read.load(Ordering::Acquire)
    }

    /// Notes that the package of `height` holds its anchors, as a node finds after a restart.
    pub fn note_package_anchors_read(&self, height: u64) {
        self.package_anchors_read
            .fetch_max(height, Ordering::AcqRel);
    }

    pub(super) fn cut_store_busy(&self) -> bool {
        self.cuts_in_store.load(Ordering::Acquire) > 0
    }

    /// Stop full-state scans at their next read.
    pub fn stop_whole_state_walks(&self) {
        self.stopping.store(true, Ordering::Release);
    }

    /// The flag that stops full-state scans, for other long work beside the node that has to end
    /// with them.
    pub fn whole_state_walk_stop(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.stopping)
    }

    /// Ends the walks of the export reading this checkpoint at their next read.
    pub fn stop_export(&self) {
        self.export_stopping.store(true, Ordering::Release);
    }

    pub(super) fn walks_stopped(&self) -> bool {
        self.stopping.load(Ordering::Acquire) || self.export_stopping.load(Ordering::Acquire)
    }

    /// Holds a long read of a view back while a cut is checked or installed, so a package walk
    /// takes the disk only beside the cuts; a cut that takes longer than this is not waited out.
    pub(crate) fn step_aside_for_cuts(&self) {
        const LONGEST: std::time::Duration = std::time::Duration::from_secs(2);
        let until = std::time::Instant::now() + LONGEST;
        while self.cut_store_busy() && std::time::Instant::now() < until {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    /// Runs `hook` in the next snapshot package once its walks read a view and its pin is gone.
    #[cfg(any(test, feature = "test-support"))]
    pub fn pause_package_after_view_for_test(&self, hook: Box<dyn FnOnce() + Send>) {
        if let Ok(mut slot) = self.package_view_hook.lock() {
            *slot = Some(hook);
        }
    }

    /// Limit segment size to exercise multi-segment exports in tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn cap_package_segments_for_test(&self, bytes: usize) {
        self.package_test
            .segment_bytes
            .store(bytes, Ordering::Release);
    }

    /// Interrupt exports after the requested number of output segments.
    #[cfg(any(test, feature = "test-support"))]
    pub fn stop_package_after_segments_for_test(&self, segments: usize) {
        self.package_test
            .stop_after
            .store(segments, Ordering::Release);
    }

    /// Number of output segments reused by the last package export.
    #[cfg(any(test, feature = "test-support"))]
    pub fn package_went_on_after_for_test(&self) -> usize {
        self.package_test.went_on_after.load(Ordering::Acquire)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn run_package_view_hook(&self) {
        let hook = self
            .package_view_hook
            .lock()
            .ok()
            .and_then(|mut slot| slot.take());
        if let Some(hook) = hook {
            hook();
        }
    }

    fn new_masked_values(mask_key: [u8; 32]) -> Result<LocalMaskedValues, StoreError> {
        let mut owner = [0_u8; 32];
        OsRng
            .try_fill_bytes(&mut owner)
            .map_err(|_| StoreError::LocalMaskRandomness)?;
        let owner = LocalValueMaskOwner::new(owner);
        if owner.is_zero() {
            return Err(StoreError::LocalMaskRandomness);
        }
        Ok(LocalMaskedValues::new(
            LocalValueMaskKey::new(mask_key),
            owner,
        ))
    }

    pub(super) fn load_masked_values(
        db: &DB,
        mask_key: [u8; 32],
    ) -> Result<LocalMaskedValues, StoreError> {
        if !Self::local_value_mask_metadata_present_in(db)? {
            return Err(StoreError::LocalMaskResetRequired);
        }
        let meta = db
            .cf_handle(CF_META)
            .ok_or(StoreError::MissingColumnFamily(CF_META))?;
        let mode = db
            .get_cf(&meta, META_LOCAL_VALUE_MASK_MODE)?
            .ok_or(StoreError::LocalMaskMetadata)?;
        if LocalValueMaskMode::decode(&mode).map_err(|_| StoreError::LocalMaskMetadata)?
            != LocalValueMaskMode::current()
        {
            return Err(StoreError::LocalMaskMetadata);
        }
        let owner = db
            .get_cf(&meta, META_LOCAL_VALUE_MASK_OWNER)?
            .ok_or(StoreError::LocalMaskMetadata)?;
        let owner =
            LocalValueMaskOwner::decode(&owner).map_err(|_| StoreError::LocalMaskMetadata)?;
        if owner.is_zero() {
            return Err(StoreError::LocalMaskMetadata);
        }
        let proof = db
            .get_cf(&meta, META_LOCAL_VALUE_MASK_PROOF)?
            .ok_or(StoreError::LocalMaskMetadata)?;
        let values = LocalMaskedValues::new(LocalValueMaskKey::new(mask_key), owner);
        let verified_owner = values
            .unframe_value(
                LOCAL_VALUE_MASK_METADATA_COLUMN,
                LOCAL_VALUE_MASK_PROOF_KEY,
                &proof,
            )
            .map_err(|_| StoreError::LocalMaskMetadata)?;
        (verified_owner.as_slice() == owner.bytes().as_slice())
            .then_some(values)
            .ok_or(StoreError::LocalMaskMetadata)
    }

    fn local_value_mask_metadata_present_in(db: &DB) -> Result<bool, StoreError> {
        let meta = db
            .cf_handle(CF_META)
            .ok_or(StoreError::MissingColumnFamily(CF_META))?;
        let mode = db.get_cf(&meta, META_LOCAL_VALUE_MASK_MODE)?;
        let owner = db.get_cf(&meta, META_LOCAL_VALUE_MASK_OWNER)?;
        let proof = db.get_cf(&meta, META_LOCAL_VALUE_MASK_PROOF)?;
        match (mode, owner, proof) {
            (None, None, None) => Ok(false),
            (Some(mode), Some(owner), Some(proof)) => {
                if proof.is_empty() {
                    return Err(StoreError::LocalMaskMetadata);
                }
                let mode =
                    LocalValueMaskMode::decode(&mode).map_err(|_| StoreError::LocalMaskMetadata)?;
                let owner = LocalValueMaskOwner::decode(&owner)
                    .map_err(|_| StoreError::LocalMaskMetadata)?;
                (mode == LocalValueMaskMode::current() && !owner.is_zero())
                    .then_some(true)
                    .ok_or(StoreError::LocalMaskMetadata)
            }
            _ => Err(StoreError::LocalMaskMetadata),
        }
    }

    pub const fn identity(&self) -> StoreIdentity {
        self.identity
    }

    pub fn assert_identity(&self, expected: StoreIdentity) -> Result<(), StoreError> {
        if self.meta(META_SCHEMA)?.as_slice() != SCHEMA_VERSION {
            return Err(StoreError::Schema);
        }
        if self.read_hash(META_CHAIN_ID)? != expected.chain_id() {
            return Err(StoreError::WrongChainId);
        }
        if self.read_hash(META_GENESIS_HASH)? != expected.genesis_hash() {
            return Err(StoreError::WrongGenesis);
        }
        if self.read_hash(META_PARAMS_HASH)? != expected.params_hash() {
            return Err(StoreError::WrongParameters);
        }
        Ok(())
    }

    /// Adds the local value-mask records to the caller's first identity/genesis batch.
    ///
    /// The records are clear metadata. They make a masked store fail closed when its node-local key
    /// is unavailable, while the proof binds that metadata to the key.
    pub(crate) fn append_local_mask_metadata(
        &self,
        batch: &mut WriteBatch,
    ) -> Result<(), StoreError> {
        let Some(values) = &self.masked_values else {
            return Ok(());
        };
        let meta = self.cf(CF_META)?;
        let present = [
            self.db.get_cf(&meta, META_LOCAL_VALUE_MASK_MODE)?.is_some(),
            self.db
                .get_cf(&meta, META_LOCAL_VALUE_MASK_OWNER)?
                .is_some(),
            self.db
                .get_cf(&meta, META_LOCAL_VALUE_MASK_PROOF)?
                .is_some(),
        ];
        if present.iter().all(|present| !*present) {
            let owner = values.owner().bytes();
            let proof = values
                .frame_value(
                    LOCAL_VALUE_MASK_METADATA_COLUMN,
                    LOCAL_VALUE_MASK_PROOF_KEY,
                    &owner,
                )
                .map_err(StoreError::from)?;
            batch.put_cf(&meta, META_LOCAL_VALUE_MASK_MODE, values.mode().encode());
            batch.put_cf(&meta, META_LOCAL_VALUE_MASK_OWNER, owner);
            batch.put_cf(&meta, META_LOCAL_VALUE_MASK_PROOF, proof);
            return Ok(());
        }
        if present.iter().all(|present| *present) {
            return self.assert_local_mask_metadata();
        }
        Err(StoreError::LocalMaskMetadata)
    }

    fn assert_unmasked_value_mode(&self) -> Result<(), StoreError> {
        let meta = self.cf(CF_META)?;
        let mode = self.db.get_cf(&meta, META_LOCAL_VALUE_MASK_MODE)?;
        let owner = self.db.get_cf(&meta, META_LOCAL_VALUE_MASK_OWNER)?;
        let proof = self.db.get_cf(&meta, META_LOCAL_VALUE_MASK_PROOF)?;
        match (mode, owner, proof) {
            (None, None, None) => Ok(()),
            (Some(mode), Some(owner), Some(_)) => {
                let mode =
                    LocalValueMaskMode::decode(&mode).map_err(|_| StoreError::LocalMaskMetadata)?;
                let owner = LocalValueMaskOwner::decode(&owner)
                    .map_err(|_| StoreError::LocalMaskMetadata)?;
                if mode == LocalValueMaskMode::current() && !owner.is_zero() {
                    Err(StoreError::LocalMaskKeyRequired)
                } else {
                    Err(StoreError::LocalMaskMetadata)
                }
            }
            _ => Err(StoreError::LocalMaskMetadata),
        }
    }

    fn assert_local_mask_metadata(&self) -> Result<(), StoreError> {
        let values = self
            .masked_values
            .as_ref()
            .ok_or(StoreError::LocalMaskKeyRequired)?;
        let meta = self.cf(CF_META)?;
        let mode = self
            .db
            .get_cf(&meta, META_LOCAL_VALUE_MASK_MODE)?
            .ok_or(StoreError::LocalMaskMetadata)?;
        if LocalValueMaskMode::decode(&mode).map_err(|_| StoreError::LocalMaskMetadata)?
            != values.mode()
        {
            return Err(StoreError::LocalMaskMetadata);
        }
        let owner = self
            .db
            .get_cf(&meta, META_LOCAL_VALUE_MASK_OWNER)?
            .ok_or(StoreError::LocalMaskMetadata)?;
        let owner =
            LocalValueMaskOwner::decode(&owner).map_err(|_| StoreError::LocalMaskMetadata)?;
        if owner != values.owner() || owner.is_zero() {
            return Err(StoreError::LocalMaskMetadata);
        }
        let proof = self
            .db
            .get_cf(&meta, META_LOCAL_VALUE_MASK_PROOF)?
            .ok_or(StoreError::LocalMaskMetadata)?;
        let verified_owner = values
            .unframe_value(
                LOCAL_VALUE_MASK_METADATA_COLUMN,
                LOCAL_VALUE_MASK_PROOF_KEY,
                &proof,
            )
            .map_err(|_| StoreError::LocalMaskMetadata)?;
        (verified_owner.as_slice() == owner.bytes().as_slice())
            .then_some(())
            .ok_or(StoreError::LocalMaskMetadata)
    }

    /// Gets one value and unmasks it only for the selected local column families.
    pub(crate) fn get_value(
        &self,
        column: &'static str,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, StoreError> {
        let value = self.db.get_cf(&self.cf(column)?, key)?;
        self.unmask_value(column, key, value)
    }

    /// Gets one value without bringing its block into the cache, for reads of a whole column; with
    /// a `view`, as the store stood when that view was taken.
    pub(crate) fn get_value_uncached(
        &self,
        column: &'static str,
        key: &[u8],
        view: Option<&ReadView<'_>>,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        let mut reads = rocksdb::ReadOptions::default();
        reads.fill_cache(false);
        if let Some(view) = view {
            view.apply(&mut reads);
        }
        let value = self.db.get_cf_opt(&self.cf(column)?, key, &reads)?;
        self.unmask_value(column, key, value)
    }

    pub(crate) fn read_view(&self) -> ReadView<'_> {
        ReadView {
            snapshot: self.db.snapshot(),
        }
    }
}

/// The store as it stood at one moment, for a long read such as a snapshot package: what is
/// deleted after the view was taken stays readable through it until the view is dropped.
pub(crate) struct ReadView<'store> {
    snapshot: rocksdb::SnapshotWithThreadMode<'store, DB>,
}

impl ReadView<'_> {
    pub(crate) fn apply(&self, reads: &mut rocksdb::ReadOptions) {
        reads.set_snapshot(&self.snapshot);
    }
}
