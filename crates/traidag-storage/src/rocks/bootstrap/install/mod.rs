use super::crash_point::crash_point;
use super::state_release::value_use_key;
use super::tsp2_rows::{PRIVATE_ROWS_FROM_KEY, Tsp2RowsKept};
use super::{
    BootstrapContinuationModel, BootstrapRecoveryStreamParts, FinalizedAnchorStoreError,
    FinalizedStateStoreError, GenesisStateBootstrapError, GenesisStateNodes, HistoryError,
    RetentionStoreError, RocksSnapshotStateNodeSink, RocksSnapshotStateNodeSinkError,
    RocksSnapshotStateNodeVisitError, StoreError, TraiDagStore, VerifiedBootstrapRecovery,
    VerifiedLocalSnapshotRecovery,
    archive_checkpoint::ARCHIVE_VERIFICATION_CHECKPOINT_KEY,
    install::FINALIZED_HEAD_KEY,
    retention::{
        AVAILABILITY_HISTORY_FLOOR_KEY, BODY_HISTORY_FLOOR_KEY, CUT_SUMMARY_RETIREMENT_CURSOR_KEY,
        HISTORY_SERVING_ANCHOR_FLOOR_KEY,
    },
    schema,
    snapshot_node_sink::SNAPSHOT_STATE_NODE_SINK_DIRECTORY,
};
use rocksdb::WriteBatch;
use std::{collections::BTreeMap, fs, io::ErrorKind, path::Path};
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    AnchorChange, AnchorChangeError, AnchorChangeVisit, AvailabilityQueue,
    FINALIZED_HEAD_RECORD_BYTES, FinalizedHead, GenesisDescriptor, GenesisStateBundle,
    RegistrationQueue, RuleSchedule, ValidatedSnapshotMetadata, ValidatedSnapshotPayload,
    tsp2::chain::Tsp2CommittedValues,
};
use thiserror::Error;

mod private_recovery;
mod recovery;
use private_recovery::append_private_recovery_row;
use recovery::*;

const RECOVERED_SNAPSHOT_KEY: &[u8] = b"recovered_snapshot";
const RECOVERED_SNAPSHOT_MARKER_BYTES: usize = 48 + FINALIZED_HEAD_RECORD_BYTES;
const RECOVERY_INSTALL_BATCH_BYTES: usize = 4 * 1024 * 1024;

/// Identifies a slot populated from a checkpoint-bound snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecoveredSnapshotMarker {
    manifest_commitment: Hash384,
    head_record: [u8; FINALIZED_HEAD_RECORD_BYTES],
}

#[derive(Debug, Error)]
pub enum BootstrapInstallError {
    #[error("snapshot recovery destination already exists")]
    DestinationExists,
    #[error("snapshot recovery destination has no parent directory")]
    DestinationParent,
    #[error("snapshot recovery bundle belongs to another genesis descriptor")]
    GenesisMismatch,
    #[error("snapshot recovery bundle uses another consensus profile")]
    ProfileMismatch,
    #[error("snapshot recovery has no current certified cut")]
    CurrentCutMissing,
    #[error("snapshot recovery current certified cut does not match the trusted head")]
    CurrentCutMismatch,
    #[error("snapshot recovery contains a height-zero certified cut")]
    GenesisCut,
    #[error("snapshot recovery repeats finalized height {height}")]
    DuplicateCutHeight { height: u64 },
    #[error("snapshot recovery writes a state that differs from the imported snapshot")]
    StateMismatch,
    #[error("snapshot recovery lost a live work artifact for block {block_id}")]
    LiveArtifactMissing { block_id: Hash384 },
    #[error("snapshot recovery marker is malformed")]
    MarkerMalformed,
    #[error("snapshot recovery retention boundary is malformed")]
    RecoveryRetentionBoundaryMalformed,
    #[error("snapshot recovery body-history floor overflowed")]
    RecoveryHistoryFloorOverflow,
    #[error("streamed snapshot nodes are not staged in the recovery slot")]
    SnapshotStagingPath,
    #[error("large snapshot continuations require the streaming recovery sink")]
    StreamingRequired,
    #[error("snapshot recovery batch byte accounting overflowed")]
    BatchBytesOverflow,
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Genesis(#[from] GenesisStateBootstrapError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    State(#[from] FinalizedStateStoreError),
    #[error(transparent)]
    Retention(#[from] RetentionStoreError),
    #[error(transparent)]
    Anchor(#[from] FinalizedAnchorStoreError),
    #[error(transparent)]
    History(#[from] HistoryError),
    #[error(transparent)]
    RetainedWork(#[from] crate::RetainedWorkError),
    #[error(transparent)]
    SnapshotNodes(#[from] RocksSnapshotStateNodeSinkError),
    #[error(transparent)]
    AnchorChanges(#[from] AnchorChangeError),
}

impl RecoveredSnapshotMarker {
    pub const fn manifest_commitment(self) -> Hash384 {
        self.manifest_commitment
    }

    pub const fn head_record(self) -> [u8; FINALIZED_HEAD_RECORD_BYTES] {
        self.head_record
    }

    fn encode(self) -> [u8; RECOVERED_SNAPSHOT_MARKER_BYTES] {
        let mut bytes = [0_u8; RECOVERED_SNAPSHOT_MARKER_BYTES];
        bytes[..48].copy_from_slice(self.manifest_commitment.as_bytes());
        bytes[48..].copy_from_slice(&self.head_record);
        bytes
    }

    fn decode(bytes: &[u8]) -> Result<Self, BootstrapInstallError> {
        let bytes: &[u8; RECOVERED_SNAPSHOT_MARKER_BYTES] = bytes
            .try_into()
            .map_err(|_| BootstrapInstallError::MarkerMalformed)?;
        let head = FinalizedHead::decode_record(&bytes[48..])
            .map_err(|_| BootstrapInstallError::MarkerMalformed)?;
        if head.height() == 0 {
            return Err(BootstrapInstallError::MarkerMalformed);
        }
        Ok(Self {
            manifest_commitment: Hash384(bytes[..48].try_into().expect("fixed marker hash")),
            head_record: head.encode(),
        })
    }
}

impl TraiDagStore {
    /// Builds a new store from a fully verified snapshot without touching an active slot.
    pub fn restore_verified_snapshot_to_fresh_path(
        path: impl AsRef<Path>,
        rules: RuleSchedule,
        genesis: &GenesisStateBundle,
        genesis_nodes: &GenesisStateNodes,
        recovery: VerifiedBootstrapRecovery,
    ) -> Result<Self, BootstrapInstallError> {
        Self::restore_verified_snapshot_to_fresh_path_with_mask(
            path,
            rules,
            genesis,
            genesis_nodes,
            recovery,
            None,
        )
    }

    /// Builds a locally masked store from a fully verified snapshot.
    pub fn restore_verified_snapshot_to_fresh_path_masked(
        path: impl AsRef<Path>,
        rules: RuleSchedule,
        genesis: &GenesisStateBundle,
        genesis_nodes: &GenesisStateNodes,
        recovery: VerifiedBootstrapRecovery,
        mask_key: [u8; 32],
    ) -> Result<Self, BootstrapInstallError> {
        Self::restore_verified_snapshot_to_fresh_path_with_mask(
            path,
            rules,
            genesis,
            genesis_nodes,
            recovery,
            Some(mask_key),
        )
    }

    fn restore_verified_snapshot_to_fresh_path_with_mask(
        path: impl AsRef<Path>,
        rules: RuleSchedule,
        genesis: &GenesisStateBundle,
        genesis_nodes: &GenesisStateNodes,
        recovery: VerifiedBootstrapRecovery,
        mask_key: Option<[u8; 32]>,
    ) -> Result<Self, BootstrapInstallError> {
        if recovery.genesis() != genesis.descriptor() {
            return Err(BootstrapInstallError::GenesisMismatch);
        }
        if recovery.rules() != rules {
            return Err(BootstrapInstallError::ProfileMismatch);
        }

        let path = path.as_ref();
        if recovery.continuation().stored_cut_bytes() > crate::ContinuationBlob::METADATA_LIMIT {
            return Err(BootstrapInstallError::StreamingRequired);
        }
        require_new_destination(path)?;
        let store =
            Self::open_recovery_genesis_state(path, rules, genesis, genesis_nodes, mask_key)?;
        store.install_snapshot_recovery(
            rules,
            recovery.genesis(),
            recovery.head(),
            recovery.payload(),
            recovery.anchors(),
            recovery.continuation(),
            snapshot_anchor_floor(
                rules,
                recovery.head().height(),
                recovery.registration_queue(),
                recovery.availability_queue(),
            ),
        )?;
        store.verify_snapshot_recovery(
            rules,
            recovery.genesis(),
            recovery.head(),
            recovery.payload(),
            recovery.registration_queue(),
            recovery.availability_queue(),
        )?;
        Ok(store)
    }

    /// Installs a verified snapshot whose authenticated nodes remain in a private RocksDB sink.
    ///
    /// The caller retains the sink and removes it after this method returns. The recovered-slot
    /// marker is written only after every verified state node has reached the destination store.
    pub fn restore_verified_snapshot_stream_to_fresh_path(
        path: impl AsRef<Path>,
        rules: RuleSchedule,
        genesis: &GenesisStateBundle,
        genesis_nodes: &GenesisStateNodes,
        recovery: &BootstrapRecoveryStreamParts<RocksSnapshotStateNodeSink>,
    ) -> Result<Self, BootstrapInstallError> {
        Self::restore_verified_snapshot_stream_to_fresh_path_with_mask(
            path,
            rules,
            genesis,
            genesis_nodes,
            recovery,
            None,
        )
    }

    /// Installs a streamed snapshot into a fresh locally masked recovery slot.
    pub fn restore_verified_snapshot_stream_to_fresh_path_masked(
        path: impl AsRef<Path>,
        rules: RuleSchedule,
        genesis: &GenesisStateBundle,
        genesis_nodes: &GenesisStateNodes,
        recovery: &BootstrapRecoveryStreamParts<RocksSnapshotStateNodeSink>,
        mask_key: [u8; 32],
    ) -> Result<Self, BootstrapInstallError> {
        Self::restore_verified_snapshot_stream_to_fresh_path_with_mask(
            path,
            rules,
            genesis,
            genesis_nodes,
            recovery,
            Some(mask_key),
        )
    }

    fn restore_verified_snapshot_stream_to_fresh_path_with_mask(
        path: impl AsRef<Path>,
        rules: RuleSchedule,
        genesis: &GenesisStateBundle,
        genesis_nodes: &GenesisStateNodes,
        recovery: &BootstrapRecoveryStreamParts<RocksSnapshotStateNodeSink>,
        mask_key: Option<[u8; 32]>,
    ) -> Result<Self, BootstrapInstallError> {
        if recovery.genesis != genesis.descriptor() {
            return Err(BootstrapInstallError::GenesisMismatch);
        }
        if recovery.rules != rules {
            return Err(BootstrapInstallError::ProfileMismatch);
        }

        let path = path.as_ref();
        require_staged_sink(path, recovery.state_nodes.path())?;
        let store = Self::open_recovery_genesis_state_from_snapshot_staging(
            path,
            rules,
            genesis,
            genesis_nodes,
            mask_key,
        )?;
        store.install_snapshot_recovery_from_sink(
            rules,
            recovery.genesis,
            recovery.head,
            &recovery.metadata,
            &recovery.state_nodes,
            &recovery.continuation,
            snapshot_anchor_floor(
                rules,
                recovery.head.height(),
                &recovery.registration_queue,
                &recovery.availability_queue,
            ),
        )?;
        store.verify_snapshot_recovery_metadata(
            rules,
            recovery.genesis,
            recovery.head,
            &recovery.metadata,
            &recovery.registration_queue,
            &recovery.availability_queue,
        )?;
        Ok(store)
    }

    /// Builds a new store from a locally verified retention snapshot.
    pub fn restore_verified_local_snapshot_to_fresh_path(
        path: impl AsRef<Path>,
        rules: RuleSchedule,
        genesis: &GenesisStateBundle,
        genesis_nodes: &GenesisStateNodes,
        recovery: VerifiedLocalSnapshotRecovery,
    ) -> Result<Self, BootstrapInstallError> {
        Self::restore_verified_local_snapshot_to_fresh_path_with_mask(
            path,
            rules,
            genesis,
            genesis_nodes,
            recovery,
            None,
        )
    }

    /// Builds a locally masked store from a verified retention snapshot.
    pub fn restore_verified_local_snapshot_to_fresh_path_masked(
        path: impl AsRef<Path>,
        rules: RuleSchedule,
        genesis: &GenesisStateBundle,
        genesis_nodes: &GenesisStateNodes,
        recovery: VerifiedLocalSnapshotRecovery,
        mask_key: [u8; 32],
    ) -> Result<Self, BootstrapInstallError> {
        Self::restore_verified_local_snapshot_to_fresh_path_with_mask(
            path,
            rules,
            genesis,
            genesis_nodes,
            recovery,
            Some(mask_key),
        )
    }

    fn restore_verified_local_snapshot_to_fresh_path_with_mask(
        path: impl AsRef<Path>,
        rules: RuleSchedule,
        genesis: &GenesisStateBundle,
        genesis_nodes: &GenesisStateNodes,
        recovery: VerifiedLocalSnapshotRecovery,
        mask_key: Option<[u8; 32]>,
    ) -> Result<Self, BootstrapInstallError> {
        if recovery.genesis() != genesis.descriptor() {
            return Err(BootstrapInstallError::GenesisMismatch);
        }
        if recovery.rules() != rules {
            return Err(BootstrapInstallError::ProfileMismatch);
        }

        let path = path.as_ref();
        if recovery.continuation().stored_cut_bytes() > crate::ContinuationBlob::METADATA_LIMIT {
            return Err(BootstrapInstallError::StreamingRequired);
        }
        require_new_destination(path)?;
        let store =
            Self::open_recovery_genesis_state(path, rules, genesis, genesis_nodes, mask_key)?;
        store.install_snapshot_recovery(
            rules,
            recovery.genesis(),
            recovery.head(),
            recovery.payload(),
            recovery.anchors(),
            recovery.continuation(),
            snapshot_anchor_floor(
                rules,
                recovery.head().height(),
                recovery.registration_queue(),
                recovery.availability_queue(),
            ),
        )?;
        store.verify_snapshot_recovery(
            rules,
            recovery.genesis(),
            recovery.head(),
            recovery.payload(),
            recovery.registration_queue(),
            recovery.availability_queue(),
        )?;
        Ok(store)
    }

    fn open_recovery_genesis_state(
        path: &Path,
        rules: RuleSchedule,
        genesis: &GenesisStateBundle,
        genesis_nodes: &GenesisStateNodes,
        mask_key: Option<[u8; 32]>,
    ) -> Result<Self, GenesisStateBootstrapError> {
        match mask_key {
            Some(mask_key) => {
                Self::open_with_genesis_state_masked(path, rules, genesis, genesis_nodes, mask_key)
            }
            None => Self::open_with_genesis_state(path, rules, genesis, genesis_nodes),
        }
    }

    fn open_recovery_genesis_state_from_snapshot_staging(
        path: &Path,
        rules: RuleSchedule,
        genesis: &GenesisStateBundle,
        genesis_nodes: &GenesisStateNodes,
        mask_key: Option<[u8; 32]>,
    ) -> Result<Self, GenesisStateBootstrapError> {
        match mask_key {
            Some(mask_key) => Self::open_with_genesis_state_from_snapshot_staging_masked(
                path,
                rules,
                genesis,
                genesis_nodes,
                mask_key,
            ),
            None => Self::open_with_genesis_state_from_snapshot_staging(
                path,
                rules,
                genesis,
                genesis_nodes,
            ),
        }
    }

    /// Returns the checkpoint marker for a recovered slot, if one was installed.
    pub fn recovered_snapshot_marker(
        &self,
    ) -> Result<Option<RecoveredSnapshotMarker>, BootstrapInstallError> {
        self.db
            .get_cf(&self.cf(schema::CF_META)?, RECOVERED_SNAPSHOT_KEY)
            .map_err(StoreError::from)?
            .map(|bytes| RecoveredSnapshotMarker::decode(&bytes))
            .transpose()
    }

    /// Returns the durable retention floor installed with a recovered snapshot.
    pub(super) fn recovered_snapshot_retention_floor(
        &self,
        genesis: GenesisDescriptor,
    ) -> Result<Option<u64>, BootstrapInstallError> {
        let Some(marker) = self.recovered_snapshot_marker()? else {
            return Ok(None);
        };
        let finalized = self.require_retention_genesis(genesis)?;
        if finalized.encode() != marker.head_record() {
            return Err(BootstrapInstallError::MarkerMalformed);
        }

        let floor = finalized
            .height()
            .checked_add(1)
            .ok_or(BootstrapInstallError::RecoveryHistoryFloorOverflow)?;
        self.require_recovery_retention_value(BODY_HISTORY_FLOOR_KEY, floor)?;
        self.require_recovery_retention_value(AVAILABILITY_HISTORY_FLOOR_KEY, floor)?;
        self.require_recovery_retention_value(CUT_SUMMARY_RETIREMENT_CURSOR_KEY, floor)?;
        self.require_recovery_retention_value(
            HISTORY_SERVING_ANCHOR_FLOOR_KEY,
            finalized.height(),
        )?;
        Ok(Some(floor))
    }

    fn require_recovery_retention_value(
        &self,
        key: &[u8],
        expected: u64,
    ) -> Result<(), BootstrapInstallError> {
        let retention = self.cf(schema::CF_RETENTION)?;
        let bytes = self
            .db
            .get_cf(&retention, key)
            .map_err(StoreError::from)?
            .ok_or(BootstrapInstallError::RecoveryRetentionBoundaryMalformed)?;
        let bytes: [u8; 8] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| BootstrapInstallError::RecoveryRetentionBoundaryMalformed)?;
        if u64::from_be_bytes(bytes) != expected {
            return Err(BootstrapInstallError::RecoveryRetentionBoundaryMalformed);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn install_snapshot_recovery(
        &self,
        rules: RuleSchedule,
        genesis: GenesisDescriptor,
        head: FinalizedHead,
        payload: &ValidatedSnapshotPayload,
        anchors: &super::bootstrap_recovery::RebuiltAnchors,
        continuation: &BootstrapContinuationModel,
        lowest_anchor: u64,
    ) -> Result<(), BootstrapInstallError> {
        if payload.state().height() == 0 {
            return self.require_genesis_snapshot_metadata(
                rules,
                genesis,
                head,
                payload.metadata(),
            );
        }
        require_current_snapshot_cut(head, payload.metadata(), continuation)?;
        let _guard = self
            .install_lock
            .lock()
            .map_err(|_| BootstrapInstallError::State(FinalizedStateStoreError::LockPoisoned))?;
        let mut batch = WriteBatch::default();
        {
            let mut writer = RecoveryWriteBatch::new(self, &mut batch);
            append_recovery_static(&mut writer, rules, payload.metadata(), continuation)?;
            for (index, row) in payload.record_rows() {
                writer.put(schema::CF_TSP2_HISTORY_META, &index.to_be_bytes(), row)?;
            }
            for ((namespace, key), row) in payload.private_recovery_rows() {
                append_private_recovery_row(&mut writer, *namespace, *key, row, head.height())?;
            }
            for (id, bytes) in payload.state_nodes().iter().chain(&anchors.nodes) {
                writer.put(schema::CF_STATE_NODE, id.as_bytes(), bytes)?;
            }
            for (height, ids) in &anchors.released {
                if let Some((key, record)) = self.rebuilt_release_record(*height, ids) {
                    writer.put(schema::CF_STATE_RELEASE, &key, &record)?;
                }
            }
            append_anchor_change_records(
                self,
                &mut writer,
                head.height(),
                lowest_anchor,
                &mut |visit| {
                    for (key, value) in payload.anchor_changes() {
                        visit(*key, value)?;
                    }
                    Ok(())
                },
            )?;
            append_recovery_commit(&mut writer, head, payload.manifest_commitment())?;
        }
        self.write_sync(batch)?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn install_snapshot_recovery_from_sink(
        &self,
        rules: RuleSchedule,
        genesis: GenesisDescriptor,
        head: FinalizedHead,
        metadata: &ValidatedSnapshotMetadata,
        state_nodes: &RocksSnapshotStateNodeSink,
        continuation: &BootstrapContinuationModel,
        lowest_anchor: u64,
    ) -> Result<(), BootstrapInstallError> {
        if metadata.state().height() == 0 {
            return self.require_genesis_snapshot_metadata(rules, genesis, head, metadata);
        }
        require_current_snapshot_cut(head, metadata, continuation)?;
        let _guard = self
            .install_lock
            .lock()
            .map_err(|_| BootstrapInstallError::State(FinalizedStateStoreError::LockPoisoned))?;

        let mut static_writer = BoundedRecoveryWriteBatch::new(self);
        append_recovery_static(&mut static_writer, rules, metadata, continuation)?;
        let copied = state_nodes.for_each_record_row(|index, row| {
            static_writer.put(schema::CF_TSP2_HISTORY_META, &index.to_be_bytes(), row)
        });
        match copied {
            Ok(()) => {}
            Err(RocksSnapshotStateNodeVisitError::Sink(error)) => return Err(error.into()),
            Err(RocksSnapshotStateNodeVisitError::Visitor(error)) => return Err(error),
        }
        let copied = state_nodes.for_each_private_recovery_row(|namespace, key, row| {
            append_private_recovery_row(&mut static_writer, namespace, key, row, head.height())
        });
        match copied {
            Ok(()) => {}
            Err(RocksSnapshotStateNodeVisitError::Sink(error)) => return Err(error.into()),
            Err(RocksSnapshotStateNodeVisitError::Visitor(error)) => return Err(error),
        }
        append_anchor_change_records(
            self,
            &mut static_writer,
            head.height(),
            lowest_anchor,
            &mut |visit| super::SnapshotAnchorNodes::visit_anchor_changes(state_nodes, visit),
        )?;
        append_rebuilt_releases(self, &mut static_writer, state_nodes)?;
        static_writer.finish()?;
        crash_point("install-static");

        append_snapshot_nodes_from_sink(self, state_nodes)?;
        crash_point("install-flushed");

        let mut commit = WriteBatch::default();
        {
            let mut writer = RecoveryWriteBatch::new(self, &mut commit);
            append_recovery_commit(&mut writer, head, metadata.manifest_commitment())?;
        }
        self.write_sync(commit)?;
        crash_point("install-committed");
        Ok(())
    }

    fn require_genesis_snapshot_metadata(
        &self,
        rules: RuleSchedule,
        genesis: GenesisDescriptor,
        head: FinalizedHead,
        metadata: &ValidatedSnapshotMetadata,
    ) -> Result<(), BootstrapInstallError> {
        if head != genesis.finalized_head()
            || metadata.state() != self.finalized_state(genesis, rules)?.state()
        {
            return Err(BootstrapInstallError::StateMismatch);
        }
        Ok(())
    }

    fn verify_snapshot_recovery(
        &self,
        rules: RuleSchedule,
        genesis: GenesisDescriptor,
        head: FinalizedHead,
        payload: &ValidatedSnapshotPayload,
        registration_queue: &RegistrationQueue,
        availability_queue: &AvailabilityQueue,
    ) -> Result<(), BootstrapInstallError> {
        self.verify_snapshot_recovery_metadata(
            rules,
            genesis,
            head,
            payload.metadata(),
            registration_queue,
            availability_queue,
        )
    }

    fn verify_snapshot_recovery_metadata(
        &self,
        rules: RuleSchedule,
        genesis: GenesisDescriptor,
        head: FinalizedHead,
        metadata: &ValidatedSnapshotMetadata,
        registration_queue: &RegistrationQueue,
        availability_queue: &AvailabilityQueue,
    ) -> Result<(), BootstrapInstallError> {
        let state = self.finalized_state(genesis, rules)?;
        if state.head() != head || state.state() != metadata.state() {
            return Err(BootstrapInstallError::StateMismatch);
        }
        if head.height() == 0 {
            return Ok(());
        }
        if self.recovered_snapshot_marker()?.is_none() {
            return Err(BootstrapInstallError::MarkerMalformed);
        }

        for entry in registration_queue.entries() {
            let registered = entry.registered();
            self.finalized_anchor_at(genesis, rules, registered.anchor_height())?;
            if self.retained_work(rules, registered.block_id())?.is_none() {
                return Err(BootstrapInstallError::LiveArtifactMissing {
                    block_id: registered.block_id(),
                });
            }
        }
        for entry in availability_queue.entries() {
            let descriptor = entry.descriptor();
            self.finalized_anchor_at(genesis, rules, descriptor.anchor_height())?;
            if self
                .available_work_record(rules, descriptor.block_id())?
                .is_none()
            {
                return Err(BootstrapInstallError::LiveArtifactMissing {
                    block_id: descriptor.block_id(),
                });
            }
        }
        Ok(())
    }
}

fn require_new_destination(path: &Path) -> Result<(), BootstrapInstallError> {
    match fs::symlink_metadata(path) {
        Ok(_) => return Err(BootstrapInstallError::DestinationExists),
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let parent = path
        .parent()
        .ok_or(BootstrapInstallError::DestinationParent)?;
    fs::create_dir_all(parent)?;
    Ok(())
}

fn require_staged_sink(slot: &Path, sink: &Path) -> Result<(), BootstrapInstallError> {
    let expected = fs::canonicalize(slot.join(SNAPSHOT_STATE_NODE_SINK_DIRECTORY))?;
    let actual = fs::canonicalize(sink)?;
    if expected != actual {
        return Err(BootstrapInstallError::SnapshotStagingPath);
    }
    Ok(())
}
