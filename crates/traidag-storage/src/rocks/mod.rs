#[path = "snapshots/active.rs"]
mod active_snapshot;
mod archive_checkpoint;
mod availability_history;
#[path = "retention/availability_history.rs"]
mod availability_history_retention;
#[path = "validator/availability_proposal_safety.rs"]
mod availability_proposal_safety;
#[path = "validator/availability_signer_safety.rs"]
mod availability_signer_safety;
#[cfg(test)]
#[path = "tests/blob_readahead.rs"]
mod blob_readahead_tests;
#[path = "retention/body_pruning.rs"]
mod body_pruning;
#[path = "bootstrap/continuation_model.rs"]
mod bootstrap_continuation_model;
#[path = "bootstrap/export.rs"]
mod bootstrap_export;
#[path = "bootstrap/install/mod.rs"]
mod bootstrap_install;
#[path = "bootstrap/recovery/mod.rs"]
mod bootstrap_recovery;
#[path = "bootstrap/stake_sources.rs"]
mod bootstrap_stake_sources;
#[path = "snapshots/certified_bridge/mod.rs"]
mod certified_snapshot_bridge;
mod committee_members;
mod compact_history;
mod database_path;
mod private_funding;
pub use compact_history::CompactHistoryError;
pub use private_funding::{PrivateFundingHistoryError, private_funding_application_records};
pub(crate) mod crash_point;
mod cut_summary;
#[path = "retention/cut_summary.rs"]
mod cut_summary_retention;
mod earlier_nodes;
mod export_checkpoint;
pub use export_checkpoint::export_checkpoint_store_name;
#[path = "snapshots/epoch.rs"]
mod epoch_snapshot;
#[path = "snapshots/epoch_resolver.rs"]
mod epoch_snapshot_resolver;
mod finalized_state;
mod history;
#[path = "retention/history.rs"]
mod history_retirement;
mod install;
#[cfg(any(test, feature = "test-support"))]
mod layout_measurement;
pub(crate) mod local_mask;
#[path = "snapshots/local_recovery.rs"]
mod local_snapshot_recovery;
mod lock_index;
mod masked_values;
mod measurement;
mod memory;
pub use memory::{ColumnMemory, StateReleaseMemory, StorageMemory};
mod path_measurement;
#[cfg(any(test, feature = "test-support"))]
pub use layout_measurement::StateNodeLayout;
pub use path_measurement::{
    MeasuredCut, MeasuredCutSteps, MeasuredExpiry, MeasuredStep, PathMeasurementError,
};
mod background_io;
pub use background_io::{
    BackgroundIo, BackgroundIoError, BackgroundWrites, configure_background_io,
};
mod caches;
mod cut_reads;
pub use cut_reads::CutReading;
mod index_hold;
pub use index_hold::{CutSpenders, HeldStateNodes};
#[cfg(feature = "measurement")]
mod clash_probe;
mod journal_lock;
#[cfg(feature = "measurement")]
mod step_probe;
#[cfg(feature = "measurement")]
pub use step_probe::{StepCost, StepProbe};
mod node_cache;
pub use caches::{StoreCaches, StoreCachesError, configure_store_caches};
mod shallow_preload;
pub use shallow_preload::{NewestRoots, ShallowPreload};
mod shallow_saved;
pub use shallow_saved::SavedShallow;
mod package_export_hold;
pub use package_export_hold::PackageExportHold;
mod package_map_walk;
#[path = "retention/pending_releases.rs"]
mod pending_releases;
#[path = "snapshots/pending_artifacts.rs"]
mod pending_snapshot_artifacts;
#[path = "snapshots/pending_quota.rs"]
mod pending_snapshot_quota;
#[path = "validator/prepared_proposal.rs"]
mod prepared_proposal;
mod read_ahead;
mod retention;
#[path = "retention/continuation.rs"]
mod retention_continuation;
#[path = "retention/maintenance.rs"]
mod retention_maintenance;
#[path = "retention/recovery_proof.rs"]
mod retention_recovery_proof;
mod schema;
#[path = "validator/signer_safety/mod.rs"]
mod signer_safety;
#[path = "snapshots/artifacts.rs"]
mod snapshot_artifacts;
#[path = "snapshots/bridge_builder.rs"]
mod snapshot_bridge_builder;
#[path = "snapshots/bridge_signer_safety.rs"]
mod snapshot_bridge_signer_safety;
#[path = "snapshots/export/mod.rs"]
mod snapshot_export;
#[path = "snapshots/node_sink/mod.rs"]
mod snapshot_node_sink;
#[path = "snapshots/node_spool.rs"]
mod snapshot_node_spool;
#[path = "snapshots/restore.rs"]
mod snapshot_restore;
mod state_release;
#[cfg(test)]
pub(crate) mod test_support;
mod transaction_location;
mod tsp2_rows;
#[path = "validator/journal/mod.rs"]
mod validator_journal;
#[path = "validator/recovery.rs"]
mod validator_recovery;
#[path = "validator/voted_work.rs"]
mod voted_work;

#[cfg(test)]
#[path = "tests/retention/availability_history_retention.rs"]
mod availability_history_retention_tests;
#[cfg(test)]
#[path = "tests/validator/availability_signer_safety.rs"]
mod availability_signer_safety_tests;
#[cfg(test)]
#[path = "tests/retention/body_pruning.rs"]
mod body_pruning_tests;
#[cfg(test)]
#[path = "tests/snapshots/bootstrap_continuation_model.rs"]
mod bootstrap_continuation_model_tests;
#[cfg(test)]
#[path = "tests/snapshots/bootstrap_recovery.rs"]
mod bootstrap_recovery_tests;
#[cfg(test)]
#[path = "tests/validator/committee_members.rs"]
mod committee_members_tests;
#[cfg(test)]
#[path = "tests/retention/cut_summary_retention.rs"]
mod cut_summary_retention_tests;
#[cfg(test)]
#[path = "tests/state/epoch_snapshot.rs"]
pub(crate) mod epoch_snapshot_tests;
#[cfg(test)]
#[path = "tests/state/finalized_state.rs"]
mod finalized_state_tests;
#[cfg(test)]
#[path = "tests/history/reads.rs"]
mod history_tests;
#[cfg(test)]
#[path = "tests/state/tsp2_rows.rs"]
mod tsp2_rows_tests;

#[cfg(test)]
#[path = "tests/install.rs"]
mod install_tests;
#[cfg(test)]
#[path = "tests/install/live_copy.rs"]
mod live_copy_tests;
#[cfg(test)]
#[path = "tests/state/lock_index.rs"]
mod lock_index_tests;
#[cfg(test)]
#[path = "tests/install/logged_writes.rs"]
mod logged_writes_tests;
#[cfg(test)]
#[path = "tests/state/node_cache.rs"]
mod node_cache_tests;
#[cfg(test)]
#[path = "tests/snapshots/pending_snapshot_artifacts.rs"]
mod pending_snapshot_artifacts_tests;
#[cfg(test)]
mod physical_storage;
#[cfg(test)]
#[path = "tests/validator/prepared_proposal.rs"]
mod prepared_proposal_tests;
#[cfg(test)]
#[path = "tests/retention/retention_conformance.rs"]
mod retention_conformance_tests;
#[cfg(test)]
#[path = "tests/retention/retention_continuation.rs"]
mod retention_continuation_tests;
#[cfg(test)]
#[path = "tests/retention/policy.rs"]
mod retention_tests;
#[cfg(test)]
#[path = "tests/snapshots/snapshot_export.rs"]
mod snapshot_export_tests;
#[cfg(test)]
#[path = "tests/snapshots/snapshot_node_sink.rs"]
mod snapshot_node_sink_tests;
#[cfg(test)]
#[path = "tests/snapshots/snapshot_restore.rs"]
mod snapshot_restore_tests;
#[cfg(test)]
mod state_map_bench;
#[cfg(test)]
#[path = "tests/state/state_node_frames.rs"]
mod state_node_frames_tests;
#[cfg(test)]
#[path = "tests/retention/state_release.rs"]
mod state_release_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
#[path = "tests/install/unsynced_barrier.rs"]
mod unsynced_barrier_tests;
#[cfg(test)]
#[path = "tests/validator/validator_journal.rs"]
mod validator_journal_tests;
#[cfg(test)]
#[path = "tests/validator/validator_signer_safety.rs"]
mod validator_signer_safety_tests;
#[cfg(test)]
#[path = "tests/validator/voted_work.rs"]
mod voted_work_tests;

#[cfg(test)]
use crate::ArchiveVerificationCheckpoint;
use crate::{ArchiveVerificationCheckpointError, IdentityError, StoreIdentity};
use masked_values::{
    LocalMaskedValueError, LocalMaskedValues, LocalValueMaskKey, LocalValueMaskMode,
    LocalValueMaskOwner, masks_column,
};
use node_cache::NodeCache;
pub use node_cache::{DecodedStateCache, StateNodeReads};
use rand_core::{OsRng, RngCore};
use rocksdb::{DB, WriteBatch, WriteOptions};

mod open;
pub use open::*;
mod reads;
#[cfg(any(test, feature = "test-support"))]
use reads::DurabilityTestHook;

/// Durable writes slower than this show up in the debug log.
const SLOW_SYNC_WRITE: std::time::Duration = std::time::Duration::from_millis(100);
use schema::{CF_META, SCHEMA_VERSION};
use std::{
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
};
use tenrai_primitives::Hash384;
use tenrai_traidag::{FinalizedHead, GenesisDescriptor};
use thiserror::Error;

pub use active_snapshot::{ActiveSnapshotReference, SnapshotActivationError};
pub use archive_checkpoint::{ArchiveHistoryStoreError, ArchiveVerificationCheckpointStoreError};
pub use availability_history_retention::{
    AvailabilityHistoryRetirementApply, AvailabilityHistoryRetirementError,
};
pub use availability_proposal_safety::{
    AvailabilityProposalIntent, AvailabilityProposalIntentSlot,
    MAX_AVAILABILITY_PROPOSAL_INTENT_PAYLOAD_BYTES,
};
pub use availability_signer_safety::{
    AvailabilitySignerSafetyStoreError, AvailabilityViewRetention, AvailabilityVoteIntentSlot,
    MAX_AVAILABILITY_SIGNER_SAFETY_PRUNE_RECORDS,
};
pub use body_pruning::{BodyPruningApply, BodyPruningStoreError};
pub use bootstrap_continuation_model::{
    BootstrapContinuationClosure, BootstrapContinuationModel, BootstrapContinuationModelError,
    BootstrapRetainedWork, RETAINED_WORK_CONTINUATION_VERSION,
};
pub use bootstrap_export::{AdmittedBootstrapContinuation, BootstrapContinuationExportError};
pub use bootstrap_install::{BootstrapInstallError, RecoveredSnapshotMarker};
pub use bootstrap_recovery::{
    BootstrapRecoveryError, BootstrapRecoveryStreamError, BootstrapRecoveryStreamParts,
    BootstrapRecoveryStreamVerifier, SnapshotAnchorNodes, VerifiedBootstrapRecovery,
    VerifiedBootstrapRecoveryStream,
};
pub use bootstrap_stake_sources::StakeSourceError;
pub use certified_snapshot_bridge::{
    CERTIFIED_SNAPSHOT_BRIDGE_RECORD_DOMAIN, CertifiedSnapshotBridgeKey,
    CertifiedSnapshotBridgeStoreError, MAX_CERTIFIED_SNAPSHOT_BRIDGE_LIST,
    MAX_CERTIFIED_SNAPSHOT_BRIDGE_PROVENANCE_HOPS, VerifiedStoredSnapshotBridge,
    certified_snapshot_bridge_record_commitment,
};
pub use committee_members::CommitteeMembersStoreError;
pub use crash_point::{CRASH_EXIT_CODE, crash_point};
pub use cut_summary::{
    CUT_SUMMARY_VERSION, CutReward, CutSummaryError, CutSummaryRecord, StakePayout,
    StoredWorkReward,
};
pub use cut_summary_retention::{CutSummaryRetirementApply, CutSummaryRetirementError};
pub use epoch_snapshot::EpochSnapshotStoreError;
pub use epoch_snapshot_resolver::{
    RocksEpochSnapshotResolver, RocksEpochSnapshotResolverError, RocksEvidenceCommitteeResolver,
};
pub use finalized_state::{
    FinalizedAnchorStoreError, FinalizedStakeStateView, FinalizedStateLocator,
    FinalizedStateRecordError, FinalizedStateStoreError, FinalizedStateView,
    FinalizedWorkStateView, StateNodeReader,
};
pub use history::{HistoricalCut, HistoryError};
pub use history_retirement::HistoryRetirementError;
pub use install::{
    ApplicationColumn, ApplicationRecord, CertifiedCutInstallError, CertifiedCutInstallLimits,
    CertifiedCutInstallLimitsError, CertifiedCutInstallOutcome, CertifiedCutRecordLimits,
    CheckedCutInstall, CutAvailabilityParts, GenesisBootstrapError, GenesisStateBootstrapError,
    GenesisStateNodes, GenesisStateNodesError, InstalledNodes, MAX_GENESIS_STATE_BYTES,
    MAX_GENESIS_STATE_NODE_BYTES, MAX_GENESIS_STATE_NODES, PrecheckedAvailability, StateWrite,
    ValidatedCutInstall, ValidatedCutInstallError,
};
pub use local_snapshot_recovery::{LocalSnapshotRecoveryError, VerifiedLocalSnapshotRecovery};
pub use lock_index::{
    LockBalance, LockEvent, LockEventCursor, LockEventKind, LockHistoryRangesPage, LockIndexError,
    LockIndexHead, LockIndexRead, LockIndexUpdate, LockPage, MAX_LOCK_INDEX_PAGE,
};
pub(crate) use pending_snapshot_quota::PendingSnapshotArtifactLimits;
pub use prepared_proposal::{MAX_VALIDATOR_PREPARED_PROPOSALS, PreparedProposalSlot};
pub use retention::{
    RetentionMetadata, RetentionSnapshotActivation, RetentionSnapshotActivationError,
    RetentionStoreError,
};
pub use retention_maintenance::{
    RetentionLimits, RetentionMaintenanceError, RetentionMaintenanceOutcome,
};
pub use signer_safety::{
    ProtectedRoundValueProof, ProtectedRoundValueStoreError, SignerSafetyStoreError,
    ValidatorSignerSafetyStoreError, VoteIntentSlot,
};
pub use snapshot_artifacts::SnapshotArtifactStoreError;
pub use snapshot_bridge_builder::SnapshotBridgeBuildError;
pub use snapshot_bridge_signer_safety::SnapshotBridgeIntentSlot;
pub use snapshot_export::{
    ExportedSnapshotArtifact, SnapshotExportError, SnapshotExportLimits, SnapshotPackageJob,
    SnapshotPackageWriteError,
};
pub use snapshot_node_sink::SNAPSHOT_STATE_NODE_SINK_DIRECTORY;
pub use snapshot_node_sink::{
    RocksSnapshotStateNodeSink, RocksSnapshotStateNodeSinkError, RocksSnapshotStateNodeSinkLimits,
    RocksSnapshotStateNodeSinkLimitsError, RocksSnapshotStateNodeVisitError,
};
pub use snapshot_node_spool::{
    SnapshotNodeSpool, SnapshotNodeSpoolError, SnapshotNodeSpoolVisitError,
};
pub use snapshot_restore::{
    SnapshotRestoreError, SnapshotRestoreLimits, SnapshotRestoreLimitsError,
    SnapshotRestoreStaging, VerifiedSnapshotArtifact,
};
pub use state_release::{DeferredExpiryJob, StateHistoryError, StateHistoryPin};
pub use transaction_location::{
    FinalizedTransactionLocationPage, FinalizedTransactionLocationStoreError,
    FinalizedTransactionPruneOutcome,
};
pub use tsp2_rows::{
    MAX_TSP2_ROWS_PAGE, Tsp2NoteRowRecord, Tsp2NullifierRow, Tsp2RecordRowRecord, Tsp2RowError,
    tsp2_application_records,
};
pub use validator_journal::{
    MAX_VALIDATOR_OUTBOUND_PAYLOAD_BYTES, MAX_VALIDATOR_OUTBOX_BYTES,
    MAX_VALIDATOR_OUTBOX_MESSAGES, MAX_VALIDATOR_OUTBOX_PAGE, ProposalIntentSlot,
    ValidatorJournalError, ValidatorOutboundClass, ValidatorOutboundMessage, ValidatorOutboxEntry,
    validator_certificate_outbound_id, validator_handoff_certificate_outbound_id,
    validator_handoff_vote_outbound_id, validator_proposal_outbound_id, validator_vote_outbound_id,
};
pub use voted_work::VotedWorkError;

const META_SCHEMA: &[u8] = b"schema";
const META_CHAIN_ID: &[u8] = b"chain_id";
const META_GENESIS_HASH: &[u8] = b"genesis_hash";
const META_PARAMS_HASH: &[u8] = b"params_hash";
const META_LOCAL_VALUE_MASK_MODE: &[u8] = b"local_value_mask_mode";
const META_LOCAL_VALUE_MASK_OWNER: &[u8] = b"local_value_mask_owner";
const META_LOCAL_VALUE_MASK_PROOF: &[u8] = b"local_value_mask_proof";
const LOCAL_VALUE_MASK_METADATA_COLUMN: &str = "local_value_mask_metadata";
const LOCAL_VALUE_MASK_PROOF_KEY: &[u8] = b"owner";

// Hold the same store lock through validation and the atomic write.
mod install_lock_capability {
    use super::{FinalizedStateStoreError, TraiDagStore};
    use std::sync::{Arc, MutexGuard, TryLockError};

    pub(crate) struct StoreInstallLockGuard<'store> {
        store: &'store TraiDagStore,
        _guard: MutexGuard<'store, ()>,
    }

    impl<'store> StoreInstallLockGuard<'store> {
        pub(crate) fn guards(&self, target: &TraiDagStore) -> bool {
            Arc::ptr_eq(&self.store.install_lock, &target.install_lock)
        }
    }

    pub(super) fn acquire(store: &TraiDagStore) -> Result<StoreInstallLockGuard<'_>, ()> {
        let guard = store.install_lock.as_ref().lock().map_err(|_| ())?;
        Ok(StoreInstallLockGuard {
            store,
            _guard: guard,
        })
    }

    pub(super) fn try_acquire(
        store: &TraiDagStore,
    ) -> Result<StoreInstallLockGuard<'_>, FinalizedStateStoreError> {
        let guard = store.install_lock.try_lock().map_err(|error| match error {
            TryLockError::WouldBlock => FinalizedStateStoreError::Busy,
            TryLockError::Poisoned(_) => FinalizedStateStoreError::LockPoisoned,
        })?;
        Ok(StoreInstallLockGuard {
            store,
            _guard: guard,
        })
    }
}

pub(crate) use install_lock_capability::StoreInstallLockGuard;

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static DURABILITY_TEST_HOOK: std::cell::RefCell<Option<DurabilityTestHook>> = const {
        std::cell::RefCell::new(None)
    };
}

mod tsp2_nullifier_keys;
pub use tsp2_nullifier_keys::{
    MAX_NULLIFIER_KEYS_PAGE, NullifierKeyIndexError, NullifierKeyMaintenance, NullifierKeyPage,
};

#[cfg(any(test, feature = "test-support"))]
mod private_history_test_support;
