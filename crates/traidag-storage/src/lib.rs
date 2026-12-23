#![forbid(unsafe_code)]

// Cut checks use `usize` for sizes and counts.
// A 32-bit target could truncate them and disagree on the chain.
#[cfg(not(target_pointer_width = "64"))]
compile_error!("a Tenrai node needs a 64-bit target");

mod archive_checkpoint;
mod availability_record;
mod body_pruning;
mod bootstrap_package;
mod certified_record;
mod commit_budget;
mod compact_work;
mod private_funding;
pub use private_funding::{PrivateFundingFacts, PrivateFundingSource};
mod cut_execution_record;
mod cut_registration_record;
mod epoch_snapshot;
mod finalized_transaction;
mod identity;
mod measurement;
pub use measurement::{measurement, measurement_text};
mod progress;
pub use progress::{BACKGROUND_PROGRESS_EVERY, JobProgress, PROGRESS_EVERY, amount_in, size_text};
mod retention;
mod retention_checkpoint;
mod rocks;
mod work_record;

pub use archive_checkpoint::{
    ARCHIVE_VERIFICATION_CHECKPOINT_BYTES, ARCHIVE_VERIFICATION_CHECKPOINT_VERSION,
    ArchiveVerificationCheckpoint, ArchiveVerificationCheckpointError,
};
pub use availability_record::{
    AVAILABLE_WORK_RECORD_PREFIX_BYTES, AVAILABLE_WORK_RECORD_VERSION, AvailableWorkRecord,
    AvailableWorkRecordError, CUT_AVAILABILITY_RECORD_ID_BYTES,
    CUT_AVAILABILITY_RECORD_PREFIX_BYTES, CUT_AVAILABILITY_RECORD_VERSION, CutAvailabilityRecord,
    CutAvailabilityRecordError, CutAvailabilityRecordLimits, MAX_CUT_AVAILABILITY_RECORD_IDS,
};
pub use body_pruning::{
    BodyPruningCursor, BodyPruningError, BodyPruningLimits, BodyPruningLimitsError,
    BodyPruningPlan, FinalizedCutExecution, FinalizedCutExecutionError,
    MAX_BODY_PRUNING_CUTS_PER_BATCH, MAX_BODY_PRUNING_WORK_IDS_PER_BATCH, WorkBodyKey,
    plan_body_pruning,
};
pub use bootstrap_package::{
    BOOTSTRAP_PACKAGE_CHECKED_FILE, BOOTSTRAP_PACKAGE_CONTINUATION_FILE,
    BOOTSTRAP_PACKAGE_FORMAT_FILE, BOOTSTRAP_PACKAGE_FORMAT_VERSION,
    BOOTSTRAP_PACKAGE_MANIFEST_FILE, BOOTSTRAP_PACKAGE_READY_FILE,
    BOOTSTRAP_PACKAGE_SEGMENTS_DIRECTORY, BootstrapBundlePackage, BootstrapBundlePackageArtifacts,
    BootstrapBundlePackageError, BootstrapBundlePackageLimits, BootstrapBundlePackageLimitsError,
    BootstrapBundlePackageMetadata, BootstrapBundlePackageSegmentVisitError,
    BootstrapBundlePackageSinkVerificationError, BootstrapBundlePackageStaging,
    BootstrapBundlePackageStagingError, BootstrapBundlePackageStagingOpen,
    BootstrapBundlePackageVerificationError, BootstrapBundlePackageWriter,
    BootstrapMetadataAdmissionError, BootstrapMetadataReservation, ContinuationBlob,
    ContinuationDownload, LocalMaskedBootstrapBundlePackage,
    LocalMaskedBootstrapBundlePackageError, LocalMaskedBootstrapBundlePackageSinkVerificationError,
    LocalMaskedBootstrapBundlePackageStaging, LocalMaskedBootstrapBundlePackageStagingError,
    LocalMaskedBootstrapBundlePackageStagingOpen,
};
pub use certified_record::{
    RAW_CERTIFIED_CUT_RECORD_MIN_BYTES, RAW_CERTIFIED_CUT_RECORD_PREFIX_BYTES,
    RawCertifiedCutRecord, RawCertifiedCutRecordError,
};
pub use commit_budget::{
    CommitBudget, CommitBudgetError, CommitBudgetLimits, CommitBudgetLimitsError,
    CommitBudgetUsage, CommitClass, CommitFootprint,
};
pub use compact_work::{CompactNativeSpend, CompactTransaction, CompactWork, CompactWorkError};
pub use cut_execution_record::{
    CUT_EXECUTION_RECORD_DOMAIN, CUT_EXECUTION_RECORD_PREFIX_BYTES, CUT_EXECUTION_RECORD_VERSION,
    CUT_EXECUTION_RECORD_WORK_ID_BYTES, CutExecutionRecord, CutExecutionRecordError,
    MAX_CUT_EXECUTION_WORK_IDS,
};
pub use cut_registration_record::{
    CUT_REGISTRATION_RECORD_ENTRY_BYTES, CUT_REGISTRATION_RECORD_PREFIX_BYTES,
    CUT_REGISTRATION_RECORD_VERSION, CutRegistrationRecord, CutRegistrationRecordError,
    MAX_CUT_REGISTRATION_ENTRIES,
};
pub use epoch_snapshot::{
    EPOCH_SNAPSHOT_ANCHOR_FINALIZED_BYTES, EPOCH_SNAPSHOT_ANCHOR_GENESIS_BYTES,
    EPOCH_SNAPSHOT_ANCHOR_VERSION, EpochSnapshotAnchor, EpochSnapshotAnchorError,
    EpochSnapshotAnchorOrigin, FinalizedEpochSnapshotSource,
};
pub use finalized_transaction::{
    FINALIZED_TRANSACTION_LOCATION_BYTES, FINALIZED_TRANSACTION_LOCATION_INDEX_BYTES,
    FINALIZED_TRANSACTION_LOCATION_INDEX_DOMAIN, FINALIZED_TRANSACTION_LOCATION_VERSION,
    FinalizedTransactionLocation, FinalizedTransactionOutcome, FinalizedTransactionRecord,
    FinalizedTransactionRecordError,
};
pub use identity::{IdentityError, StoreIdentity};
pub use retention::{PruningPolicy, PruningPolicyError, RetentionMode};
pub use retention_checkpoint::{
    RETENTION_CHECKPOINT_BYTES, RETENTION_CHECKPOINT_DOMAIN, RETENTION_CHECKPOINT_VERSION,
    RetentionCheckpoint, RetentionCheckpointError, RetentionDataKind, RetentionFloors,
    SnapshotAnchor,
};
#[cfg(any(test, feature = "test-support"))]
pub use rocks::StateNodeLayout;
pub use rocks::{
    ActiveSnapshotReference, AdmittedBootstrapContinuation, ApplicationColumn, ApplicationRecord,
    ArchiveHistoryStoreError, ArchiveVerificationCheckpointStoreError,
    AvailabilityHistoryRetirementApply, AvailabilityHistoryRetirementError,
    AvailabilityProposalIntent, AvailabilityProposalIntentSlot, AvailabilitySignerSafetyStoreError,
    AvailabilityViewRetention, AvailabilityVoteIntentSlot, BodyPruningApply, BodyPruningStoreError,
    BootstrapContinuationClosure, BootstrapContinuationExportError, BootstrapContinuationModel,
    BootstrapContinuationModelError, BootstrapInstallError, BootstrapRecoveryError,
    BootstrapRecoveryStreamError, BootstrapRecoveryStreamParts, BootstrapRecoveryStreamVerifier,
    BootstrapRetainedWork, CERTIFIED_SNAPSHOT_BRIDGE_RECORD_DOMAIN, CRASH_EXIT_CODE,
    CUT_SUMMARY_VERSION, CertifiedCutInstallError, CertifiedCutInstallLimits,
    CertifiedCutInstallLimitsError, CertifiedCutInstallOutcome, CertifiedCutRecordLimits,
    CertifiedSnapshotBridgeKey, CertifiedSnapshotBridgeStoreError, CheckedCutInstall, ColumnMemory,
    CommitteeMembersStoreError, CompactHistoryError, CutAvailabilityParts, CutReading, CutReward,
    CutSpenders, CutSummaryError, CutSummaryRecord, CutSummaryRetirementApply,
    CutSummaryRetirementError, DecodedStateCache, DeferredExpiryJob, EpochSnapshotStoreError,
    ExportedSnapshotArtifact, FinalizedAnchorStoreError, FinalizedStakeStateView,
    FinalizedStateLocator, FinalizedStateRecordError, FinalizedStateStoreError, FinalizedStateView,
    FinalizedTransactionLocationPage, FinalizedTransactionLocationStoreError,
    FinalizedTransactionPruneOutcome, FinalizedWorkStateView, GenesisBootstrapError,
    GenesisStateBootstrapError, GenesisStateNodes, GenesisStateNodesError, HeldStateNodes,
    HistoricalCut, HistoryError, InstalledNodes, LocalSnapshotRecoveryError, LockBalance,
    LockEvent, LockEventCursor, LockEventKind, LockHistoryRangesPage, LockIndexError,
    LockIndexHead, LockIndexRead, LockIndexUpdate, LockPage,
    MAX_AVAILABILITY_PROPOSAL_INTENT_PAYLOAD_BYTES, MAX_AVAILABILITY_SIGNER_SAFETY_PRUNE_RECORDS,
    MAX_CERTIFIED_SNAPSHOT_BRIDGE_LIST, MAX_CERTIFIED_SNAPSHOT_BRIDGE_PROVENANCE_HOPS,
    MAX_GENESIS_STATE_BYTES, MAX_GENESIS_STATE_NODE_BYTES, MAX_GENESIS_STATE_NODES,
    MAX_LOCK_INDEX_PAGE, MAX_TSP2_ROWS_PAGE, MAX_VALIDATOR_OUTBOUND_PAYLOAD_BYTES,
    MAX_VALIDATOR_OUTBOX_BYTES, MAX_VALIDATOR_OUTBOX_MESSAGES, MAX_VALIDATOR_OUTBOX_PAGE,
    MAX_VALIDATOR_PREPARED_PROPOSALS, MeasuredCut, MeasuredCutSteps, MeasuredExpiry, MeasuredStep,
    NewestRoots, PackageExportHold, PathMeasurementError, PrecheckedAvailability,
    PreparedProposalSlot, ProposalIntentSlot, ProtectedRoundValueProof,
    ProtectedRoundValueStoreError, RETAINED_WORK_CONTINUATION_VERSION, RecoveredSnapshotMarker,
    RetentionLimits, RetentionMaintenanceError, RetentionMaintenanceOutcome, RetentionMetadata,
    RetentionSnapshotActivation, RetentionSnapshotActivationError, RetentionStoreError,
    RocksEpochSnapshotResolver, RocksEpochSnapshotResolverError, RocksEvidenceCommitteeResolver,
    RocksSnapshotStateNodeSink, RocksSnapshotStateNodeSinkError, RocksSnapshotStateNodeSinkLimits,
    RocksSnapshotStateNodeSinkLimitsError, RocksSnapshotStateNodeVisitError,
    SNAPSHOT_STATE_NODE_SINK_DIRECTORY, SavedShallow, ShallowPreload, SignerSafetyStoreError,
    SnapshotActivationError, SnapshotAnchorNodes, SnapshotArtifactStoreError,
    SnapshotBridgeBuildError, SnapshotBridgeIntentSlot, SnapshotExportError, SnapshotExportLimits,
    SnapshotPackageJob, SnapshotPackageWriteError, SnapshotRestoreError, SnapshotRestoreLimits,
    SnapshotRestoreLimitsError, SnapshotRestoreStaging, StakePayout, StakeSourceError,
    StateHistoryError, StateHistoryPin, StateNodeReader, StateNodeReads, StateReleaseMemory,
    StateWrite, StorageMemory, StoreCaches, StoreCachesError, StoreError, StoredWorkReward,
    TraiDagStore, Tsp2NoteRowRecord, Tsp2NullifierRow, Tsp2RecordRowRecord, Tsp2RowError,
    ValidatedCutInstall, ValidatedCutInstallError, ValidatorJournalError, ValidatorOutboundClass,
    ValidatorOutboundMessage, ValidatorOutboxEntry, ValidatorSignerSafetyStoreError,
    VerifiedBootstrapRecovery, VerifiedBootstrapRecoveryStream, VerifiedLocalSnapshotRecovery,
    VerifiedSnapshotArtifact, VerifiedStoredSnapshotBridge, VoteIntentSlot, VotedWorkError,
    certified_snapshot_bridge_record_commitment, configure_store_caches, crash_point,
    export_checkpoint_store_name, tsp2_application_records, validator_certificate_outbound_id,
    validator_handoff_certificate_outbound_id, validator_handoff_vote_outbound_id,
    validator_proposal_outbound_id, validator_vote_outbound_id,
};
pub use rocks::{BackgroundIo, BackgroundIoError, BackgroundWrites, configure_background_io};
#[cfg(feature = "measurement")]
pub use rocks::{StepCost, StepProbe};

pub use work_record::{RETAINED_HEADER_BYTES, RetainedWork, RetainedWorkError};

#[cfg(test)]
#[path = "tests/body_pruning.rs"]
mod body_pruning_tests;
#[cfg(test)]
#[path = "tests/bootstrap_package.rs"]
mod bootstrap_package_tests;

pub use rocks::{
    MAX_NULLIFIER_KEYS_PAGE, NullifierKeyIndexError, NullifierKeyMaintenance, NullifierKeyPage,
};

pub use rocks::{PrivateFundingHistoryError, private_funding_application_records};
