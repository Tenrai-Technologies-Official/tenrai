use super::{
    recovery_journal::{RecoveryJournal, RecoveryPhase, RecoveryTarget},
    snapshot_slot::{self, ActiveStoreTarget, RecoveredSlot},
};
use crate::genesis::manifest::{GenesisManifest, GenesisManifestError};
use crate::p2p::bootstrap_client::{WalkedBridges, WalkedBridgesError};
use crate::p2p::persistence_mask::{PersistenceMaskKey, load_or_create_persistence_mask_key};
use crate::{StorageConfig, StorageConfigError, StorageMode, StorageStatus};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use tenrai_auth::ML_DSA65_PUBLIC_KEY_BYTES;
use tenrai_traidag::patricia::WalkLimits;
use tenrai_traidag::{
    ActiveCommittee, FinalizedHead, GenesisDescriptor, GenesisState, GenesisStateBundleError,
    MainnetAnchorError, MainnetCheckpointError, PosState, PosStateError, ResolvedFinalizedState,
    RuleSchedule, SnapshotSemanticLimits, TrustedFinalizedCheckpoint, ValidatorRecord,
    VerifiedSnapshotAnchor, VerifiedSnapshotAnchorError, require_mainnet_finalized_checkpoint,
    require_mainnet_genesis_anchor,
};
use tenrai_traidag_storage::{
    ArchiveHistoryStoreError, ArchiveVerificationCheckpointStoreError, BootstrapInstallError,
    DeferredExpiryJob, FinalizedStateLocator, FinalizedStateStoreError, GenesisStateBootstrapError,
    GenesisStateNodes, GenesisStateNodesError, HistoryError, LocalMaskedBootstrapBundlePackage,
    LocalMaskedBootstrapBundlePackageError, LocalMaskedBootstrapBundlePackageSinkVerificationError,
    LocalSnapshotRecoveryError, RetentionStoreError, RocksSnapshotStateNodeSink,
    RocksSnapshotStateNodeSinkError, RocksSnapshotStateNodeSinkLimits,
    SNAPSHOT_STATE_NODE_SINK_DIRECTORY, StateHistoryError, TraiDagStore,
    ValidatorSignerSafetyStoreError, VerifiedBootstrapRecovery, VerifiedBootstrapRecoveryStream,
    VerifiedLocalSnapshotRecovery,
};
use thiserror::Error;

mod history_store;

pub use super::snapshot_slot::SnapshotSlotError;
#[cfg(test)]
pub(crate) use history_store::history_store_path;
pub(crate) use history_store::{discard_history_store, history_store_root};

mod open_store;
mod stages;
use stages::*;

pub const CHAIN_DATABASE_DIRECTORY: &str = "traidag.rocks";
/// Where a node keeps its snapshot packages unless told otherwise.
pub(super) const IMPORTED_PACKAGE: &str = "verified-bootstrap";
/// Where a snapshot download is staged until its install takes it into a slot.
pub(crate) const SNAPSHOT_DOWNLOAD_DIRECTORY: &str = ".traidag-bootstrap-resume";
pub(crate) const SNAPSHOT_PACKAGE_DIRECTORY: &str = "snapshots";

#[derive(Clone)]
pub struct ChainStore {
    /// The job that expires old releases between installs, if one runs. First, so that it stops
    /// before the store and its directory lock go.
    _deferred_expiry: Option<Arc<DeferredExpiryJob>>,
    rules: RuleSchedule,
    genesis: GenesisDescriptor,
    genesis_state: ResolvedFinalizedState,
    store: TraiDagStore,
    database_path: PathBuf,
    storage_config: StorageConfig,
    storage_status: StorageStatus,
    recovery_snapshot_anchor: Option<FinalizedHead>,
    history_serving_anchor_floor: Arc<AtomicU64>,
    trusted_checkpoint: Option<TrustedFinalizedCheckpoint>,
    checkpoint_reached: Arc<AtomicBool>,
    _data_directory_lock: Arc<snapshot_slot::DataDirectoryLock>,
}

/// Holds one data-directory lease while a chain store is prepared and opened.
pub(crate) struct ChainStoreSession {
    data_dir: PathBuf,
    rules: RuleSchedule,
    genesis: GenesisState,
    persistence_mask_key: PersistenceMaskKey,
    data_directory_lock: Option<Arc<snapshot_slot::DataDirectoryLock>>,
}

/// A verified snapshot that remains outside the active slot until its certified tail is ready.
pub(crate) struct StagedSnapshotRecovery {
    chain: ChainStore,
    activation: SnapshotRecoveryActivation,
}

/// Owns the inactive slot until its fixed recovery target has been installed.
pub(crate) struct SnapshotRecoveryActivation {
    data_dir: PathBuf,
    genesis: GenesisDescriptor,
    rules: RuleSchedule,
    reservation: snapshot_slot::RecoveredSlotReservation,
    slot: RecoveredSlot,
    journal: RecoveryJournal,
}

/// Whether automatic snapshot recovery may touch this data directory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AutomaticSnapshotRecoveryTarget {
    Fresh,
    Resume,
    Existing,
    ExistingRecoveryPending,
}

#[derive(Debug, Error)]
pub enum ChainStoreError {
    #[error("data directory cannot be created: {0}")]
    DataDirectory(String),
    #[error(transparent)]
    WalkedBridges(#[from] WalkedBridgesError),
    #[error("local persistence mask key cannot be prepared: {source}")]
    PersistenceMask { source: std::io::Error },
    #[error(transparent)]
    Manifest(#[from] GenesisManifestError),
    #[error(transparent)]
    MainnetAnchor(#[from] MainnetAnchorError),
    #[error(transparent)]
    MainnetCheckpoint(#[from] MainnetCheckpointError),
    #[error(transparent)]
    Nodes(#[from] GenesisStateNodesError),
    #[error(transparent)]
    Bootstrap(#[from] GenesisStateBootstrapError),
    #[error(transparent)]
    Bundle(#[from] GenesisStateBundleError),
    #[error(transparent)]
    FinalizedState(#[from] FinalizedStateStoreError),
    #[error(transparent)]
    SnapshotAnchor(#[from] VerifiedSnapshotAnchorError),
    #[error(transparent)]
    History(#[from] HistoryError),
    #[error(transparent)]
    SnapshotRecovery(#[from] BootstrapInstallError),
    #[error(transparent)]
    LocalPeerSnapshotPackage(#[from] LocalMaskedBootstrapBundlePackageError),
    #[error(transparent)]
    LocalPeerSnapshotVerification(
        #[from]
        LocalMaskedBootstrapBundlePackageSinkVerificationError<RocksSnapshotStateNodeSinkError>,
    ),
    #[error(transparent)]
    SnapshotNodeSink(#[from] RocksSnapshotStateNodeSinkError),
    #[error(transparent)]
    LocalSnapshotRecovery(#[from] LocalSnapshotRecoveryError),
    #[error(transparent)]
    Retention(#[from] RetentionStoreError),
    #[error(transparent)]
    StateHistory(#[from] StateHistoryError),
    #[error(transparent)]
    StorageConfig(#[from] StorageConfigError),
    #[error(transparent)]
    SnapshotSlot(#[from] SnapshotSlotError),
    #[error(transparent)]
    SnapshotRoom(#[from] crate::SnapshotRoomError),
    #[error("the recovered chain did not reach its fixed certified recovery target")]
    SnapshotRecoveryTargetMismatch,
    #[error("the chain store session has already opened a database")]
    SessionStoreOpened,
    #[error(
        "a recovered snapshot slot cannot activate a validator before signer safety is rebuilt"
    )]
    ValidatorSafetyRecoveryRequired,
    #[error(
        "validator signer continuity is missing for a registered key; stop the former validator and transfer its complete data directory, including the signer-safety journal, before starting this key"
    )]
    ValidatorSignerContinuityRequired,
    #[error(
        "genesis validator signer preparation is only allowed at finalized height zero, not {height}"
    )]
    ValidatorSignerGenesisPreparationHeight { height: u64 },
    #[error("the local finalized head does not match this chain's genesis head")]
    ValidatorSignerGenesisHeadMismatch,
    #[error("the supplied consensus key is not active in the genesis validator committee")]
    ValidatorSignerGenesisKeyNotActive,
    #[error("the local signer-safety journal is already prepared for this consensus key")]
    ValidatorSignerContinuityAlreadyPrepared,
    #[error(transparent)]
    ValidatorSignerSafety(#[from] ValidatorSignerSafetyStoreError),
    #[error(transparent)]
    Pos(#[from] PosStateError),
    #[error(
        "the trusted mainnet checkpoint at finalized height {height} is absent from local storage"
    )]
    TrustedCheckpointMissing { height: u64 },
    #[error(
        "the local chain has not crossed the trusted mainnet checkpoint at finalized height {height}"
    )]
    TrustedCheckpointNotReached { height: u64 },
    #[error(transparent)]
    ArchiveHistory(#[from] ArchiveHistoryError),
    #[error("the history check journal cannot be used: {0}")]
    HistoryCheck(String),
    #[error("the history check store belongs to another genesis")]
    HistoryStoreGenesis,
    #[error("the history check store was restored from a snapshot, so it cannot check history")]
    HistoryStoreRecovered,
    #[error("the history check store is not a regular directory")]
    HistoryStoreLayout,
}

impl From<super::history_journal::HistoryJournalError> for ChainStoreError {
    fn from(error: super::history_journal::HistoryJournalError) -> Self {
        Self::HistoryCheck(error.to_string())
    }
}

#[derive(Debug, Error)]
pub enum ArchiveHistoryError {
    #[error("archive verification checkpoint cannot be validated: {source}")]
    Checkpoint {
        #[source]
        source: ArchiveVerificationCheckpointStoreError,
    },
    #[error("archive history cannot be verified: {source}")]
    History {
        #[source]
        source: ArchiveHistoryStoreError,
    },
}

fn key_is_safe_to_initialize_from_records(
    public_key: &[u8; ML_DSA65_PUBLIC_KEY_BYTES],
    current_epoch: u64,
    validators: &[ValidatorRecord],
) -> bool {
    for validator in validators {
        if validator.consensus_public_key() == public_key {
            return false;
        }
        if let Some(pending) = validator.pending_consensus_key()
            && pending.public_key() == public_key
            && pending.activate_after_epoch() <= current_epoch
        {
            return false;
        }
    }
    true
}

impl StagedSnapshotRecovery {
    pub(crate) fn into_parts(self) -> (ChainStore, SnapshotRecoveryActivation) {
        (self.chain, self.activation)
    }

    pub(crate) const fn preserves_active_store(&self) -> bool {
        self.activation.preserves_active_store()
    }

    /// The store as it stands before its activation.
    #[cfg(test)]
    pub(crate) fn chain_for_test(&self) -> &ChainStore {
        &self.chain
    }

    pub(crate) fn activate_at_snapshot(self) -> Result<ChainStore, ChainStoreError> {
        let (chain, mut activation) = self.into_parts();
        if activation.journal.phase() == RecoveryPhase::Restoring {
            activation.begin_catch_up(RecoveryTarget::from_head(chain.finalized_head()?))?;
        }
        activation.activate_for_chain(&chain)?;
        Ok(chain)
    }
}

impl SnapshotRecoveryActivation {
    pub(crate) const fn preserves_active_store(&self) -> bool {
        self.journal.preserves_active_store()
    }

    /// Checks whether the durable journal has crossed the activation boundary.
    pub(crate) fn has_authorized_preserved_activation(&self) -> Result<bool, ChainStoreError> {
        Ok(
            snapshot_slot::read_recovery_journal(&self.data_dir, self.genesis, self.rules)?
                .is_some_and(|journal| {
                    journal.preserves_active_store() && journal.preserved_activation_authorized()
                }),
        )
    }

    pub(crate) fn begin_catch_up(&mut self, target: RecoveryTarget) -> Result<(), ChainStoreError> {
        if self.journal.phase() != RecoveryPhase::Restoring {
            return Err(ChainStoreError::SnapshotRecoveryTargetMismatch);
        }
        let journal = self
            .journal
            .catching_up(target)
            .map_err(|_| ChainStoreError::SnapshotRecoveryTargetMismatch)?;
        snapshot_slot::write_recovery_journal(&self.data_dir, self.genesis, self.rules, journal)?;
        self.journal = journal;
        Ok(())
    }

    /// Whether the store reached its target before the restart, so only the switch is left.
    pub(crate) fn has_caught_up(&self) -> bool {
        matches!(
            self.journal.phase(),
            RecoveryPhase::Ready | RecoveryPhase::Activating
        )
    }

    pub(crate) fn target(&self) -> Result<RecoveryTarget, ChainStoreError> {
        self.journal
            .target()
            .ok_or(ChainStoreError::SnapshotRecoveryTargetMismatch)
    }

    pub(crate) fn maximum_tail_span(
        &self,
        target: RecoveryTarget,
        ordinary_span: u64,
    ) -> Result<u64, ChainStoreError> {
        let signer_head =
            snapshot_slot::replacement_journal_head(&self.data_dir, self.genesis, self.slot)?;
        // A journal below the anchor moves onto any certified tail; one at or above it bounds it.
        if let Some(head) = signer_head
            && head.height() >= self.anchor_target()?.height()
        {
            if target != RecoveryTarget::new(head.height(), head.cut_id()) {
                return Err(ChainStoreError::SnapshotRecoveryTargetMismatch);
            }
            return Ok(self.rules.at(head.height()).epoch_rules().cuts_per_epoch());
        }
        Ok(ordinary_span)
    }

    pub(crate) fn anchor_target(&self) -> Result<RecoveryTarget, ChainStoreError> {
        FinalizedHead::decode_record(&self.journal.anchor_head_record())
            .map(|record| RecoveryTarget::new(record.height(), record.cut_id()))
            .map_err(|_| ChainStoreError::SnapshotRecoveryTargetMismatch)
    }

    /// Makes a verified preserved replacement eligible for its selector switch.
    pub(crate) fn authorize_preserved_replacement(
        &mut self,
        chain: &ChainStore,
    ) -> Result<(), ChainStoreError> {
        if !self.journal.preserves_active_store()
            || self.journal.target() != Some(RecoveryTarget::from_head(chain.finalized_head()?))
        {
            return Err(ChainStoreError::SnapshotRecoveryTargetMismatch);
        }
        snapshot_slot::preserve_replacement_journal(&self.data_dir, self.slot, chain)?;
        if self.journal.preserved_activation_authorized() {
            return matches!(
                self.journal.phase(),
                RecoveryPhase::Ready | RecoveryPhase::Activating
            )
            .then_some(())
            .ok_or(ChainStoreError::SnapshotRecoveryTargetMismatch);
        }
        if self.journal.phase() == RecoveryPhase::CatchingUp {
            let journal = self
                .journal
                .ready()
                .map_err(|_| ChainStoreError::SnapshotRecoveryTargetMismatch)?;
            snapshot_slot::write_recovery_journal(
                &self.data_dir,
                self.genesis,
                self.rules,
                journal,
            )?;
            self.journal = journal;
        }
        let journal = self
            .journal
            .authorize_preserved_activation()
            .map_err(|_| ChainStoreError::SnapshotRecoveryTargetMismatch)?;
        snapshot_slot::write_recovery_journal(&self.data_dir, self.genesis, self.rules, journal)?;
        self.journal = journal;
        Ok(())
    }

    pub(crate) fn activate_for_chain(&mut self, chain: &ChainStore) -> Result<(), ChainStoreError> {
        if self.journal.preserves_active_store() && !self.journal.preserved_activation_authorized()
        {
            return Err(SnapshotSlotError::PreservedRecoveryActivationBlocked.into());
        }
        if !matches!(
            self.journal.phase(),
            RecoveryPhase::CatchingUp | RecoveryPhase::Ready | RecoveryPhase::Activating
        ) || self.journal.target() != Some(RecoveryTarget::from_head(chain.finalized_head()?))
        {
            return Err(ChainStoreError::SnapshotRecoveryTargetMismatch);
        }
        snapshot_slot::preserve_replacement_journal(&self.data_dir, self.slot, chain)?;
        let mut journal = self.journal;
        if journal.phase() == RecoveryPhase::CatchingUp {
            journal = journal
                .ready()
                .map_err(|_| ChainStoreError::SnapshotRecoveryTargetMismatch)?;
            snapshot_slot::write_recovery_journal(
                &self.data_dir,
                self.genesis,
                self.rules,
                journal,
            )?;
        }
        if journal.phase() == RecoveryPhase::Ready {
            journal = journal
                .activating()
                .map_err(|_| ChainStoreError::SnapshotRecoveryTargetMismatch)?;
            snapshot_slot::write_recovery_journal(
                &self.data_dir,
                self.genesis,
                self.rules,
                journal,
            )?;
        }
        snapshot_slot::prepare_store_retirement(
            &self.data_dir,
            self.genesis,
            self.rules,
            self.slot,
        )?;
        tenrai_traidag_storage::crash_point("before-activation");
        self.reservation.activate(self.slot)?;
        tenrai_traidag_storage::crash_point("slot-activated");
        snapshot_slot::activate_store_retirement(
            &self.data_dir,
            self.genesis,
            self.rules,
            self.slot,
        )?;
        snapshot_slot::clear_recovery_journal(&self.data_dir, self.genesis, self.rules)?;
        tenrai_traidag_storage::crash_point("journal-cleared");
        let _ = snapshot_slot::finish_store_retirement(
            &self.data_dir,
            self.genesis,
            self.rules,
            self.slot,
        )?;
        self.journal = journal;
        Ok(())
    }

    pub(crate) fn discard_preserved_recovery(self) -> Result<(), ChainStoreError> {
        if !self.journal.preserves_active_store()
            || !snapshot_slot::discard_incomplete_preserved_recovery(
                &self.data_dir,
                self.genesis,
                self.rules,
            )?
        {
            return Err(ChainStoreError::SnapshotRecoveryTargetMismatch);
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "tests/recovery/bootstrap.rs"]
mod tests;
