use super::{ChainStore, ChainStoreError, ChainStoreSession, keep_state_history, storage_status};
use crate::StorageConfig;
use crate::chain::history_journal::{self, HistoryCheckPhase, HistoryJournal};
use crate::chain::snapshot_slot::{self, ActiveStoreTarget, SLOT_ID_BYTES};
use crate::p2p::persistence_mask::load_or_create_persistence_mask_key;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64},
};
use tenrai_primitives::params::node::HISTORY_ACTIVATION_GAP_CUTS;
use tenrai_traidag::{FinalizedHead, GenesisState};
use tenrai_traidag_storage::{FinalizedStateLocator, GenesisStateNodes, TraiDagStore};

pub(crate) const HISTORY_STORE_DIRECTORY: &str = "traidag.history";

pub(crate) fn history_store_root(data_dir: &Path) -> PathBuf {
    data_dir.join(HISTORY_STORE_DIRECTORY)
}

pub(crate) fn history_store_path(data_dir: &Path, id: [u8; SLOT_ID_BYTES]) -> PathBuf {
    history_store_root(data_dir).join(format!("history-{}", hex::encode(id)))
}

impl ChainStore {
    /// The snapshot head this store started from, if it started from one.
    pub(crate) const fn recovery_snapshot_anchor(&self) -> Option<FinalizedHead> {
        self.recovery_snapshot_anchor
    }

    /// Opens or creates the store a history check replays from genesis. It shares this store's
    /// directory lease and is never the active store while this one runs.
    pub(crate) fn open_history_store(
        &self,
        data_dir: &Path,
        genesis: &GenesisState,
        id: [u8; SLOT_ID_BYTES],
    ) -> Result<ChainStore, ChainStoreError> {
        if genesis.descriptor() != self.genesis {
            return Err(ChainStoreError::HistoryStoreGenesis);
        }
        let root = history_store_root(data_dir);
        fs::create_dir_all(&root)
            .map_err(|error| ChainStoreError::DataDirectory(error.to_string()))?;
        let mask = load_or_create_persistence_mask_key(data_dir)
            .map_err(|source| ChainStoreError::PersistenceMask { source })?;
        let path = history_store_path(data_dir, id);
        let nodes = GenesisStateNodes::new(genesis.nodes().to_vec())?;
        let store = TraiDagStore::open_with_genesis_state_masked(
            &path,
            self.rules,
            genesis.bundle(),
            &nodes,
            mask.copy_bytes(),
        )?;
        // Replay from genesis to verify history independently of the snapshot.
        if store.recovered_snapshot_marker()?.is_some() {
            return Err(ChainStoreError::HistoryStoreRecovered);
        }
        let storage_config = StorageConfig::default();
        let storage_status =
            storage_status(&store, self.rules, self.genesis, storage_config, None)?;
        // Keep the replay store under the node's retention policy.
        keep_state_history(&store, self.rules, self.genesis, self.storage_config)?;
        let history_serving_anchor_floor = Arc::new(AtomicU64::new(
            store.history_serving_anchor_floor(self.genesis)?,
        ));
        // Apply state retirement during replay as part of each install.
        let chain = ChainStore {
            _deferred_expiry: None,
            rules: self.rules,
            genesis: self.genesis,
            genesis_state: self.genesis_state,
            store,
            database_path: path,
            storage_config,
            storage_status,
            recovery_snapshot_anchor: None,
            history_serving_anchor_floor,
            trusted_checkpoint: self.trusted_checkpoint,
            checkpoint_reached: Arc::new(AtomicBool::new(false)),
            _data_directory_lock: Arc::clone(&self._data_directory_lock),
        };
        chain.verify_trusted_checkpoint()?;
        Ok(chain)
    }

    /// The finalized head this store recorded at `height`, if it holds that height.
    pub(crate) fn recorded_head_at(
        &self,
        height: u64,
    ) -> Result<Option<FinalizedHead>, ChainStoreError> {
        if height > self.finalized_head()?.height() {
            return Ok(None);
        }
        let Some(locator) = self
            .store
            .finalized_locator_at(self.genesis, self.rules, height)?
        else {
            return Ok(None);
        };
        Ok(Some(
            self.store
                .finalized_state_at(self.genesis, self.rules, locator)?
                .head(),
        ))
    }
}

/// Removes a history store that will not be activated.
pub(crate) fn discard_history_store(
    data_dir: &Path,
    journal: HistoryJournal,
) -> Result<(), ChainStoreError> {
    let path = history_store_path(data_dir, journal.slot_id());
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            return Err(ChainStoreError::HistoryStoreLayout);
        }
        Ok(_) => fs::remove_dir_all(&path)
            .map_err(|error| ChainStoreError::DataDirectory(error.to_string()))?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(ChainStoreError::DataDirectory(error.to_string())),
    }
    history_journal::clear(data_dir)?;
    Ok(())
}

impl ChainStoreSession {
    /// Makes a history store the active store once its replay reached the snapshot anchor with
    /// exactly the anchor's head and it is close to the live head. The snapshot store stays
    /// active in every other case.
    pub(crate) fn activate_checked_history(
        &mut self,
        storage_config: StorageConfig,
    ) -> Result<bool, ChainStoreError> {
        let (genesis, rules) = (self.genesis.descriptor(), self.rules);
        let Some(journal) = history_journal::validate(&self.data_dir, genesis, rules)? else {
            return Ok(false);
        };
        match journal.phase() {
            HistoryCheckPhase::Replaying | HistoryCheckPhase::Failed => return Ok(false),
            HistoryCheckPhase::Verified => {
                if snapshot_slot::active_snapshot_has_validator_state(&self.data_dir)?
                    || !self.history_store_is_ready(journal, storage_config)?
                {
                    return Ok(false);
                }
                history_journal::write(&self.data_dir, journal.activating()?)?;
            }
            HistoryCheckPhase::Activating => {}
        }
        snapshot_slot::activate_history_store(
            &self.data_dir,
            genesis,
            rules,
            journal.anchor_head_record(),
            &history_store_path(&self.data_dir, journal.slot_id()),
        )?;
        let root = history_store_root(&self.data_dir);
        if fs::read_dir(&root).is_ok_and(|mut entries| entries.next().is_none()) {
            fs::remove_dir(&root)
                .map_err(|error| ChainStoreError::DataDirectory(error.to_string()))?;
        }
        history_journal::clear(&self.data_dir)?;
        Ok(true)
    }

    /// Checks again what the journal says before it is acted on: the live store is still the
    /// snapshot of this check, the history store recorded exactly the anchor's head, and its head
    /// is at most a few cuts behind the live one.
    fn history_store_is_ready(
        &self,
        journal: HistoryJournal,
        storage_config: StorageConfig,
    ) -> Result<bool, ChainStoreError> {
        let (genesis, rules) = (self.genesis.descriptor(), self.rules);
        let ActiveStoreTarget::Recovered(slot) =
            snapshot_slot::resolve_active_store(&self.data_dir, genesis, rules)?
        else {
            return Ok(false);
        };
        if slot.recovery_head_record() != journal.anchor_head_record()
            || !history_store_path(&self.data_dir, journal.slot_id()).is_dir()
        {
            return Ok(false);
        }
        let live = ChainStore::open_from_genesis_at_path(
            &self.data_dir,
            ActiveStoreTarget::Recovered(slot),
            rules,
            self.genesis.clone(),
            storage_config,
            self.persistence_mask_key.copy_bytes(),
            self.store_lock()?,
        )?;
        let live_head = live.finalized_head()?;
        let history = live.open_history_store(&self.data_dir, &self.genesis, journal.slot_id())?;
        drop(live);
        let anchor = journal.anchor()?;
        let recorded = history.recorded_head_at(anchor.height())?;
        let head = history.finalized_head()?;
        let locator = FinalizedStateLocator::new(head.height(), head.cut_id(), head.state_root());
        let resolved = history
            .store()
            .finalized_state_at(genesis, rules, locator)
            .is_ok();
        drop(history);
        Ok(resolved
            && recorded.is_some_and(|recorded| recorded.encode() == journal.anchor_head_record())
            && head.height().saturating_add(HISTORY_ACTIVATION_GAP_CUTS) >= live_head.height())
    }
}
