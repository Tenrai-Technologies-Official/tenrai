use super::*;

impl RecoveredSlotReservation {
    pub(in crate::chain) fn reserve(data_dir: &Path) -> Result<Self, SnapshotSlotError> {
        require_no_reset_in_progress(data_dir)?;
        if recovery_journal::read(data_dir)
            .map_err(map_recovery_journal_error)?
            .is_some()
        {
            return Err(SnapshotSlotError::RecoveryInProgress);
        }
        if read_store_retirement_unchecked(data_dir)?.is_some() {
            return Err(SnapshotSlotError::RetirementInProgress);
        }
        reclaim_inactive_slots(data_dir)?;
        Ok(Self {
            data_dir: data_dir.to_path_buf(),
            id: RecoveredSlot::fresh_id(data_dir)?,
            cleanup_armed: true,
        })
    }

    pub(super) fn resume(data_dir: &Path, slot: RecoveredSlot) -> Result<Self, SnapshotSlotError> {
        require_directory(&slots_root(data_dir))?;
        require_directory(&slot.database_path(data_dir))?;
        Ok(Self {
            data_dir: data_dir.to_path_buf(),
            id: slot.id,
            // Journal-owned slots survive restart cleanup.
            cleanup_armed: false,
        })
    }

    pub(in crate::chain) fn id(&self) -> [u8; SLOT_ID_BYTES] {
        self.id
    }

    pub(in crate::chain) fn database_path(&self) -> PathBuf {
        RecoveredSlot::database_path_for_id(&self.data_dir, self.id)
    }

    /// Prepares this reservation for selector publication. On Unix, the new slot and its parent
    /// directories are synchronized before the selector changes. Once this method reaches the
    /// atomic selector replacement, the slot is retained even if replacement reports an error:
    /// replacement may already have become visible.
    pub(in crate::chain) fn activate(
        &mut self,
        slot: RecoveredSlot,
    ) -> Result<(), SnapshotSlotError> {
        if slot.id != self.id {
            return Err(SnapshotSlotError::SlotUnavailable);
        }
        require_no_reset_in_progress(&self.data_dir)?;
        require_directory(&slots_root(&self.data_dir))?;
        require_directory(&slot.database_path(&self.data_dir))?;
        sync_recovered_slot_before_publish(&self.data_dir, slot)?;

        let path = active_slot_path(&self.data_dir);
        let temporary = temporary_slot_path(&self.data_dir, slot.id)?;
        write_selector(&temporary, &slot.encode())?;
        match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
                return Err(SnapshotSlotError::SelectorMalformed);
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }

        // The selector may already have changed when activation reports an error.
        // Keep the slot in that case so a partially completed activation
        // cannot point at a missing database.
        self.cleanup_armed = false;
        match fs::symlink_metadata(&path) {
            Ok(_) => replace_file_atomically(&temporary, &path)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                install_file_atomically(&temporary, &path)?
            }
            Err(error) => return Err(error.into()),
        }
        Ok(())
    }

    /// Removes the reserved slot only while it cannot have been selected. A checked download that
    /// moved into it goes back first; if it cannot, the slot stays.
    pub(in crate::chain) fn cleanup(&mut self) -> Result<(), SnapshotSlotError> {
        if !self.cleanup_armed {
            return Ok(());
        }
        return_moved_package(&self.data_dir)?;
        if read_package_return(&self.data_dir)? == Some(self.id) {
            // Its download folder is taken: the slot keeps the package, and the note keeps the slot.
            self.cleanup_armed = false;
            return Ok(());
        }
        remove_reserved_slot(&self.data_dir, self.id)?;
        self.cleanup_armed = false;
        Ok(())
    }

    /// Leaves this slot for a durable recovery journal to resume.
    pub(in crate::chain) fn retain_for_recovery(&mut self) {
        self.cleanup_armed = false;
    }
}

impl Drop for RecoveredSlotReservation {
    fn drop(&mut self) {
        let _ = self.cleanup();
    }
}

impl ResumedSnapshotRecovery {
    pub(in crate::chain) fn into_parts(
        self,
    ) -> (RecoveryJournal, RecoveredSlotReservation, RecoveredSlot) {
        (self.journal, self.reservation, self.slot)
    }
}

pub(in crate::chain) fn acquire_data_directory_lock(
    data_dir: &Path,
) -> Result<Arc<DataDirectoryLock>, SnapshotSlotError> {
    let key = fs::canonicalize(data_dir)?;
    let mut held = held_data_directories()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if held.contains(&key) {
        return Err(SnapshotSlotError::DataDirectoryBusy);
    }
    let path = key.join(DATA_DIRECTORY_LOCK);
    match lock_exclusive_file(&path) {
        Ok(file) => {
            held.insert(key.clone());
            Ok(Arc::new(DataDirectoryLock { _file: file, key }))
        }
        Err(error) if is_lock_contention(&error) => Err(SnapshotSlotError::DataDirectoryBusy),
        Err(error) => Err(error.into()),
    }
}

impl Drop for DataDirectoryLock {
    fn drop(&mut self) {
        let mut held = held_data_directories()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        held.remove(&self.key);
    }
}

fn held_data_directories() -> &'static Mutex<BTreeSet<PathBuf>> {
    static HELD: OnceLock<Mutex<BTreeSet<PathBuf>>> = OnceLock::new();
    HELD.get_or_init(|| Mutex::new(BTreeSet::new()))
}

pub(in crate::chain) fn resolve_active_store(
    data_dir: &Path,
    genesis: GenesisDescriptor,
    rules: RuleSchedule,
) -> Result<ActiveStoreTarget, SnapshotSlotError> {
    require_no_reset_in_progress(data_dir)?;
    let _ = read_store_retirement(data_dir, genesis)?;
    let journal =
        recovery_journal::validate(data_dir, genesis, rules).map_err(map_recovery_journal_error)?;
    if let Some(journal) = journal.filter(|journal| journal.preserves_active_store()) {
        return resolve_preserved_active_store(data_dir, genesis, journal);
    }
    let path = active_slot_path(data_dir);
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return journal
                .is_none()
                .then_some(ActiveStoreTarget::Main)
                .ok_or(SnapshotSlotError::RecoveryInProgress);
        }
        Err(error) => return Err(error.into()),
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(SnapshotSlotError::SelectorMalformed);
    }
    let slot = RecoveredSlot::decode(&read_selector(&path)?)?;
    if slot.genesis_id != genesis.genesis_id() {
        return Err(SnapshotSlotError::SelectorGenesis);
    }
    require_directory(&slots_root(data_dir))?;
    require_directory(&slot.database_path(data_dir))?;
    let target = ActiveStoreTarget::Recovered(slot);
    match journal {
        None => Ok(target),
        Some(journal)
            if journal.phase() == recovery_journal::RecoveryPhase::Activating
                && journal.slot_id() == slot.id()
                && journal.anchor_head_record() == slot.recovery_head_record()
                && journal.manifest_commitment() == slot.manifest_commitment() =>
        {
            Ok(target)
        }
        Some(_) => Err(SnapshotSlotError::RecoveryInProgress),
    }
}

fn resolve_preserved_active_store(
    data_dir: &Path,
    genesis: GenesisDescriptor,
    journal: RecoveryJournal,
) -> Result<ActiveStoreTarget, SnapshotSlotError> {
    if journal.preserved_activation_authorized()
        && journal.phase() != recovery_journal::RecoveryPhase::Activating
    {
        return Err(SnapshotSlotError::RecoveryInProgress);
    }
    let Some(slot) = read_active_slot(data_dir)? else {
        return if journal.phase() == recovery_journal::RecoveryPhase::Activating {
            Err(SnapshotSlotError::RecoveryInProgress)
        } else {
            Ok(ActiveStoreTarget::Main)
        };
    };
    if slot.genesis_id != genesis.genesis_id() {
        return Err(SnapshotSlotError::SelectorGenesis);
    }
    require_directory(&slots_root(data_dir))?;
    require_directory(&slot.database_path(data_dir))?;

    if slot.id() != journal.slot_id() {
        return if journal.phase() == recovery_journal::RecoveryPhase::Activating {
            Err(SnapshotSlotError::RecoveryInProgress)
        } else {
            Ok(ActiveStoreTarget::Recovered(slot))
        };
    }
    if authorized_preserved_successor(journal, slot) {
        Ok(ActiveStoreTarget::Recovered(slot))
    } else {
        Err(SnapshotSlotError::PreservedRecoveryActivationBlocked)
    }
}

/// Rejects peer bootstrap when this directory already owns a chain database.
pub(in crate::chain) fn require_fresh_bootstrap_target(
    data_dir: &Path,
) -> Result<(), SnapshotSlotError> {
    require_no_reset_in_progress(data_dir)?;
    require_absent_bootstrap_target(&active_slot_path(data_dir))?;
    require_absent_bootstrap_target(&recovery_journal::path(data_dir))?;
    require_absent_bootstrap_target(&recovery_journal::temporary_path(data_dir))?;
    require_absent_bootstrap_target(&store_retirement_path(data_dir))?;
    require_absent_bootstrap_target(&store_retirement_temporary_path(data_dir))?;
    require_absent_bootstrap_target(
        &data_dir.join(super::super::bootstrap::CHAIN_DATABASE_DIRECTORY),
    )
}

/// Checks that an explicit recovery can reserve an inactive snapshot slot.
pub(in crate::chain) fn require_peer_snapshot_recovery_target(
    data_dir: &Path,
    genesis: GenesisDescriptor,
    rules: RuleSchedule,
) -> Result<(), SnapshotSlotError> {
    require_no_reset_in_progress(data_dir)?;
    require_absent_bootstrap_target(&active_slot_path(data_dir))?;
    require_absent_bootstrap_target(&recovery_journal::temporary_path(data_dir)).map_err(
        |error| match error {
            SnapshotSlotError::BootstrapTargetNotFresh => SnapshotSlotError::RecoveryInProgress,
            error => error,
        },
    )?;
    require_absent_bootstrap_target(&store_retirement_path(data_dir)).map_err(
        |error| match error {
            SnapshotSlotError::BootstrapTargetNotFresh => SnapshotSlotError::RetirementInProgress,
            error => error,
        },
    )?;
    require_absent_bootstrap_target(&store_retirement_temporary_path(data_dir)).map_err(
        |error| match error {
            SnapshotSlotError::BootstrapTargetNotFresh => SnapshotSlotError::RetirementInProgress,
            error => error,
        },
    )?;
    if read_recovery_journal(data_dir, genesis, rules)?.is_some() {
        return Err(SnapshotSlotError::RecoveryInProgress);
    }
    Ok(())
}

/// Checks that automatic recovery can replace an already-open chain without removing it first.
pub(in crate::chain) fn require_preserved_recovery_target(
    data_dir: &Path,
    genesis: GenesisDescriptor,
    rules: RuleSchedule,
) -> Result<(), SnapshotSlotError> {
    require_no_reset_in_progress(data_dir)?;
    require_absent_bootstrap_target(&recovery_journal::temporary_path(data_dir)).map_err(
        |error| match error {
            SnapshotSlotError::BootstrapTargetNotFresh => SnapshotSlotError::RecoveryInProgress,
            error => error,
        },
    )?;
    require_absent_bootstrap_target(&store_retirement_path(data_dir)).map_err(
        |error| match error {
            SnapshotSlotError::BootstrapTargetNotFresh => SnapshotSlotError::RetirementInProgress,
            error => error,
        },
    )?;
    require_absent_bootstrap_target(&store_retirement_temporary_path(data_dir)).map_err(
        |error| match error {
            SnapshotSlotError::BootstrapTargetNotFresh => SnapshotSlotError::RetirementInProgress,
            error => error,
        },
    )?;
    if read_recovery_journal(data_dir, genesis, rules)?.is_some() {
        return Err(SnapshotSlotError::RecoveryInProgress);
    }

    match read_active_slot(data_dir)? {
        Some(slot) => {
            if slot.genesis_id != genesis.genesis_id() {
                return Err(SnapshotSlotError::SelectorGenesis);
            }
            require_directory(&slots_root(data_dir))?;
            require_directory(&slot.database_path(data_dir))
        }
        None => match require_directory(
            &data_dir.join(super::super::bootstrap::CHAIN_DATABASE_DIRECTORY),
        ) {
            Ok(()) => Ok(()),
            Err(SnapshotSlotError::SlotUnavailable) => {
                Err(SnapshotSlotError::BootstrapTargetNotFresh)
            }
            Err(error) => Err(error),
        },
    }
}

pub(in crate::chain) fn write_recovery_journal(
    data_dir: &Path,
    genesis: GenesisDescriptor,
    rules: RuleSchedule,
    journal: RecoveryJournal,
) -> Result<(), SnapshotSlotError> {
    journal
        .validate_against(genesis, rules)
        .map_err(map_recovery_journal_error)?;
    recovery_journal::write(data_dir, journal).map_err(map_recovery_journal_error)
}

pub(in crate::chain) fn new_recovery_journal(
    slot_id: [u8; SLOT_ID_BYTES],
    genesis: GenesisDescriptor,
    rules: RuleSchedule,
    anchor_head_record: [u8; FINALIZED_HEAD_RECORD_BYTES],
    manifest_commitment: Hash384,
) -> Result<RecoveryJournal, SnapshotSlotError> {
    RecoveryJournal::restoring(
        slot_id,
        genesis,
        rules,
        anchor_head_record,
        manifest_commitment,
    )
    .map_err(map_recovery_journal_error)
}

pub(in crate::chain) fn new_preserved_recovery_journal(
    slot_id: [u8; SLOT_ID_BYTES],
    genesis: GenesisDescriptor,
    rules: RuleSchedule,
    anchor_head_record: [u8; FINALIZED_HEAD_RECORD_BYTES],
    manifest_commitment: Hash384,
) -> Result<RecoveryJournal, SnapshotSlotError> {
    RecoveryJournal::restoring_preserving_active_store(
        slot_id,
        genesis,
        rules,
        anchor_head_record,
        manifest_commitment,
    )
    .map_err(map_recovery_journal_error)
}

pub(in crate::chain) fn read_recovery_journal(
    data_dir: &Path,
    genesis: GenesisDescriptor,
    rules: RuleSchedule,
) -> Result<Option<RecoveryJournal>, SnapshotSlotError> {
    recovery_journal::validate(data_dir, genesis, rules).map_err(map_recovery_journal_error)
}

/// Reopens an unselected journal-owned recovery slot.
pub(in crate::chain) fn resume_staged_recovery(
    data_dir: &Path,
    genesis: GenesisDescriptor,
    rules: RuleSchedule,
) -> Result<Option<ResumedSnapshotRecovery>, SnapshotSlotError> {
    require_no_reset_in_progress(data_dir)?;
    let Some(journal) = read_recovery_journal(data_dir, genesis, rules)? else {
        return Ok(None);
    };
    let slot = RecoveredSlot::from_recovery_journal(journal, genesis, rules)?;
    // A crash can leave the selector switched while the activation journal still exists.
    if let Some(selected) = read_active_slot(data_dir)? {
        if selected.genesis_id != genesis.genesis_id() {
            return Err(SnapshotSlotError::SelectorGenesis);
        }
        if journal.preserves_active_store() && selected.id() != slot.id() {
            require_directory(&slots_root(data_dir))?;
            require_directory(&selected.database_path(data_dir))?;
            return Ok(Some(ResumedSnapshotRecovery {
                journal,
                reservation: RecoveredSlotReservation::resume(data_dir, slot)?,
                slot,
            }));
        }
        if selected != slot {
            return Err(SnapshotSlotError::RecoveryInProgress);
        }
        require_directory(&slots_root(data_dir))?;
        require_directory(&selected.database_path(data_dir))?;
        return (journal.phase() == recovery_journal::RecoveryPhase::Activating)
            .then_some(None)
            .ok_or(SnapshotSlotError::RecoveryInProgress);
    }

    Ok(Some(ResumedSnapshotRecovery {
        journal,
        reservation: RecoveredSlotReservation::resume(data_dir, slot)?,
        slot,
    }))
}

pub(in crate::chain) fn clear_recovery_journal(
    data_dir: &Path,
    genesis: GenesisDescriptor,
    rules: RuleSchedule,
) -> Result<(), SnapshotSlotError> {
    let _ = read_recovery_journal(data_dir, genesis, rules)?;
    recovery_journal::clear(data_dir).map_err(map_recovery_journal_error)
}

/// Discards an unselected automatic recovery without changing the current store.
pub(in crate::chain) fn discard_incomplete_preserved_recovery(
    data_dir: &Path,
    genesis: GenesisDescriptor,
    rules: RuleSchedule,
) -> Result<bool, SnapshotSlotError> {
    require_no_reset_in_progress(data_dir)?;
    let Some(journal) = read_recovery_journal(data_dir, genesis, rules)? else {
        return Ok(false);
    };
    if !journal.preserves_active_store() {
        return Ok(false);
    }
    if journal.preserved_activation_authorized() {
        return Err(SnapshotSlotError::PreservedRecoveryActivationBlocked);
    }
    reject_preserved_recovery_activation(data_dir, genesis, Some(journal), None)?;

    if let Some(selected) = read_active_slot(data_dir)? {
        if selected.genesis_id != genesis.genesis_id() {
            return Err(SnapshotSlotError::SelectorGenesis);
        }
        if selected.id() == journal.slot_id() {
            return Err(SnapshotSlotError::RecoveryInProgress);
        }
        require_directory(&slots_root(data_dir))?;
        require_directory(&selected.database_path(data_dir))?;
    }

    discard_prepared_store_retirement(data_dir, genesis, journal.slot_id())?;
    remove_unselected_staged_slot(data_dir, journal.slot_id())?;
    clear_recovery_journal(data_dir, genesis, rules)?;
    Ok(true)
}

pub(in crate::chain) fn finish_recovery_activation(
    data_dir: &Path,
    genesis: GenesisDescriptor,
    rules: RuleSchedule,
    slot: RecoveredSlot,
    head: FinalizedHead,
) -> Result<(), SnapshotSlotError> {
    let Some(journal) = read_recovery_journal(data_dir, genesis, rules)? else {
        return Ok(());
    };
    reject_preserved_recovery_activation(data_dir, genesis, Some(journal), Some(slot))?;
    if journal.preserves_active_store() {
        if read_active_slot(data_dir)? != Some(slot) {
            return Err(SnapshotSlotError::RecoveryInProgress);
        }
        if journal.slot_id() != slot.id() {
            return Ok(());
        }
    }
    if journal.phase() != recovery_journal::RecoveryPhase::Activating
        || journal.slot_id() != slot.id()
        || journal.genesis_id() != genesis.genesis_id()
        || journal.anchor_head_record() != slot.recovery_head_record()
        || journal.manifest_commitment() != slot.manifest_commitment()
        || journal.target() != Some(recovery_journal::RecoveryTarget::from_head(head))
    {
        return Err(SnapshotSlotError::RecoveryInProgress);
    }
    clear_recovery_journal(data_dir, genesis, rules)
}

pub(in crate::chain) fn reject_preserved_recovery_activation(
    data_dir: &Path,
    genesis: GenesisDescriptor,
    journal: Option<RecoveryJournal>,
    successor: Option<RecoveredSlot>,
) -> Result<(), SnapshotSlotError> {
    let Some(journal) = journal else {
        return Ok(());
    };
    if !journal.preserves_active_store() {
        return Ok(());
    }
    if successor.is_some_and(|slot| authorized_preserved_successor(journal, slot)) {
        return Ok(());
    }
    if journal.phase() == recovery_journal::RecoveryPhase::Activating
        || successor.is_some_and(|slot| slot.id() == journal.slot_id())
    {
        return Err(SnapshotSlotError::PreservedRecoveryActivationBlocked);
    }
    if let Some(selected) = read_active_slot(data_dir)? {
        if selected.genesis_id != genesis.genesis_id() {
            return Err(SnapshotSlotError::SelectorGenesis);
        }
        if selected.id() == journal.slot_id() {
            return Err(SnapshotSlotError::PreservedRecoveryActivationBlocked);
        }
    }
    Ok(())
}

fn authorized_preserved_successor(journal: RecoveryJournal, slot: RecoveredSlot) -> bool {
    journal.preserves_active_store()
        && journal.preserved_activation_authorized()
        && journal.phase() == recovery_journal::RecoveryPhase::Activating
        && journal.slot_id() == slot.id()
        && journal.genesis_id() == slot.genesis_id
        && journal.anchor_head_record() == slot.recovery_head_record()
        && journal.manifest_commitment() == slot.manifest_commitment()
}
