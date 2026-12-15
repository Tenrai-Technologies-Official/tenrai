use super::*;

pub(super) fn read_store_retirement_unchecked(
    data_dir: &Path,
) -> Result<Option<StoreRetirementRecord>, SnapshotSlotError> {
    let path = store_retirement_path(data_dir);
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(SnapshotSlotError::RetirementMalformed);
    }
    let bytes = read_fixed_regular_file::<STORE_RETIREMENT_RECORD_BYTES>(&path)
        .map_err(map_retirement_read_error)?;
    Ok(Some(StoreRetirementRecord::decode(&bytes)?))
}

pub(super) fn read_store_retirement(
    data_dir: &Path,
    genesis: GenesisDescriptor,
) -> Result<Option<StoreRetirementRecord>, SnapshotSlotError> {
    let retirement = read_store_retirement_unchecked(data_dir)?;
    if let Some(retirement) = retirement {
        retirement.validate_against(genesis)?;
    }
    Ok(retirement)
}

pub(super) fn write_store_retirement(
    data_dir: &Path,
    genesis: GenesisDescriptor,
    retirement: StoreRetirementRecord,
) -> Result<(), SnapshotSlotError> {
    retirement.validate_against(genesis)?;
    if let Some(previous) = read_store_retirement(data_dir, genesis)? {
        previous.permits_update_to(retirement)?;
        if previous == retirement {
            return Ok(());
        }
    }

    remove_stale_store_retirement_temporary(data_dir)?;
    let temporary = store_retirement_temporary_path(data_dir);
    let bytes = retirement.encode();
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    drop(file);

    let destination = store_retirement_path(data_dir);
    match fs::symlink_metadata(&destination) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            return Err(SnapshotSlotError::RetirementMalformed);
        }
        Ok(_) => replace_file_atomically(&temporary, &destination)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            install_file_atomically(&temporary, &destination)?
        }
        Err(error) => return Err(error.into()),
    }
    sync_directory(data_dir)
}

fn clear_store_retirement(
    data_dir: &Path,
    genesis: GenesisDescriptor,
) -> Result<(), SnapshotSlotError> {
    let Some(_) = read_store_retirement(data_dir, genesis)? else {
        return Ok(());
    };
    match fs::remove_file(store_retirement_path(data_dir)) {
        Ok(()) => sync_directory(data_dir),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn remove_stale_store_retirement_temporary(data_dir: &Path) -> Result<(), SnapshotSlotError> {
    let temporary = store_retirement_temporary_path(data_dir);
    match fs::symlink_metadata(&temporary) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            Err(SnapshotSlotError::RetirementMalformed)
        }
        Ok(_) => {
            fs::remove_file(&temporary)?;
            sync_directory(data_dir)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

pub(super) fn discard_prepared_store_retirement(
    data_dir: &Path,
    genesis: GenesisDescriptor,
    slot_id: [u8; SLOT_ID_BYTES],
) -> Result<(), SnapshotSlotError> {
    let Some(record) = read_store_retirement(data_dir, genesis)? else {
        return Ok(());
    };
    if record.phase != StoreRetirementPhase::Prepared || record.successor.id() != slot_id {
        return Err(SnapshotSlotError::RetirementInProgress);
    }
    clear_store_retirement(data_dir, genesis)
}

fn retirement_predecessor(
    data_dir: &Path,
    genesis: GenesisDescriptor,
    successor: RecoveredSlot,
) -> Result<Option<StoreRetirementPredecessor>, SnapshotSlotError> {
    if let Some(active) = read_active_slot(data_dir)? {
        if active.genesis_id != genesis.genesis_id() {
            return Err(SnapshotSlotError::SelectorGenesis);
        }
        require_directory(&slots_root(data_dir))?;
        require_directory(&active.database_path(data_dir))?;
        return Ok(
            (active != successor).then_some(StoreRetirementPredecessor::Recovered(active.id()))
        );
    }

    let main_store = data_dir.join(super::super::bootstrap::CHAIN_DATABASE_DIRECTORY);
    match fs::symlink_metadata(&main_store) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            Err(SnapshotSlotError::ResetTargetType)
        }
        Ok(_) => Ok(Some(StoreRetirementPredecessor::Main)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

pub(in crate::chain) fn preserve_replacement_journal(
    data_dir: &Path,
    successor: RecoveredSlot,
    chain: &crate::chain::bootstrap::ChainStore,
) -> Result<(), SnapshotSlotError> {
    let genesis = chain.genesis();
    let Some(path) = replacement_journal_path(data_dir, genesis, successor)? else {
        return Ok(());
    };
    let mask_key = crate::p2p::persistence_mask::load_or_create_persistence_mask_key(data_dir)?;
    chain
        .store()
        .transfer_validator_recovery_state(&path, mask_key.copy_bytes(), genesis, chain.rules())
        .map_err(journal_error)?;
    Ok(())
}

fn journal_error(error: tenrai_traidag_storage::StoreError) -> SnapshotSlotError {
    match error {
        tenrai_traidag_storage::StoreError::ValidatorRecoveryHead => {
            SnapshotSlotError::ValidatorJournalPreservationRequired
        }
        tenrai_traidag_storage::StoreError::ValidatorRecoveryHalted => {
            SnapshotSlotError::ValidatorJournalHalted
        }
        other => SnapshotSlotError::ValidatorJournalInspection(other),
    }
}

pub(in crate::chain) fn replacement_journal_head(
    data_dir: &Path,
    genesis: GenesisDescriptor,
    successor: RecoveredSlot,
) -> Result<Option<tenrai_traidag::DecodedFinalizedHeadRecord>, SnapshotSlotError> {
    replacement_journal_path(data_dir, genesis, successor)?
        .map(|path| TraiDagStore::validator_recovery_head(&path, genesis).map_err(journal_error))
        .transpose()
}

fn replacement_journal_path(
    data_dir: &Path,
    genesis: GenesisDescriptor,
    successor: RecoveredSlot,
) -> Result<Option<PathBuf>, SnapshotSlotError> {
    let path = match read_store_retirement(data_dir, genesis)? {
        Some(record) if record.successor == successor => {
            if record.phase == StoreRetirementPhase::Active {
                if read_active_slot(data_dir)? != Some(successor) {
                    return Err(SnapshotSlotError::RetirementTargetMismatch);
                }
                return Ok(None);
            }
            recovery_predecessor_path(data_dir, record.predecessor, record.phase)?
        }
        _ => match retirement_predecessor(data_dir, genesis, successor)? {
            Some(predecessor) => {
                recovery_predecessor_path(data_dir, predecessor, StoreRetirementPhase::Prepared)?
            }
            None => None,
        },
    };
    let Some(path) = path else {
        return Ok(None);
    };
    TraiDagStore::holds_validator_recovery_state(&path)
        .map(|holds| holds.then_some(path))
        .map_err(SnapshotSlotError::ValidatorJournalInspection)
}

fn require_no_validator_state(
    data_dir: &Path,
    predecessor: StoreRetirementPredecessor,
    phase: StoreRetirementPhase,
) -> Result<(), SnapshotSlotError> {
    let Some(path) = recovery_predecessor_path(data_dir, predecessor, phase)? else {
        return Ok(());
    };
    if TraiDagStore::holds_validator_recovery_state(&path)
        .map_err(SnapshotSlotError::ValidatorJournalInspection)?
    {
        return Err(SnapshotSlotError::ValidatorJournalPreservationRequired);
    }
    Ok(())
}

fn recovery_predecessor_path(
    data_dir: &Path,
    predecessor: StoreRetirementPredecessor,
    phase: StoreRetirementPhase,
) -> Result<Option<PathBuf>, SnapshotSlotError> {
    let path = match predecessor {
        StoreRetirementPredecessor::Main => {
            data_dir.join(super::super::bootstrap::CHAIN_DATABASE_DIRECTORY)
        }
        StoreRetirementPredecessor::Recovered(id) => {
            require_directory(&slots_root(data_dir))?;
            RecoveredSlot::database_path_for_id(data_dir, id)
        }
    };
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => Ok(Some(path)),
        Ok(_) => Err(SnapshotSlotError::ResetTargetType),
        Err(error)
            if error.kind() == io::ErrorKind::NotFound && phase == StoreRetirementPhase::Active =>
        {
            Ok(None)
        }
        Err(error) => Err(error.into()),
    }
}

pub(in crate::chain) fn active_snapshot_has_validator_state(
    data_dir: &Path,
) -> Result<bool, SnapshotSlotError> {
    let Some(slot) = read_active_slot(data_dir)? else {
        return Ok(false);
    };
    require_directory(&slots_root(data_dir))?;
    let path = slot.database_path(data_dir);
    require_directory(&path)?;
    TraiDagStore::holds_validator_recovery_state(&path)
        .map_err(SnapshotSlotError::ValidatorJournalInspection)
}

/// Record the active store before publishing a verified successor.
///
/// A prepared record cannot delete anything. It only survives a selector switch that completes
/// after the process has already lost its in-memory predecessor.
pub(in crate::chain) fn prepare_store_retirement(
    data_dir: &Path,
    genesis: GenesisDescriptor,
    rules: RuleSchedule,
    successor: RecoveredSlot,
) -> Result<(), SnapshotSlotError> {
    reject_preserved_recovery_activation(
        data_dir,
        genesis,
        read_recovery_journal(data_dir, genesis, rules)?,
        Some(successor),
    )?;
    // The caller has already verified and opened the successor store.
    if successor.genesis_id != genesis.genesis_id() {
        return Err(SnapshotSlotError::SelectorGenesis);
    }
    if let Some(existing) = read_store_retirement(data_dir, genesis)? {
        return (existing.successor == successor)
            .then_some(())
            .ok_or(SnapshotSlotError::RetirementInProgress);
    }
    let Some(predecessor) = retirement_predecessor(data_dir, genesis, successor)? else {
        return Ok(());
    };
    write_store_retirement(
        data_dir,
        genesis,
        StoreRetirementRecord::prepared(predecessor, successor),
    )
}

/// Authorizes cleanup once the successor is selected and its journal checked by the caller.
pub(in crate::chain) fn activate_store_retirement(
    data_dir: &Path,
    genesis: GenesisDescriptor,
    rules: RuleSchedule,
    successor: RecoveredSlot,
) -> Result<(), SnapshotSlotError> {
    reject_preserved_recovery_activation(
        data_dir,
        genesis,
        read_recovery_journal(data_dir, genesis, rules)?,
        Some(successor),
    )?;
    let Some(record) = read_store_retirement(data_dir, genesis)? else {
        return Ok(());
    };
    if record.successor != successor {
        return match record.phase {
            StoreRetirementPhase::Prepared => Ok(()),
            StoreRetirementPhase::LegacyActive | StoreRetirementPhase::Active => {
                Err(SnapshotSlotError::RetirementTargetMismatch)
            }
        };
    }
    let selected =
        read_active_slot(data_dir)?.ok_or(SnapshotSlotError::RetirementTargetMismatch)?;
    if selected != successor {
        return Err(SnapshotSlotError::RetirementTargetMismatch);
    }
    require_directory(&slots_root(data_dir))?;
    require_directory(&successor.database_path(data_dir))?;
    if record.phase != StoreRetirementPhase::Active {
        write_store_retirement(data_dir, genesis, record.activate())?;
    }
    Ok(())
}

/// Removes a predecessor only after the selected successor has been reopened and verified.
///
/// Ordinary deletion failures are retained for a later retry and never revoke the active store.
pub(in crate::chain) fn finish_store_retirement(
    data_dir: &Path,
    genesis: GenesisDescriptor,
    rules: RuleSchedule,
    successor: RecoveredSlot,
) -> Result<StoreRetirementStatus, SnapshotSlotError> {
    reject_preserved_recovery_activation(
        data_dir,
        genesis,
        read_recovery_journal(data_dir, genesis, rules)?,
        Some(successor),
    )?;
    let Some(record) = read_store_retirement(data_dir, genesis)? else {
        return Ok(StoreRetirementStatus::None);
    };
    if record.successor != successor {
        return match record.phase {
            StoreRetirementPhase::Prepared => Ok(StoreRetirementStatus::None),
            StoreRetirementPhase::LegacyActive | StoreRetirementPhase::Active => {
                Err(SnapshotSlotError::RetirementTargetMismatch)
            }
        };
    }
    if record.phase != StoreRetirementPhase::Active {
        return Err(SnapshotSlotError::ValidatorJournalPreservationRequired);
    }
    if read_active_slot(data_dir)? != Some(successor) {
        return Err(SnapshotSlotError::RetirementTargetMismatch);
    }
    require_directory(&slots_root(data_dir))?;
    require_directory(&successor.database_path(data_dir))?;
    // A previous directory sync may have failed after publishing the marker.
    sync_directory(data_dir)?;

    let delete = match record.predecessor {
        StoreRetirementPredecessor::Main => remove_optional_owned_directory(
            &data_dir.join(super::super::bootstrap::CHAIN_DATABASE_DIRECTORY),
        )
        .map(|_| ()),
        StoreRetirementPredecessor::Recovered(id) => remove_unselected_staged_slot(data_dir, id),
    };
    match delete {
        Ok(()) => match clear_store_retirement(data_dir, genesis) {
            Ok(()) => Ok(StoreRetirementStatus::Retired),
            Err(SnapshotSlotError::Io(_)) => Ok(StoreRetirementStatus::Deferred),
            Err(error) => Err(error),
        },
        Err(SnapshotSlotError::Io(_)) => Ok(StoreRetirementStatus::Deferred),
        Err(error) => Err(error),
    }
}

pub(super) fn require_absent_bootstrap_target(path: &Path) -> Result<(), SnapshotSlotError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Err(SnapshotSlotError::BootstrapTargetNotFresh),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// Deletes database state owned by this node without touching peer or identity data.
///
/// A reset marker is installed before deletion. If a deletion fails, the marker remains and
/// normal opens fail closed until this operation is retried successfully.
pub(in crate::chain) fn reset_database_layout(
    data_dir: &Path,
) -> Result<Vec<PathBuf>, SnapshotSlotError> {
    let lock = acquire_data_directory_lock(data_dir)?;
    reset_locked(lock.key.as_path())
}

/// The reset a fresh node's snapshot start falls back to. Under the same lock as the reset, it
/// leaves a data directory alone in which a journal, a selected slot, a store retirement or a
/// store appeared; a reset that broke off goes on. Returns what it removed, if it reset.
pub(in crate::chain) fn reset_fresh_database_layout(
    data_dir: &Path,
) -> Result<Option<Vec<PathBuf>>, SnapshotSlotError> {
    let lock = acquire_data_directory_lock(data_dir)?;
    let data_dir = lock.key.as_path();
    if !present(&reset_marker_path(data_dir))? {
        match require_fresh_bootstrap_target(data_dir) {
            Ok(()) => {}
            Err(SnapshotSlotError::BootstrapTargetNotFresh) => return Ok(None),
            Err(error) => return Err(error),
        }
    }
    reset_locked(data_dir).map(Some)
}

fn present(path: &Path) -> Result<bool, SnapshotSlotError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn reset_locked(data_dir: &Path) -> Result<Vec<PathBuf>, SnapshotSlotError> {
    begin_or_resume_reset(data_dir)?;

    let [
        walked_bridges,
        main_store,
        packages,
        selector,
        recovery,
        recovery_temporary,
        retirement,
        retirement_temporary,
        slots,
        history,
        history_check,
        history_check_temporary,
        package_return,
        package_return_temporary,
    ] = database_reset_target_paths(data_dir);

    // Validate the whole layout before deleting any data.
    // On a malformed or linked target, leave the retirement marker for the operator.
    validate_optional_regular_file(&walked_bridges)?;
    validate_optional_regular_file(&selector)?;
    validate_optional_regular_file(&recovery)?;
    validate_optional_regular_file(&recovery_temporary)?;
    validate_optional_regular_file(&retirement)?;
    validate_optional_regular_file(&retirement_temporary)?;
    validate_optional_regular_file(&history_check)?;
    validate_optional_regular_file(&history_check_temporary)?;
    validate_optional_regular_file(&package_return)?;
    validate_optional_regular_file(&package_return_temporary)?;
    validate_optional_database_directory(&main_store)?;
    validate_optional_database_directory(&packages)?;
    validate_optional_database_directory(&history)?;
    validate_optional_slots_directory(&slots)?;

    let mut deleted = Vec::new();
    remove_optional_regular_file(&walked_bridges, &mut deleted)?;
    remove_optional_regular_file(&selector, &mut deleted)?;
    remove_optional_regular_file(&recovery, &mut deleted)?;
    remove_optional_regular_file(&recovery_temporary, &mut deleted)?;
    remove_optional_regular_file(&retirement, &mut deleted)?;
    remove_optional_regular_file(&retirement_temporary, &mut deleted)?;
    remove_optional_regular_file(&history_check, &mut deleted)?;
    remove_optional_regular_file(&history_check_temporary, &mut deleted)?;
    remove_optional_regular_file(&package_return, &mut deleted)?;
    remove_optional_regular_file(&package_return_temporary, &mut deleted)?;
    remove_optional_slots_directory(&slots, &mut deleted)?;
    remove_optional_directory_tree(&history, &mut deleted)?;
    remove_optional_directory_tree(&packages, &mut deleted)?;
    remove_optional_directory_tree(&main_store, &mut deleted)?;

    clear_reset_marker(data_dir)?;
    Ok(deleted)
}

/// Returns the database paths a database reset may remove, without including the lock or reset
/// marker files.
pub(in crate::chain) fn database_reset_targets(data_dir: &Path) -> Vec<PathBuf> {
    Vec::from(database_reset_target_paths(data_dir))
}

fn database_reset_target_paths(data_dir: &Path) -> [PathBuf; 14] {
    let [package_return, package_return_temporary] = package_return_paths(data_dir);
    [
        crate::p2p::bootstrap_client::walked_bridges_path(data_dir),
        data_dir.join(super::super::bootstrap::CHAIN_DATABASE_DIRECTORY),
        data_dir.join(super::super::bootstrap::SNAPSHOT_PACKAGE_DIRECTORY),
        active_slot_path(data_dir),
        recovery_journal::path(data_dir),
        recovery_journal::temporary_path(data_dir),
        store_retirement_path(data_dir),
        store_retirement_temporary_path(data_dir),
        slots_root(data_dir),
        super::super::bootstrap::history_store_root(data_dir),
        super::super::history_journal::path(data_dir),
        super::super::history_journal::temporary_path(data_dir),
        package_return,
        package_return_temporary,
    ]
}

/// Moves a checked history store to the plain store path and retires the snapshot slot it
/// replaces. Every step may run again after a crash: the snapshot slot stays selected until the
/// checked store is in place, and the slot is removed only once nothing selects it.
pub(in crate::chain) fn activate_history_store(
    data_dir: &Path,
    genesis: GenesisDescriptor,
    rules: RuleSchedule,
    anchor_head_record: [u8; FINALIZED_HEAD_RECORD_BYTES],
    history: &Path,
) -> Result<(), SnapshotSlotError> {
    require_no_reset_in_progress(data_dir)?;
    if read_recovery_journal(data_dir, genesis, rules)?.is_some() {
        return Err(SnapshotSlotError::RecoveryInProgress);
    }
    if read_store_retirement_unchecked(data_dir)?.is_some() {
        return Err(SnapshotSlotError::RetirementInProgress);
    }
    let selected = read_active_slot(data_dir)?;
    if let Some(slot) = selected
        && (slot.genesis_id != genesis.genesis_id()
            || slot.recovery_head_record() != anchor_head_record)
    {
        return Err(SnapshotSlotError::HistoryActivation);
    }
    if active_snapshot_has_validator_state(data_dir)? {
        return Err(SnapshotSlotError::ValidatorJournalPreservationRequired);
    }
    if selected.is_none() && exists(&slots_root(data_dir))? {
        // A restart may have happened after the selector was removed.
        for entry in fs::read_dir(slots_root(data_dir))? {
            let entry = entry?;
            let id = slot_of_directory_entry(&entry.file_name())
                .ok_or(SnapshotSlotError::SlotContents)?;
            require_no_validator_state(
                data_dir,
                StoreRetirementPredecessor::Recovered(id),
                StoreRetirementPhase::Active,
            )?;
        }
    }
    let main_store = data_dir.join(super::super::bootstrap::CHAIN_DATABASE_DIRECTORY);
    match (exists(history)?, exists(&main_store)?) {
        (true, false) => {
            validate_directory_tree(history)?;
            fs::rename(history, &main_store)?;
            sync_parent_directory(history)?;
            sync_parent_directory(&main_store)?;
        }
        (false, true) => {}
        _ => return Err(SnapshotSlotError::HistoryActivation),
    }
    if selected.is_some() {
        fs::remove_file(active_slot_path(data_dir))?;
        sync_directory(data_dir)?;
    }
    reclaim_inactive_slots(data_dir)
}

pub(super) fn exists(path: &Path) -> Result<bool, SnapshotSlotError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            Err(SnapshotSlotError::ResetTargetType)
        }
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

pub(super) fn slots_root(data_dir: &Path) -> PathBuf {
    data_dir.join(SLOT_DIRECTORY)
}

pub(super) fn active_slot_path(data_dir: &Path) -> PathBuf {
    data_dir.join(ACTIVE_SLOT_FILE)
}

pub(super) fn store_retirement_path(data_dir: &Path) -> PathBuf {
    data_dir.join(STORE_RETIREMENT_FILE)
}

pub(super) fn store_retirement_temporary_path(data_dir: &Path) -> PathBuf {
    data_dir.join(STORE_RETIREMENT_TEMPORARY_FILE)
}

pub(super) fn reset_marker_path(data_dir: &Path) -> PathBuf {
    data_dir.join(RESET_MARKER_FILE)
}

pub(super) fn reset_marker_temporary_path(data_dir: &Path) -> PathBuf {
    data_dir.join(RESET_MARKER_TEMPORARY_FILE)
}

pub(super) fn slot_directory_name(id: [u8; SLOT_ID_BYTES]) -> String {
    format!("snapshot-{}", hex::encode(id))
}

pub(super) fn temporary_slot_path(
    data_dir: &Path,
    id: [u8; SLOT_ID_BYTES],
) -> Result<PathBuf, SnapshotSlotError> {
    for _ in 0..MAX_SLOT_ID_ATTEMPTS {
        let mut suffix = [0_u8; SLOT_ID_BYTES];
        OsRng
            .try_fill_bytes(&mut suffix)
            .map_err(|_| SnapshotSlotError::Randomness)?;
        let path = data_dir.join(format!(
            ".{ACTIVE_SLOT_FILE}.{}-{}.tmp",
            hex::encode(id),
            hex::encode(suffix)
        ));
        match fs::symlink_metadata(&path) {
            Ok(_) => continue,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(path),
            Err(error) => return Err(error.into()),
        }
    }
    Err(SnapshotSlotError::SlotNameExhausted)
}

pub(super) fn write_selector(
    path: &Path,
    bytes: &[u8; SLOT_RECORD_BYTES],
) -> Result<(), SnapshotSlotError> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

pub(super) fn read_selector(path: &Path) -> Result<[u8; SLOT_RECORD_BYTES], SnapshotSlotError> {
    read_fixed_regular_file(path).map_err(map_selector_read_error)
}

pub(super) fn read_active_slot(
    data_dir: &Path,
) -> Result<Option<RecoveredSlot>, SnapshotSlotError> {
    let path = active_slot_path(data_dir);
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(SnapshotSlotError::SelectorMalformed);
    }
    Ok(Some(RecoveredSlot::decode(&read_selector(&path)?)?))
}

pub(super) fn active_slot_id(
    data_dir: &Path,
) -> Result<Option<[u8; SLOT_ID_BYTES]>, SnapshotSlotError> {
    Ok(read_active_slot(data_dir)?.map(RecoveredSlot::id))
}

/// What a restore that broke off before any journal named its slot left behind: as much as a
/// whole state, which no later step can use.
pub(in crate::chain) fn reclaim_unnamed_slots(data_dir: &Path) -> Result<(), SnapshotSlotError> {
    if recovery_journal::read(data_dir)
        .map_err(map_recovery_journal_error)?
        .is_some()
        || read_store_retirement_unchecked(data_dir)?.is_some()
    {
        return Ok(());
    }
    reclaim_inactive_slots(data_dir)
}

pub(super) fn reclaim_inactive_slots(data_dir: &Path) -> Result<(), SnapshotSlotError> {
    return_moved_package(data_dir)?;
    let noted = read_package_return(data_dir)?;
    let root = slots_root(data_dir);
    let metadata = match fs::symlink_metadata(&root) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(SnapshotSlotError::SlotType);
    }
    let active = active_slot_id(data_dir)?;
    let recovery = recovery_journal::read(data_dir)
        .map_err(map_recovery_journal_error)?
        .map(RecoveryJournal::slot_id);
    if let Some(id) = active {
        require_directory(&RecoveredSlot::database_path_for_id(data_dir, id))?;
    }
    for entry in fs::read_dir(&root)? {
        let entry = entry?;
        let id =
            slot_of_directory_entry(&entry.file_name()).ok_or(SnapshotSlotError::SlotContents)?;
        if Some(id) != active && Some(id) != recovery && Some(id) != noted {
            remove_directory_tree(&entry.path())?;
        }
    }
    sync_directory(&root)
}
