use super::*;

#[test]
fn preserved_recovery_requires_an_existing_active_store() {
    let data_dir = directory();
    fs::create_dir_all(&data_dir).unwrap();
    let (rules, genesis_state) = crate::chain::engine::tests::manifest().build().unwrap();
    let genesis = genesis_state.descriptor();

    assert!(matches!(
        require_preserved_recovery_target(&data_dir, genesis, rules),
        Err(SnapshotSlotError::BootstrapTargetNotFresh)
    ));

    fs::create_dir(data_dir.join(super::super::super::bootstrap::CHAIN_DATABASE_DIRECTORY))
        .unwrap();
    assert!(require_preserved_recovery_target(&data_dir, genesis, rules).is_ok());
    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn preserved_recovery_keeps_the_main_store_active_before_publication() {
    let data_dir = directory();
    fs::create_dir_all(&data_dir).unwrap();
    let (rules, genesis_state) = crate::chain::engine::tests::manifest().build().unwrap();
    let genesis = genesis_state.descriptor();
    let main_store = data_dir.join(super::super::super::bootstrap::CHAIN_DATABASE_DIRECTORY);
    fs::create_dir_all(&main_store).unwrap();
    fs::write(main_store.join("retained"), b"main_store").unwrap();
    assert!(require_preserved_recovery_target(&data_dir, genesis, rules).is_ok());

    let id = [7; SLOT_ID_BYTES];
    let staged = RecoveredSlot::database_path_for_id(&data_dir, id);
    fs::create_dir_all(&staged).unwrap();
    let journal = new_preserved_recovery_journal(
        id,
        genesis,
        rules,
        recovery_head_record(genesis, 1, 9),
        Hash384([3; 48]),
    )
    .unwrap();
    write_recovery_journal(&data_dir, genesis, rules, journal).unwrap();

    assert_eq!(
        resolve_active_store(&data_dir, genesis, rules).unwrap(),
        ActiveStoreTarget::Main
    );
    assert_eq!(
        fs::read(main_store.join("retained")).unwrap(),
        b"main_store"
    );
    assert!(discard_incomplete_preserved_recovery(&data_dir, genesis, rules).unwrap());
    assert!(!staged.exists());
    assert_eq!(
        fs::read(main_store.join("retained")).unwrap(),
        b"main_store"
    );
    assert!(
        read_recovery_journal(&data_dir, genesis, rules)
            .unwrap()
            .is_none()
    );
    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn discarding_a_preserved_recovery_clears_its_prepared_retirement() {
    let data_dir = directory();
    fs::create_dir_all(&data_dir).unwrap();
    let (rules, genesis_state) = crate::chain::engine::tests::manifest().build().unwrap();
    let genesis = genesis_state.descriptor();
    let main_store = data_dir.join(super::super::super::bootstrap::CHAIN_DATABASE_DIRECTORY);
    fs::create_dir_all(&main_store).unwrap();

    let staged = recovered_slot(genesis, [7; SLOT_ID_BYTES], 3, 9);
    fs::create_dir_all(staged.database_path(&data_dir)).unwrap();
    let journal = new_preserved_recovery_journal(
        staged.id(),
        genesis,
        rules,
        staged.recovery_head_record(),
        staged.manifest_commitment(),
    )
    .unwrap();
    write_recovery_journal(&data_dir, genesis, rules, journal).unwrap();
    write_store_retirement(
        &data_dir,
        genesis,
        StoreRetirementRecord::prepared(StoreRetirementPredecessor::Main, staged),
    )
    .unwrap();

    assert!(discard_incomplete_preserved_recovery(&data_dir, genesis, rules).unwrap());
    assert!(read_store_retirement(&data_dir, genesis).unwrap().is_none());
    assert!(!staged.database_path(&data_dir).exists());
    assert!(main_store.is_dir());
    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn preserved_recovery_keeps_the_selected_store_active_before_publication() {
    let data_dir = directory();
    fs::create_dir_all(&data_dir).unwrap();
    let (rules, genesis_state) = crate::chain::engine::tests::manifest().build().unwrap();
    let genesis = genesis_state.descriptor();
    let old = RecoveredSlot {
        id: [3; SLOT_ID_BYTES],
        genesis_id: genesis.genesis_id(),
        head_record: recovery_head_record(genesis, 2, 6),
        manifest_commitment: Hash384([5; 48]),
    };
    fs::create_dir_all(old.database_path(&data_dir)).unwrap();
    let mut old_reservation = reservation(&data_dir, old.id);
    old_reservation.activate(old).unwrap();
    assert!(require_preserved_recovery_target(&data_dir, genesis, rules).is_ok());

    let id = [7; SLOT_ID_BYTES];
    fs::create_dir_all(RecoveredSlot::database_path_for_id(&data_dir, id)).unwrap();
    let journal = new_preserved_recovery_journal(
        id,
        genesis,
        rules,
        recovery_head_record(genesis, 3, 9),
        Hash384([8; 48]),
    )
    .unwrap();
    write_recovery_journal(&data_dir, genesis, rules, journal).unwrap();

    assert_eq!(
        resolve_active_store(&data_dir, genesis, rules).unwrap(),
        ActiveStoreTarget::Recovered(old)
    );
    let resumed = resume_staged_recovery(&data_dir, genesis, rules)
        .unwrap()
        .unwrap();
    let (resumed_journal, reservation, resumed_slot) = resumed.into_parts();
    assert_eq!(resumed_journal, journal);
    assert_eq!(resumed_slot.id(), id);
    drop(reservation);
    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn preserved_recovery_does_not_block_opening_the_old_selected_slot() {
    let data_dir = directory();
    fs::create_dir_all(&data_dir).unwrap();
    let (rules, genesis_state) = crate::chain::engine::tests::manifest().build().unwrap();
    let genesis = genesis_state.descriptor();
    let old = recovered_slot(genesis, [3; SLOT_ID_BYTES], 2, 6);
    fs::create_dir_all(old.database_path(&data_dir)).unwrap();
    let mut old_reservation = reservation(&data_dir, old.id);
    old_reservation.activate(old).unwrap();

    let staged = recovered_slot(genesis, [7; SLOT_ID_BYTES], 3, 9);
    fs::create_dir_all(staged.database_path(&data_dir)).unwrap();
    let journal = new_preserved_recovery_journal(
        staged.id(),
        genesis,
        rules,
        staged.recovery_head_record(),
        staged.manifest_commitment(),
    )
    .unwrap();
    write_recovery_journal(&data_dir, genesis, rules, journal).unwrap();

    let old_head = FinalizedHead::decode_record(&old.recovery_head_record())
        .unwrap()
        .into_head();
    finish_recovery_activation(&data_dir, genesis, rules, old, old_head).unwrap();
    assert_eq!(
        read_recovery_journal(&data_dir, genesis, rules).unwrap(),
        Some(journal)
    );
    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn authorized_preserved_recovery_reopens_its_selected_successor() {
    let data_dir = directory();
    fs::create_dir_all(&data_dir).unwrap();
    let (rules, genesis_state) = crate::chain::engine::tests::manifest().build().unwrap();
    let genesis = genesis_state.descriptor();
    let main_store = data_dir.join(super::super::super::bootstrap::CHAIN_DATABASE_DIRECTORY);
    fs::create_dir_all(&main_store).unwrap();
    fs::write(main_store.join("retained"), b"main_store").unwrap();
    let anchor = recovery_head_record(genesis, 1, 9);
    let slot = RecoveredSlot {
        id: [7; SLOT_ID_BYTES],
        genesis_id: genesis.genesis_id(),
        head_record: anchor,
        manifest_commitment: Hash384([3; 48]),
    };
    fs::create_dir_all(slot.database_path(&data_dir)).unwrap();
    let journal =
        new_preserved_recovery_journal(slot.id, genesis, rules, anchor, slot.manifest_commitment)
            .unwrap()
            .catching_up(recovery_journal::RecoveryTarget::new(1, Hash384([9; 48])))
            .unwrap()
            .ready()
            .unwrap()
            .authorize_preserved_activation()
            .unwrap()
            .activating()
            .unwrap();
    write_recovery_journal(&data_dir, genesis, rules, journal).unwrap();
    let mut reservation = reservation(&data_dir, slot.id);
    reservation.activate(slot).unwrap();

    assert_eq!(
        resolve_active_store(&data_dir, genesis, rules).unwrap(),
        ActiveStoreTarget::Recovered(slot)
    );
    assert!(matches!(
        discard_incomplete_preserved_recovery(&data_dir, genesis, rules),
        Err(SnapshotSlotError::PreservedRecoveryActivationBlocked)
    ));
    assert!(
        resume_staged_recovery(&data_dir, genesis, rules)
            .unwrap()
            .is_none()
    );
    assert!(main_store.is_dir());
    assert_eq!(
        fs::read(main_store.join("retained")).unwrap(),
        b"main_store"
    );
    assert!(slot.database_path(&data_dir).is_dir());
    assert_eq!(
        read_recovery_journal(&data_dir, genesis, rules).unwrap(),
        Some(journal)
    );
    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn authorized_preserved_recovery_blocks_the_old_store_before_selection() {
    let data_dir = directory();
    fs::create_dir_all(&data_dir).unwrap();
    let (rules, genesis_state) = crate::chain::engine::tests::manifest().build().unwrap();
    let genesis = genesis_state.descriptor();
    let main_store = data_dir.join(super::super::super::bootstrap::CHAIN_DATABASE_DIRECTORY);
    fs::create_dir_all(&main_store).unwrap();
    fs::write(main_store.join("retained"), b"main_store").unwrap();

    let slot = recovered_slot(genesis, [7; SLOT_ID_BYTES], 1, 9);
    fs::create_dir_all(slot.database_path(&data_dir)).unwrap();
    let journal = new_preserved_recovery_journal(
        slot.id(),
        genesis,
        rules,
        slot.recovery_head_record(),
        slot.manifest_commitment(),
    )
    .unwrap()
    .catching_up(recovery_journal::RecoveryTarget::new(1, Hash384([9; 48])))
    .unwrap()
    .ready()
    .unwrap()
    .authorize_preserved_activation()
    .unwrap();
    write_recovery_journal(&data_dir, genesis, rules, journal).unwrap();

    assert!(matches!(
        resolve_active_store(&data_dir, genesis, rules),
        Err(SnapshotSlotError::RecoveryInProgress)
    ));
    assert!(
        resume_staged_recovery(&data_dir, genesis, rules)
            .unwrap()
            .is_some()
    );
    assert!(matches!(
        discard_incomplete_preserved_recovery(&data_dir, genesis, rules),
        Err(SnapshotSlotError::PreservedRecoveryActivationBlocked)
    ));
    assert!(main_store.is_dir());
    assert_eq!(
        fs::read(main_store.join("retained")).unwrap(),
        b"main_store"
    );
    assert!(slot.database_path(&data_dir).is_dir());
    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn authorized_preserved_recovery_retires_the_old_store_only_after_selection() {
    let data_dir = directory();
    fs::create_dir_all(&data_dir).unwrap();
    let (rules, genesis_state) = crate::chain::engine::tests::manifest().build().unwrap();
    let genesis = genesis_state.descriptor();
    let main_store = data_dir.join(super::super::super::bootstrap::CHAIN_DATABASE_DIRECTORY);
    fs::create_dir_all(&main_store).unwrap();
    fs::write(main_store.join("retained"), b"main_store").unwrap();

    let slot = recovered_slot(genesis, [7; SLOT_ID_BYTES], 1, 9);
    fs::create_dir_all(slot.database_path(&data_dir)).unwrap();
    let journal = new_preserved_recovery_journal(
        slot.id(),
        genesis,
        rules,
        slot.recovery_head_record(),
        slot.manifest_commitment(),
    )
    .unwrap()
    .catching_up(recovery_journal::RecoveryTarget::new(1, Hash384([9; 48])))
    .unwrap()
    .ready()
    .unwrap()
    .authorize_preserved_activation()
    .unwrap();
    write_recovery_journal(&data_dir, genesis, rules, journal).unwrap();

    assert!(matches!(
        resolve_active_store(&data_dir, genesis, rules),
        Err(SnapshotSlotError::RecoveryInProgress)
    ));
    assert!(matches!(
        prepare_store_retirement(&data_dir, genesis, rules, slot),
        Err(SnapshotSlotError::PreservedRecoveryActivationBlocked)
    ));
    assert!(main_store.join("retained").is_file());

    let journal = journal.activating().unwrap();
    write_recovery_journal(&data_dir, genesis, rules, journal).unwrap();
    prepare_store_retirement(&data_dir, genesis, rules, slot).unwrap();
    assert!(main_store.join("retained").is_file());

    let mut reservation = reservation(&data_dir, slot.id());
    reservation.activate(slot).unwrap();
    assert_eq!(
        resolve_active_store(&data_dir, genesis, rules).unwrap(),
        ActiveStoreTarget::Recovered(slot)
    );
    activate_store_retirement(&data_dir, genesis, rules, slot).unwrap();
    assert!(main_store.join("retained").is_file());

    let head = FinalizedHead::decode_record(&slot.recovery_head_record())
        .unwrap()
        .into_head();
    finish_recovery_activation(&data_dir, genesis, rules, slot, head).unwrap();
    assert!(
        read_recovery_journal(&data_dir, genesis, rules)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        finish_store_retirement(&data_dir, genesis, rules, slot).unwrap(),
        StoreRetirementStatus::Retired
    );
    assert!(!main_store.exists());
    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn discarding_a_preserved_recovery_keeps_the_old_recovered_store() {
    let data_dir = directory();
    fs::create_dir_all(&data_dir).unwrap();
    let (rules, genesis_state) = crate::chain::engine::tests::manifest().build().unwrap();
    let genesis = genesis_state.descriptor();
    let old = RecoveredSlot {
        id: [3; SLOT_ID_BYTES],
        genesis_id: genesis.genesis_id(),
        head_record: recovery_head_record(genesis, 2, 6),
        manifest_commitment: Hash384([5; 48]),
    };
    fs::create_dir_all(old.database_path(&data_dir)).unwrap();
    fs::write(old.database_path(&data_dir).join("retained"), b"old").unwrap();
    let mut old_reservation = reservation(&data_dir, old.id);
    old_reservation.activate(old).unwrap();

    let id = [7; SLOT_ID_BYTES];
    let staged = RecoveredSlot::database_path_for_id(&data_dir, id);
    fs::create_dir_all(&staged).unwrap();
    let journal = new_preserved_recovery_journal(
        id,
        genesis,
        rules,
        recovery_head_record(genesis, 3, 9),
        Hash384([8; 48]),
    )
    .unwrap();
    write_recovery_journal(&data_dir, genesis, rules, journal).unwrap();

    assert!(discard_incomplete_preserved_recovery(&data_dir, genesis, rules).unwrap());
    assert!(!staged.exists());
    assert_eq!(
        fs::read(old.database_path(&data_dir).join("retained")).unwrap(),
        b"old"
    );
    assert_eq!(
        resolve_active_store(&data_dir, genesis, rules).unwrap(),
        ActiveStoreTarget::Recovered(old)
    );
    assert!(
        read_recovery_journal(&data_dir, genesis, rules)
            .unwrap()
            .is_none()
    );
    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn a_journaled_slot_is_not_reclaimed_or_bootstrapped_over() {
    let data_dir = directory();
    fs::create_dir_all(&data_dir).unwrap();
    let (rules, genesis_state) = crate::chain::engine::tests::manifest().build().unwrap();
    let genesis = genesis_state.descriptor();
    let id = [7; SLOT_ID_BYTES];
    let slot = RecoveredSlot::database_path_for_id(&data_dir, id);
    fs::create_dir_all(&slot).unwrap();
    let journal = new_recovery_journal(
        id,
        genesis,
        rules,
        recovery_head_record(genesis, 1, 9),
        Hash384([3; 48]),
    )
    .unwrap();
    write_recovery_journal(&data_dir, genesis, rules, journal).unwrap();

    assert!(matches!(
        RecoveredSlotReservation::reserve(&data_dir),
        Err(SnapshotSlotError::RecoveryInProgress)
    ));
    assert!(matches!(
        require_peer_snapshot_recovery_target(&data_dir, genesis, rules),
        Err(SnapshotSlotError::RecoveryInProgress)
    ));
    assert!(matches!(
        require_fresh_bootstrap_target(&data_dir),
        Err(SnapshotSlotError::BootstrapTargetNotFresh)
    ));
    assert!(matches!(
        resolve_active_store(&data_dir, genesis, rules),
        Err(SnapshotSlotError::RecoveryInProgress)
    ));
    assert!(slot.is_dir());
    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn a_journaled_slot_resumes_without_drop_cleanup() {
    let data_dir = directory();
    fs::create_dir_all(&data_dir).unwrap();
    let (rules, genesis_state) = crate::chain::engine::tests::manifest().build().unwrap();
    let genesis = genesis_state.descriptor();
    let id = [7; SLOT_ID_BYTES];
    let slot_path = RecoveredSlot::database_path_for_id(&data_dir, id);
    fs::create_dir_all(&slot_path).unwrap();
    let journal = new_recovery_journal(
        id,
        genesis,
        rules,
        recovery_head_record(genesis, 1, 9),
        Hash384([3; 48]),
    )
    .unwrap();
    write_recovery_journal(&data_dir, genesis, rules, journal).unwrap();

    let resumed = resume_staged_recovery(&data_dir, genesis, rules)
        .unwrap()
        .unwrap();
    let (resumed_journal, reservation, slot) = resumed.into_parts();
    assert_eq!(resumed_journal, journal);
    assert_eq!(slot.id(), id);
    assert_eq!(reservation.database_path(), slot_path);
    drop(reservation);

    assert!(slot_path.is_dir());
    assert_eq!(
        read_recovery_journal(&data_dir, genesis, rules).unwrap(),
        Some(journal)
    );
    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn recovery_rejects_a_selected_slot_that_differs_from_its_journal() {
    let data_dir = directory();
    fs::create_dir_all(&data_dir).unwrap();
    let (rules, genesis_state) = crate::chain::engine::tests::manifest().build().unwrap();
    let genesis = genesis_state.descriptor();
    let id = [7; SLOT_ID_BYTES];
    let selected = RecoveredSlot {
        id,
        genesis_id: genesis.genesis_id(),
        head_record: recovery_head_record(genesis, 1, 9),
        manifest_commitment: Hash384([3; 48]),
    };
    fs::create_dir_all(selected.database_path(&data_dir)).unwrap();
    let mut reservation = reservation(&data_dir, id);
    reservation.activate(selected).unwrap();

    let journal = new_recovery_journal(
        id,
        genesis,
        rules,
        recovery_head_record(genesis, 1, 8),
        Hash384([3; 48]),
    )
    .unwrap()
    .catching_up(recovery_journal::RecoveryTarget::new(1, Hash384([8; 48])))
    .unwrap()
    .ready()
    .unwrap()
    .activating()
    .unwrap();
    write_recovery_journal(&data_dir, genesis, rules, journal).unwrap();

    assert!(matches!(
        resume_staged_recovery(&data_dir, genesis, rules),
        Err(SnapshotSlotError::RecoveryInProgress)
    ));
    assert!(matches!(
        resolve_active_store(&data_dir, genesis, rules),
        Err(SnapshotSlotError::RecoveryInProgress)
    ));
    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn an_activating_journal_reopens_its_selected_slot() {
    let data_dir = directory();
    fs::create_dir_all(&data_dir).unwrap();
    let (rules, genesis_state) = crate::chain::engine::tests::manifest().build().unwrap();
    let genesis = genesis_state.descriptor();
    let anchor = recovery_head_record(genesis, 1, 9);
    let slot = RecoveredSlot {
        id: [7; SLOT_ID_BYTES],
        genesis_id: genesis.genesis_id(),
        head_record: anchor,
        manifest_commitment: Hash384([3; 48]),
    };
    fs::create_dir_all(slot.database_path(&data_dir)).unwrap();
    let mut reservation = reservation(&data_dir, slot.id);
    let journal = new_recovery_journal(slot.id, genesis, rules, anchor, slot.manifest_commitment)
        .unwrap()
        .catching_up(recovery_journal::RecoveryTarget::new(1, Hash384([9; 48])))
        .unwrap()
        .ready()
        .unwrap()
        .activating()
        .unwrap();
    write_recovery_journal(&data_dir, genesis, rules, journal).unwrap();
    reservation.activate(slot).unwrap();

    assert_eq!(
        resolve_active_store(&data_dir, genesis, rules).unwrap(),
        ActiveStoreTarget::Recovered(slot)
    );
    assert!(
        resume_staged_recovery(&data_dir, genesis, rules)
            .unwrap()
            .is_none()
    );
    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn failed_reset_keeps_its_marker_and_blocks_open() {
    let data_dir = directory();
    fs::create_dir_all(&data_dir).unwrap();
    fs::write(slots_root(&data_dir), b"not a directory").unwrap();

    assert!(matches!(
        reset_database_layout(&data_dir),
        Err(SnapshotSlotError::ResetTargetType)
    ));
    assert!(reset_marker_path(&data_dir).is_file());
    let (rules, genesis_state) = crate::chain::engine::tests::manifest().build().unwrap();
    assert!(matches!(
        resolve_active_store(&data_dir, genesis_state.descriptor(), rules),
        Err(SnapshotSlotError::ResetInProgress)
    ));
    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn reset_requires_the_data_directory_lock() {
    let data_dir = directory();
    fs::create_dir_all(&data_dir).unwrap();
    let lock = acquire_data_directory_lock(&data_dir).unwrap();
    assert!(matches!(
        reset_database_layout(&data_dir),
        Err(SnapshotSlotError::DataDirectoryBusy)
    ));
    drop(lock);
    let _ = fs::remove_dir_all(data_dir);
}

#[cfg(unix)]
#[test]
fn reset_refuses_a_symlinked_database_target() {
    use std::os::unix::fs::symlink;

    let data_dir = directory();
    let outside = directory();
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&outside).unwrap();
    let protected = outside.join("keep");
    fs::write(&protected, b"outside data").unwrap();
    symlink(
        &outside,
        data_dir.join(super::super::super::bootstrap::CHAIN_DATABASE_DIRECTORY),
    )
    .unwrap();

    assert!(matches!(
        reset_database_layout(&data_dir),
        Err(SnapshotSlotError::ResetTargetType)
    ));
    assert_eq!(fs::read(protected).unwrap(), b"outside data");
    assert!(reset_marker_path(&data_dir).is_file());
    let _ = fs::remove_dir_all(data_dir);
    let _ = fs::remove_dir_all(outside);
}

#[test]
fn one_process_cannot_open_the_same_data_directory_twice() {
    let data_dir = directory();
    fs::create_dir_all(&data_dir).unwrap();
    let first = acquire_data_directory_lock(&data_dir).unwrap();
    assert!(matches!(
        acquire_data_directory_lock(&data_dir),
        Err(SnapshotSlotError::DataDirectoryBusy)
    ));
    drop(first);
    let second = acquire_data_directory_lock(&data_dir).unwrap();
    drop(second);
    let _ = fs::remove_dir_all(data_dir);
}
