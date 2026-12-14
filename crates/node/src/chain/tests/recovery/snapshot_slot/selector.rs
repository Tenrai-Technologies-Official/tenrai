use super::*;

#[test]
fn selector_rejects_a_tampered_checksum() {
    let slot = RecoveredSlot {
        id: [1; SLOT_ID_BYTES],
        genesis_id: Hash384([2; 48]),
        head_record: head_record(3),
        manifest_commitment: Hash384([8; 48]),
    };
    let mut bytes = slot.encode();
    bytes[20] ^= 1;
    assert!(matches!(
        RecoveredSlot::decode(&bytes),
        Err(SnapshotSlotError::SelectorChecksum)
    ));
}

#[test]
fn active_selector_switches_between_complete_records() {
    let data_dir = directory();
    fs::create_dir_all(&data_dir).unwrap();
    let (rules, genesis_state) = crate::chain::engine::tests::manifest().build().unwrap();
    let genesis = genesis_state.descriptor();
    let first = RecoveredSlot {
        id: [1; SLOT_ID_BYTES],
        genesis_id: genesis.genesis_id(),
        head_record: head_record(3),
        manifest_commitment: Hash384([8; 48]),
    };
    let second = RecoveredSlot {
        id: [9; SLOT_ID_BYTES],
        ..first
    };
    fs::create_dir_all(first.database_path(&data_dir)).unwrap();
    fs::create_dir_all(second.database_path(&data_dir)).unwrap();
    let mut first_reservation = reservation(&data_dir, first.id);
    first_reservation.activate(first).unwrap();
    assert_eq!(
        resolve_active_store(&data_dir, genesis, rules).unwrap(),
        ActiveStoreTarget::Recovered(first)
    );
    let mut second_reservation = reservation(&data_dir, second.id);
    second_reservation.activate(second).unwrap();
    assert_eq!(
        RecoveredSlot::decode(&fs::read(active_slot_path(&data_dir)).unwrap()).unwrap(),
        second
    );
    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn active_selector_rejects_an_oversized_file_without_decoding_it() {
    let data_dir = directory();
    fs::create_dir_all(&data_dir).unwrap();
    let (rules, genesis_state) = crate::chain::engine::tests::manifest().build().unwrap();
    let selector = active_slot_path(&data_dir);
    fs::File::create(&selector)
        .unwrap()
        .set_len(SLOT_RECORD_BYTES as u64 + 1)
        .unwrap();

    assert!(matches!(
        resolve_active_store(&data_dir, genesis_state.descriptor(), rules),
        Err(SnapshotSlotError::SelectorMalformed)
    ));
    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn peer_bootstrap_requires_an_empty_database_layout() {
    let data_dir = directory();
    fs::create_dir_all(&data_dir).unwrap();
    assert!(require_fresh_bootstrap_target(&data_dir).is_ok());

    fs::create_dir(data_dir.join(super::super::super::bootstrap::CHAIN_DATABASE_DIRECTORY))
        .unwrap();
    assert!(matches!(
        require_fresh_bootstrap_target(&data_dir),
        Err(SnapshotSlotError::BootstrapTargetNotFresh)
    ));
    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn explicit_peer_recovery_preserves_the_main_database_until_activation() {
    let data_dir = directory();
    fs::create_dir_all(&data_dir).unwrap();
    let (rules, genesis_state) = crate::chain::engine::tests::manifest().build().unwrap();
    let genesis = genesis_state.descriptor();
    let main_store = data_dir.join(super::super::super::bootstrap::CHAIN_DATABASE_DIRECTORY);
    fs::create_dir(&main_store).unwrap();
    fs::write(main_store.join("retained"), b"main_store").unwrap();

    require_peer_snapshot_recovery_target(&data_dir, genesis, rules).unwrap();
    let mut reservation = RecoveredSlotReservation::reserve(&data_dir).unwrap();
    let slot = RecoveredSlot {
        id: reservation.id(),
        genesis_id: genesis.genesis_id(),
        head_record: head_record(3),
        manifest_commitment: Hash384([8; 48]),
    };
    fs::create_dir_all(reservation.database_path()).unwrap();
    reservation.activate(slot).unwrap();

    assert!(main_store.join("retained").is_file());
    assert_eq!(
        resolve_active_store(&data_dir, genesis, rules).unwrap(),
        ActiveStoreTarget::Recovered(slot)
    );
    assert!(matches!(
        require_peer_snapshot_recovery_target(&data_dir, genesis, rules),
        Err(SnapshotSlotError::BootstrapTargetNotFresh)
    ));
    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn explicit_peer_recovery_rejects_a_temporary_journal() {
    let data_dir = directory();
    fs::create_dir_all(&data_dir).unwrap();
    let (rules, genesis_state) = crate::chain::engine::tests::manifest().build().unwrap();
    fs::write(recovery_journal::temporary_path(&data_dir), b"partial").unwrap();

    assert!(matches!(
        require_peer_snapshot_recovery_target(&data_dir, genesis_state.descriptor(), rules),
        Err(SnapshotSlotError::RecoveryInProgress)
    ));
    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn retirement_removes_a_main_predecessor_only_after_selector_activation() {
    let data_dir = directory();
    fs::create_dir_all(&data_dir).unwrap();
    let (rules, genesis_state) = crate::chain::engine::tests::manifest().build().unwrap();
    let genesis = genesis_state.descriptor();
    let main_store = data_dir.join(super::super::super::bootstrap::CHAIN_DATABASE_DIRECTORY);
    fs::create_dir_all(&main_store).unwrap();
    fs::write(main_store.join("retained"), b"main_store").unwrap();
    let successor = recovered_slot(genesis, [9; SLOT_ID_BYTES], 3, 8);
    fs::create_dir_all(successor.database_path(&data_dir)).unwrap();

    prepare_store_retirement(&data_dir, genesis, rules, successor).unwrap();
    assert_eq!(
        read_store_retirement(&data_dir, genesis)
            .unwrap()
            .unwrap()
            .phase,
        StoreRetirementPhase::Prepared
    );
    assert!(main_store.is_dir());

    let mut reservation = reservation(&data_dir, successor.id);
    reservation.activate(successor).unwrap();
    activate_store_retirement(&data_dir, genesis, rules, successor).unwrap();
    assert_eq!(
        read_store_retirement(&data_dir, genesis)
            .unwrap()
            .unwrap()
            .phase,
        StoreRetirementPhase::Active
    );
    assert_eq!(
        finish_store_retirement(&data_dir, genesis, rules, successor).unwrap(),
        StoreRetirementStatus::Retired
    );
    assert!(!main_store.exists());
    assert!(successor.database_path(&data_dir).is_dir());
    assert!(read_store_retirement(&data_dir, genesis).unwrap().is_none());
    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn retirement_removes_the_exact_previous_slot() {
    let data_dir = directory();
    fs::create_dir_all(&data_dir).unwrap();
    let (rules, genesis_state) = crate::chain::engine::tests::manifest().build().unwrap();
    let genesis = genesis_state.descriptor();
    let predecessor = recovered_slot(genesis, [3; SLOT_ID_BYTES], 2, 6);
    let successor = recovered_slot(genesis, [9; SLOT_ID_BYTES], 3, 8);
    fs::create_dir_all(predecessor.database_path(&data_dir)).unwrap();
    fs::write(predecessor.database_path(&data_dir).join("old"), b"old").unwrap();
    let mut predecessor_reservation = reservation(&data_dir, predecessor.id);
    predecessor_reservation.activate(predecessor).unwrap();
    fs::create_dir_all(successor.database_path(&data_dir)).unwrap();

    prepare_store_retirement(&data_dir, genesis, rules, successor).unwrap();
    let mut successor_reservation = reservation(&data_dir, successor.id);
    successor_reservation.activate(successor).unwrap();
    activate_store_retirement(&data_dir, genesis, rules, successor).unwrap();
    assert_eq!(
        finish_store_retirement(&data_dir, genesis, rules, successor).unwrap(),
        StoreRetirementStatus::Retired
    );
    assert!(!predecessor.database_path(&data_dir).exists());
    assert!(successor.database_path(&data_dir).is_dir());
    assert_eq!(
        resolve_active_store(&data_dir, genesis, rules).unwrap(),
        ActiveStoreTarget::Recovered(successor)
    );
    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn prepared_retirement_promotes_after_an_interrupted_selector_switch() {
    let data_dir = directory();
    fs::create_dir_all(&data_dir).unwrap();
    let (rules, genesis_state) = crate::chain::engine::tests::manifest().build().unwrap();
    let genesis = genesis_state.descriptor();
    let main_store = data_dir.join(super::super::super::bootstrap::CHAIN_DATABASE_DIRECTORY);
    fs::create_dir_all(&main_store).unwrap();
    let successor = recovered_slot(genesis, [9; SLOT_ID_BYTES], 3, 8);
    fs::create_dir_all(successor.database_path(&data_dir)).unwrap();

    prepare_store_retirement(&data_dir, genesis, rules, successor).unwrap();
    let mut reservation = reservation(&data_dir, successor.id);
    reservation.activate(successor).unwrap();
    assert_eq!(
        read_store_retirement(&data_dir, genesis)
            .unwrap()
            .unwrap()
            .phase,
        StoreRetirementPhase::Prepared
    );

    assert!(matches!(
        finish_store_retirement(&data_dir, genesis, rules, successor),
        Err(SnapshotSlotError::ValidatorJournalPreservationRequired)
    ));
    assert!(main_store.exists());
    activate_store_retirement(&data_dir, genesis, rules, successor).unwrap();
    assert_eq!(
        finish_store_retirement(&data_dir, genesis, rules, successor).unwrap(),
        StoreRetirementStatus::Retired
    );
    assert!(!main_store.exists());
    assert!(read_store_retirement(&data_dir, genesis).unwrap().is_none());
    assert_eq!(
        finish_store_retirement(&data_dir, genesis, rules, successor).unwrap(),
        StoreRetirementStatus::None
    );
    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn retirement_retry_clears_a_record_after_the_predecessor_was_already_removed() {
    let data_dir = directory();
    fs::create_dir_all(&data_dir).unwrap();
    let (rules, genesis_state) = crate::chain::engine::tests::manifest().build().unwrap();
    let genesis = genesis_state.descriptor();
    let predecessor = recovered_slot(genesis, [3; SLOT_ID_BYTES], 2, 6);
    let successor = recovered_slot(genesis, [9; SLOT_ID_BYTES], 3, 8);
    fs::create_dir_all(predecessor.database_path(&data_dir)).unwrap();
    let mut predecessor_reservation = reservation(&data_dir, predecessor.id);
    predecessor_reservation.activate(predecessor).unwrap();
    fs::create_dir_all(successor.database_path(&data_dir)).unwrap();

    prepare_store_retirement(&data_dir, genesis, rules, successor).unwrap();
    let mut successor_reservation = reservation(&data_dir, successor.id);
    successor_reservation.activate(successor).unwrap();
    activate_store_retirement(&data_dir, genesis, rules, successor).unwrap();
    fs::remove_dir_all(predecessor.database_path(&data_dir)).unwrap();

    assert_eq!(
        finish_store_retirement(&data_dir, genesis, rules, successor).unwrap(),
        StoreRetirementStatus::Retired
    );
    assert!(read_store_retirement(&data_dir, genesis).unwrap().is_none());
    assert!(successor.database_path(&data_dir).is_dir());
    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn legacy_active_retirement_cannot_authorize_deletion() {
    let data_dir = directory();
    fs::create_dir_all(&data_dir).unwrap();
    let (rules, genesis_state) = crate::chain::engine::tests::manifest().build().unwrap();
    let genesis = genesis_state.descriptor();
    let predecessor = data_dir.join(super::super::super::bootstrap::CHAIN_DATABASE_DIRECTORY);
    fs::create_dir_all(&predecessor).unwrap();
    fs::write(predecessor.join("retained"), b"predecessor").unwrap();
    let successor = recovered_slot(genesis, [9; SLOT_ID_BYTES], 3, 8);
    fs::create_dir_all(successor.database_path(&data_dir)).unwrap();
    reservation(&data_dir, successor.id)
        .activate(successor)
        .unwrap();
    let legacy = StoreRetirementRecord {
        phase: StoreRetirementPhase::LegacyActive,
        ..StoreRetirementRecord::prepared(StoreRetirementPredecessor::Main, successor)
    };
    fs::write(store_retirement_path(&data_dir), legacy.encode()).unwrap();

    assert!(matches!(
        replacement_journal_head(&data_dir, genesis, successor),
        Err(SnapshotSlotError::ValidatorJournalInspection(_))
    ));
    assert!(matches!(
        finish_store_retirement(&data_dir, genesis, rules, successor),
        Err(SnapshotSlotError::ValidatorJournalPreservationRequired)
    ));
    assert!(predecessor.join("retained").exists());
    assert_eq!(
        read_store_retirement(&data_dir, genesis).unwrap(),
        Some(legacy)
    );
    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn malformed_retirement_record_blocks_store_resolution_without_deleting_data() {
    let data_dir = directory();
    fs::create_dir_all(&data_dir).unwrap();
    let (rules, genesis_state) = crate::chain::engine::tests::manifest().build().unwrap();
    let genesis = genesis_state.descriptor();
    let main_store = data_dir.join(super::super::super::bootstrap::CHAIN_DATABASE_DIRECTORY);
    fs::create_dir_all(&main_store).unwrap();
    fs::write(main_store.join("retained"), b"main_store").unwrap();
    fs::write(store_retirement_path(&data_dir), b"corrupt").unwrap();

    assert!(matches!(
        resolve_active_store(&data_dir, genesis, rules),
        Err(SnapshotSlotError::RetirementMalformed)
    ));
    assert!(main_store.join("retained").is_file());
    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn failed_recovery_slot_reservation_removes_its_unselected_directory() {
    let data_dir = directory();
    fs::create_dir_all(&data_dir).unwrap();
    let slot = {
        let reservation = RecoveredSlotReservation::reserve(&data_dir).unwrap();
        let slot = reservation.database_path();
        fs::create_dir_all(slot.join("nested")).unwrap();
        fs::write(slot.join("nested").join("partial"), b"partial restore").unwrap();
        slot
    };

    assert!(!slot.exists());
    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn a_new_recovery_keeps_only_the_selected_previous_slot() {
    let data_dir = directory();
    fs::create_dir_all(&data_dir).unwrap();
    let active = RecoveredSlot {
        id: [3; SLOT_ID_BYTES],
        genesis_id: Hash384([4; 48]),
        head_record: head_record(5),
        manifest_commitment: Hash384([6; 48]),
    };
    let stale = RecoveredSlot::database_path_for_id(&data_dir, [7; SLOT_ID_BYTES]);
    fs::create_dir_all(active.database_path(&data_dir)).unwrap();
    fs::create_dir_all(&stale).unwrap();

    let mut active_reservation = reservation(&data_dir, active.id);
    active_reservation.activate(active).unwrap();
    let reservation = RecoveredSlotReservation::reserve(&data_dir).unwrap();

    assert!(active.database_path(&data_dir).is_dir());
    assert!(!stale.exists());
    drop(reservation);
    let _ = fs::remove_dir_all(data_dir);
}

#[cfg(any(unix, windows))]
#[test]
fn recovery_slot_cleanup_refuses_a_linked_slot() {
    let data_dir = directory();
    let outside = directory();
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&outside).unwrap();
    let protected = outside.join("keep");
    fs::write(&protected, b"outside data").unwrap();
    let mut reservation = RecoveredSlotReservation::reserve(&data_dir).unwrap();
    let slot = reservation.database_path();
    if let Err(error) = create_directory_link(&outside, &slot) {
        if error.kind() == std::io::ErrorKind::PermissionDenied {
            let _ = fs::remove_dir_all(data_dir);
            let _ = fs::remove_dir_all(outside);
            return;
        }
        panic!("could not create directory link: {error}");
    }

    assert!(matches!(
        reservation.cleanup(),
        Err(SnapshotSlotError::SlotType)
    ));
    assert_eq!(fs::read(protected).unwrap(), b"outside data");
    let _ = fs::remove_dir_all(data_dir);
    let _ = fs::remove_dir_all(outside);
}

#[cfg(any(unix, windows))]
#[test]
fn directory_cleanup_does_not_follow_nested_directory_links() {
    let data_dir = directory();
    let outside = directory();
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&outside).unwrap();
    let protected = outside.join("keep");
    fs::write(&protected, b"outside data").unwrap();
    let target = data_dir.join("owned");
    let link = target.join("nested").join("outside");
    fs::create_dir_all(link.parent().unwrap()).unwrap();
    if let Err(error) = create_directory_link(&outside, &link) {
        if error.kind() == std::io::ErrorKind::PermissionDenied {
            let _ = fs::remove_dir_all(data_dir);
            let _ = fs::remove_dir_all(outside);
            return;
        }
        panic!("could not create directory link: {error}");
    }

    remove_directory_tree(&target).unwrap();
    assert!(!target.exists());
    assert_eq!(fs::read(protected).unwrap(), b"outside data");

    let _ = fs::remove_dir_all(data_dir);
    let _ = fs::remove_dir_all(outside);
}

#[test]
fn reset_removes_only_the_owned_database_layout() {
    let data_dir = directory();
    fs::create_dir_all(&data_dir).unwrap();
    let selector = active_slot_path(&data_dir);
    let recovery = recovery_journal::path(&data_dir);
    let recovery_temporary = recovery_journal::temporary_path(&data_dir);
    let retirement = store_retirement_path(&data_dir);
    let retirement_temporary = store_retirement_temporary_path(&data_dir);
    let slots = slots_root(&data_dir);
    let main_store = data_dir.join(super::super::super::bootstrap::CHAIN_DATABASE_DIRECTORY);
    let history = super::super::super::bootstrap::history_store_root(&data_dir);
    let history_check = super::super::super::history_journal::path(&data_dir);
    let history_check_temporary = super::super::super::history_journal::temporary_path(&data_dir);
    let peer_book = data_dir.join("peer-book.json");
    let identity = data_dir.join("identity.key");

    fs::create_dir_all(history.join("history-07").join("nested")).unwrap();
    fs::write(
        history.join("history-07").join("nested").join("state"),
        b"history check database",
    )
    .unwrap();
    fs::write(
        &history_check,
        b"corrupt history check journal is still resettable",
    )
    .unwrap();
    fs::write(
        &history_check_temporary,
        b"interrupted history check journal",
    )
    .unwrap();
    fs::create_dir_all(main_store.join("nested")).unwrap();
    fs::write(
        main_store.join("nested").join("state"),
        b"main_store database",
    )
    .unwrap();
    let slot = RecoveredSlot::database_path_for_id(&data_dir, [7; SLOT_ID_BYTES]);
    fs::create_dir_all(slot.join("nested")).unwrap();
    fs::write(slot.join("nested").join("state"), b"recovered database").unwrap();
    fs::write(&selector, b"corrupt selector is still resettable").unwrap();
    fs::write(&recovery, b"corrupt recovery journal is still resettable").unwrap();
    fs::write(&recovery_temporary, b"interrupted journal replacement").unwrap();
    fs::write(
        &retirement,
        b"corrupt retirement record is still resettable",
    )
    .unwrap();
    fs::write(&retirement_temporary, b"interrupted retirement replacement").unwrap();
    fs::write(&peer_book, b"peer data").unwrap();
    fs::write(&identity, b"identity data").unwrap();

    let reset_root = fs::canonicalize(&data_dir).unwrap();
    assert_eq!(
        reset_database_layout(&data_dir).unwrap(),
        vec![
            active_slot_path(&reset_root),
            recovery_journal::path(&reset_root),
            recovery_journal::temporary_path(&reset_root),
            store_retirement_path(&reset_root),
            store_retirement_temporary_path(&reset_root),
            super::super::super::history_journal::path(&reset_root),
            super::super::super::history_journal::temporary_path(&reset_root),
            slots_root(&reset_root),
            super::super::super::bootstrap::history_store_root(&reset_root),
            reset_root.join(super::super::super::bootstrap::CHAIN_DATABASE_DIRECTORY),
        ]
    );
    assert!(!selector.exists());
    assert!(!recovery.exists());
    assert!(!recovery_temporary.exists());
    assert!(!retirement.exists());
    assert!(!retirement_temporary.exists());
    assert!(!slots.exists());
    assert!(!history.exists());
    assert!(!history_check.exists());
    assert!(!history_check_temporary.exists());
    assert!(!main_store.exists());
    assert_eq!(fs::read(peer_book).unwrap(), b"peer data");
    assert_eq!(fs::read(identity).unwrap(), b"identity data");
    assert!(!reset_marker_path(&data_dir).exists());
    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn database_reset_targets_exclude_the_lock_and_marker() {
    let data_dir = directory();
    assert_eq!(
        super::super::super::bootstrap::ChainStore::database_reset_targets(&data_dir),
        vec![
            crate::p2p::bootstrap_client::walked_bridges_path(&data_dir),
            data_dir.join(super::super::super::bootstrap::CHAIN_DATABASE_DIRECTORY),
            data_dir.join(super::super::super::bootstrap::SNAPSHOT_PACKAGE_DIRECTORY),
            data_dir.join(ACTIVE_SLOT_FILE),
            recovery_journal::path(&data_dir),
            recovery_journal::temporary_path(&data_dir),
            store_retirement_path(&data_dir),
            store_retirement_temporary_path(&data_dir),
            data_dir.join(SLOT_DIRECTORY),
            super::super::super::bootstrap::history_store_root(&data_dir),
            super::super::super::history_journal::path(&data_dir),
            super::super::super::history_journal::temporary_path(&data_dir),
            data_dir.join("traidag.package-return"),
            data_dir.join(".traidag.package-return.tmp"),
        ]
    );
}

#[test]
fn reclaim_keeps_the_export_checkpoint_of_the_active_slot_and_drops_those_of_old_slots() {
    let data_dir = directory();
    fs::create_dir_all(&data_dir).unwrap();
    let (_, genesis_state) = crate::chain::engine::tests::manifest().build().unwrap();
    let genesis = genesis_state.descriptor();
    let old = recovered_slot(genesis, [3; SLOT_ID_BYTES], 2, 6);
    let active = recovered_slot(genesis, [9; SLOT_ID_BYTES], 3, 8);
    let checkpoint = |slot: RecoveredSlot, suffix: &str| {
        let mut name = slot.database_path(&data_dir).into_os_string();
        name.push(format!(".export-{:020}{suffix}", 345_599));
        PathBuf::from(name)
    };
    for path in [
        old.database_path(&data_dir),
        active.database_path(&data_dir),
        checkpoint(old, ""),
        checkpoint(old, ".partial"),
        checkpoint(active, ""),
    ] {
        fs::create_dir_all(path).unwrap();
    }
    reservation(&data_dir, active.id).activate(active).unwrap();

    reclaim_inactive_slots(&data_dir).unwrap();
    assert!(active.database_path(&data_dir).is_dir());
    assert!(checkpoint(active, "").is_dir());
    assert!(!old.database_path(&data_dir).exists());
    assert!(!checkpoint(old, "").exists());
    assert!(!checkpoint(old, ".partial").exists());

    fs::create_dir(slots_root(&data_dir).join("snapshot-unknown")).unwrap();
    assert!(matches!(
        reclaim_inactive_slots(&data_dir),
        Err(SnapshotSlotError::SlotContents)
    ));
    let _ = fs::remove_dir_all(data_dir);
}
