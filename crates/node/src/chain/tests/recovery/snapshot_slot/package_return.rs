use super::*;
use crate::chain::bootstrap::{IMPORTED_PACKAGE, SNAPSHOT_DOWNLOAD_DIRECTORY};

fn downloaded(data_dir: &Path) -> PathBuf {
    let home = data_dir.join(SNAPSHOT_DOWNLOAD_DIRECTORY);
    fs::create_dir_all(home.join("segments")).unwrap();
    fs::write(home.join("segments").join("0"), b"segment").unwrap();
    home
}

fn slot_directory(data_dir: &Path, id: [u8; SLOT_ID_BYTES]) -> PathBuf {
    let slot = RecoveredSlot::database_path_for_id(data_dir, id);
    fs::create_dir_all(&slot).unwrap();
    slot
}

fn segment_in(package: &Path) -> Vec<u8> {
    fs::read(package.join("segments").join("0")).unwrap()
}

#[test]
fn a_failed_install_hands_the_download_back_before_its_slot_goes() {
    let data_dir = directory();
    let home = downloaded(&data_dir);
    let id = [3; SLOT_ID_BYTES];
    let slot = slot_directory(&data_dir, id);
    move_package_into_slot(&data_dir, &slot, &home).unwrap();
    assert!(!home.exists());
    assert_eq!(segment_in(&slot.join(IMPORTED_PACKAGE)), b"segment");
    assert_eq!(read_package_return(&data_dir).unwrap(), Some(id));

    reservation(&data_dir, id).cleanup().unwrap();
    assert_eq!(segment_in(&home), b"segment");
    assert!(!slot.exists());
    assert_eq!(read_package_return(&data_dir).unwrap(), None);
    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn a_crash_after_the_move_hands_the_download_back_at_the_next_start() {
    let data_dir = directory();
    let home = downloaded(&data_dir);
    let id = [4; SLOT_ID_BYTES];
    let slot = slot_directory(&data_dir, id);
    move_package_into_slot(&data_dir, &slot, &home).unwrap();

    assert!(return_moved_package(&data_dir).unwrap());
    assert_eq!(segment_in(&home), b"segment");
    assert!(!slot.join(IMPORTED_PACKAGE).exists());
    assert!(!return_moved_package(&data_dir).unwrap());
    reclaim_inactive_slots(&data_dir).unwrap();
    assert!(!slot.exists());
    assert_eq!(segment_in(&home), b"segment");
    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn a_note_without_a_moved_package_goes_and_the_download_stays() {
    let data_dir = directory();
    let home = downloaded(&data_dir);
    let id = [5; SLOT_ID_BYTES];
    let slot = slot_directory(&data_dir, id);
    move_package_into_slot(&data_dir, &slot, &home).unwrap();
    assert!(return_moved_package(&data_dir).unwrap());
    write_note_for_test(&data_dir, id);

    assert!(!return_moved_package(&data_dir).unwrap());
    assert_eq!(read_package_return(&data_dir).unwrap(), None);
    assert_eq!(segment_in(&home), b"segment");
    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn a_selected_slot_keeps_its_package_and_only_the_note_goes() {
    let data_dir = directory();
    let home = downloaded(&data_dir);
    let (_, genesis_state) = crate::chain::engine::tests::manifest().build().unwrap();
    let selected = RecoveredSlot {
        id: [6; SLOT_ID_BYTES],
        genesis_id: genesis_state.descriptor().genesis_id(),
        head_record: head_record(3),
        manifest_commitment: Hash384([8; 48]),
    };
    let slot = slot_directory(&data_dir, selected.id);
    move_package_into_slot(&data_dir, &slot, &home).unwrap();
    reservation(&data_dir, selected.id)
        .activate(selected)
        .unwrap();

    assert!(!return_moved_package(&data_dir).unwrap());
    assert_eq!(read_package_return(&data_dir).unwrap(), None);
    assert_eq!(segment_in(&slot.join(IMPORTED_PACKAGE)), b"segment");
    assert!(!home.exists());
    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn a_taken_download_folder_is_never_overwritten_and_the_slot_is_spared() {
    let data_dir = directory();
    let home = downloaded(&data_dir);
    let id = [7; SLOT_ID_BYTES];
    let slot = slot_directory(&data_dir, id);
    move_package_into_slot(&data_dir, &slot, &home).unwrap();
    fs::create_dir_all(home.join("newer")).unwrap();

    assert!(!return_moved_package(&data_dir).unwrap());
    assert!(home.join("newer").is_dir());
    assert_eq!(read_package_return(&data_dir).unwrap(), Some(id));
    reclaim_inactive_slots(&data_dir).unwrap();
    assert_eq!(segment_in(&slot.join(IMPORTED_PACKAGE)), b"segment");
    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn a_failed_install_keeps_its_slot_while_the_download_folder_is_taken() {
    let data_dir = directory();
    let home = downloaded(&data_dir);
    let id = [8; SLOT_ID_BYTES];
    let slot = slot_directory(&data_dir, id);
    move_package_into_slot(&data_dir, &slot, &home).unwrap();
    fs::create_dir_all(home.join("newer")).unwrap();

    reservation(&data_dir, id).cleanup().unwrap();
    assert_eq!(segment_in(&slot.join(IMPORTED_PACKAGE)), b"segment");
    assert_eq!(read_package_return(&data_dir).unwrap(), Some(id));
    fs::remove_dir_all(&home).unwrap();
    assert!(return_moved_package(&data_dir).unwrap());
    assert_eq!(segment_in(&home), b"segment");
    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn a_linked_slot_never_hands_a_package_over() {
    let data_dir = directory();
    let home = downloaded(&data_dir);
    let id = [13; SLOT_ID_BYTES];
    let slot = slot_directory(&data_dir, id);
    move_package_into_slot(&data_dir, &slot, &home).unwrap();
    let elsewhere = data_dir.join("elsewhere");
    fs::rename(&slot, &elsewhere).unwrap();
    create_directory_link(&elsewhere, &slot).unwrap();

    assert!(matches!(
        return_moved_package(&data_dir),
        Err(SnapshotSlotError::SlotType)
    ));
    assert!(!home.exists());
    assert_eq!(segment_in(&elsewhere.join(IMPORTED_PACKAGE)), b"segment");
    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn the_journal_settles_only_the_note_for_its_own_slot() {
    let data_dir = directory();
    let home = downloaded(&data_dir);
    let id = [9; SLOT_ID_BYTES];
    let slot = slot_directory(&data_dir, id);
    move_package_into_slot(&data_dir, &slot, &home).unwrap();

    settle_package_return(&data_dir, [10; SLOT_ID_BYTES]).unwrap();
    assert_eq!(read_package_return(&data_dir).unwrap(), Some(id));
    settle_package_return(&data_dir, id).unwrap();
    assert_eq!(read_package_return(&data_dir).unwrap(), None);
    assert_eq!(segment_in(&slot.join(IMPORTED_PACKAGE)), b"segment");
    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn a_package_from_elsewhere_moves_without_a_note() {
    let data_dir = directory();
    let elsewhere = data_dir.join("elsewhere");
    fs::create_dir_all(&elsewhere).unwrap();
    let slot = slot_directory(&data_dir, [11; SLOT_ID_BYTES]);
    move_package_into_slot(&data_dir, &slot, &elsewhere).unwrap();
    assert!(slot.join(IMPORTED_PACKAGE).is_dir());
    assert_eq!(read_package_return(&data_dir).unwrap(), None);
    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn a_malformed_note_stops_the_return_and_touches_nothing() {
    let data_dir = directory();
    let home = downloaded(&data_dir);
    let id = [12; SLOT_ID_BYTES];
    let slot = slot_directory(&data_dir, id);
    move_package_into_slot(&data_dir, &slot, &home).unwrap();
    fs::write(data_dir.join("traidag.package-return"), b"short").unwrap();

    assert!(matches!(
        return_moved_package(&data_dir),
        Err(SnapshotSlotError::PackageReturnMalformed)
    ));
    assert_eq!(segment_in(&slot.join(IMPORTED_PACKAGE)), b"segment");
    assert!(!home.exists());
    let _ = fs::remove_dir_all(data_dir);
}

fn write_note_for_test(data_dir: &Path, id: [u8; SLOT_ID_BYTES]) {
    let mut bytes = b"TRAI_PACKAGE_RETURN_V1".to_vec();
    bytes.extend_from_slice(&id);
    fs::write(data_dir.join("traidag.package-return"), bytes).unwrap();
}

#[test]
fn the_fall_back_reset_leaves_a_selected_slot_alone_and_clears_a_fresh_directory() {
    let data_dir = directory();
    fs::create_dir_all(&data_dir).unwrap();
    let (_, genesis_state) = crate::chain::engine::tests::manifest().build().unwrap();
    let selected = RecoveredSlot {
        id: [14; SLOT_ID_BYTES],
        genesis_id: genesis_state.descriptor().genesis_id(),
        head_record: head_record(3),
        manifest_commitment: Hash384([8; 48]),
    };
    let slot = slot_directory(&data_dir, selected.id);
    reservation(&data_dir, selected.id)
        .activate(selected)
        .unwrap();
    assert_eq!(reset_fresh_database_layout(&data_dir).unwrap(), None);
    assert!(slot.is_dir());
    assert!(active_slot_path(&data_dir).is_file());

    let fresh = directory();
    let left = slot_directory(&fresh, [15; SLOT_ID_BYTES]);
    write_note_for_test(&fresh, [15; SLOT_ID_BYTES]);
    assert!(reset_fresh_database_layout(&fresh).unwrap().is_some());
    assert!(!left.exists());
    assert_eq!(read_package_return(&fresh).unwrap(), None);
    let _ = fs::remove_dir_all(data_dir);
    let _ = fs::remove_dir_all(fresh);
}
