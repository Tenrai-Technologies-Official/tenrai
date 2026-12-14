//! A package export's hold keeps every state from its floor on, across a restart, until it is
//! released or another hold takes its place; a hold the store cannot keep is refused, and a stored
//! one it no longer keeps goes.

use super::*;
use crate::rocks::{FinalizedStateLocator, PackageExportHold};

fn hold(height: u64, floor: u64) -> PackageExportHold {
    let locator = FinalizedStateLocator::new(height, Hash384([3; 48]), Hash384([4; 48]));
    PackageExportHold::new(locator, floor, Hash384([5; 48]))
}

/// A chain whose store keeps one state below the head, three cuts in.
fn started(path: &Path) -> Chain {
    let mut chain = Chain::open(path);
    chain.store().keep_recent_state_history_for_test();
    chain.cut(
        (&(0..64).collect::<Vec<_>>(), &[]),
        (&(0..16).collect::<Vec<_>>(), &[]),
    );
    chain.busy_cuts(0, 2, 1);
    chain
}

fn complete_from(chain: &Chain, floor: u64) {
    for height in floor..=chain.height() {
        assert!(chain.complete(height), "the state at {height} lost a node");
    }
}

#[test]
fn a_hold_keeps_its_states_across_a_restart_until_it_is_released() {
    let path = test_directory("export-hold-restart");
    let mut chain = started(&path);
    let held = hold(chain.height(), 2);
    chain.store().hold_package_export(held).unwrap();
    chain.busy_cuts(2, 6, 1);
    assert_eq!(chain.store().state_history_floor(), 2);

    chain.reopen(&path);
    chain.store().keep_recent_state_history_for_test();
    chain.busy_cuts(8, 4, 1);
    assert_eq!(chain.store().state_history_floor(), 2);
    complete_from(&chain, 2);
    assert_eq!(chain.store().package_export_hold().unwrap(), Some(held));

    chain
        .store()
        .release_package_export_hold(held.locator().height() + 1)
        .unwrap();
    chain.busy_cuts(12, 2, 1);
    assert_eq!(chain.store().state_history_floor(), 2);

    chain
        .store()
        .release_package_export_hold(held.locator().height())
        .unwrap();
    chain.busy_cuts(14, 3, 1);
    assert!(chain.store().state_history_floor() > 2);
    assert!(!chain.complete(2));
    chain.reopen(&path);
    assert_eq!(chain.store().package_export_hold().unwrap(), None);
    drop(chain);
    remove_test_directory(path);
}

#[test]
fn a_new_hold_takes_the_place_of_the_old_one() {
    let path = test_directory("export-hold-replaced");
    let mut chain = started(&path);
    let first = hold(chain.height(), 2);
    chain.store().hold_package_export(first).unwrap();
    chain.busy_cuts(2, 2, 1);
    let second = hold(chain.height(), 4);
    chain.store().hold_package_export(second).unwrap();
    chain.busy_cuts(4, 6, 1);
    assert_eq!(chain.store().state_history_floor(), 4);
    complete_from(&chain, 4);

    chain
        .store()
        .release_package_export_hold(first.locator().height())
        .unwrap();
    assert_eq!(chain.store().package_export_hold().unwrap(), Some(second));
    chain.busy_cuts(10, 2, 1);
    assert_eq!(chain.store().state_history_floor(), 4);

    chain
        .store()
        .release_package_export_hold(second.locator().height())
        .unwrap();
    chain.busy_cuts(12, 3, 1);
    assert!(chain.store().state_history_floor() > 4);
    drop(chain);
    remove_test_directory(path);
}

#[test]
fn a_replacement_that_fails_leaves_the_old_hold_whole() {
    let path = test_directory("export-hold-failed-replacement");
    let mut chain = started(&path);
    let first = hold(chain.height(), 2);
    chain.store().hold_package_export(first).unwrap();
    chain.busy_cuts(2, 4, 1);
    let store = chain.store().clone();
    {
        // The steps of a replacement whose write fails, with installs while it is under way.
        let _writes = store.state_history.export_hold_writes().unwrap();
        let previous = store.state_history.hold_export_from(5).unwrap();
        assert_eq!(previous, Some(2));
        chain.busy_cuts(6, 3, 1);
        store.state_history.set_export_hold(previous).unwrap();
    }
    assert_eq!(store.state_history_floor(), 2);
    complete_from(&chain, 2);
    assert_eq!(store.package_export_hold().unwrap(), Some(first));
    drop(store);
    chain.reopen(&path);
    assert_eq!(chain.store().package_export_hold().unwrap(), Some(first));
    drop(chain);
    remove_test_directory(path);
}

#[test]
fn a_hold_the_store_no_longer_keeps_is_refused_or_goes() {
    let path = test_directory("export-hold-stale");
    let mut chain = started(&path);
    chain.busy_cuts(2, 4, 1);
    let floor = chain.store().state_history_floor();
    assert!(floor > 1);
    assert!(matches!(
        chain.store().hold_package_export(hold(chain.height(), floor - 1)),
        Err(StateHistoryError::Released { height, floor: kept }) if height == floor - 1 && kept == floor
    ));
    assert_eq!(chain.store().stored_package_export_hold().unwrap(), None);

    // A record that outlived its hold in memory, which the floor then passed.
    chain
        .store()
        .hold_package_export(hold(chain.height(), floor))
        .unwrap();
    chain.store().state_history.set_export_hold(None).unwrap();
    chain.busy_cuts(6, 4, 1);
    assert!(chain.store().state_history_floor() > floor);
    chain.reopen(&path);
    assert_eq!(chain.store().package_export_hold().unwrap(), None);
    assert_eq!(chain.store().stored_package_export_hold().unwrap(), None);

    chain
        .store()
        .put_package_export_hold_record_for_test(&[7; 9]);
    chain.reopen(&path);
    assert_eq!(
        chain.store().stored_package_export_hold().unwrap(),
        Some(None)
    );
    assert_eq!(chain.store().package_export_hold().unwrap(), None);
    assert_eq!(chain.store().stored_package_export_hold().unwrap(), None);
    drop(chain);
    remove_test_directory(path);
}
