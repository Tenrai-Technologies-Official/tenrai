use super::*;
use std::sync::mpsc;
use std::time::Duration;
use tenrai_primitives::params::consensus::REGISTRATION_WINDOW_HEIGHTS;

/// Past the package's height by more than the registration window, so its state would be released
/// without the export's hold.
const GROWN_PAST: u64 = SNAPSHOT_AT + 100;

#[test]
fn a_package_keeps_its_state_while_the_node_goes_on_and_lets_it_go_once_written() {
    let _guard = exclusive();
    let fixture = funded_manifest();
    let path = directory("export-beside-release");
    let restored = directory("export-beside-release-restored");
    let packages = directory("export-beside-release-packages");
    let storage = Kind::Pruned.storage();
    let mut coins = vec![Coin {
        outpoint: fixture.outpoint,
        amount: fixture.amount,
        spendable: true,
    }];
    let mut node = engine(&path, &fixture, storage);
    node.advance().unwrap();
    grow_loaded(&mut node, &fixture.owner, &mut coins, SNAPSHOT_AT);
    let exported = node.chain().finalized_head().unwrap();

    let (held, hold_taken) = mpsc::channel();
    let (resume, resumed) = mpsc::channel::<()>();
    node.chain()
        .store()
        .pause_package_after_view_for_test(Box::new(move || {
            held.send(()).unwrap();
            resumed.recv().unwrap();
        }));
    let export = std::thread::spawn({
        let (chain, packages) = (node.chain().clone(), packages.clone());
        move || export_snapshot_package(&chain, exported, &packages, &|| false)
    });
    hold_taken.recv().unwrap();

    // The live node goes on past the package while the export's hold keeps what it reads.
    grow_loaded(&mut node, &fixture.owner, &mut coins, GROWN_PAST);
    let store = node.chain().store();
    assert!(
        store
            .settle_state_expiry_for_measurement(Duration::from_secs(60))
            .unwrap()
    );
    drop(
        store
            .pin_state_history(exported.height())
            .expect("the hold keeps the package's state whole"),
    );
    resume.send(()).unwrap();
    let written = export
        .join()
        .unwrap()
        .expect("the package is written beside the node")
        .expect("no package of this height was there");
    assert_eq!(
        node.chain().store().package_export_hold().unwrap(),
        None,
        "the hold goes with the package written whole"
    );

    let package = BootstrapBundlePackage::open(
        &written,
        node.chain().genesis(),
        node.chain().rules(),
        bootstrap_package_limits().unwrap(),
    )
    .unwrap();
    let checkpoint =
        TrustedFinalizedCheckpoint::for_test(node.chain().genesis().genesis_id(), exported);
    let recovery = package
        .verify(checkpoint, &[], snapshot_semantic_limits().unwrap())
        .expect("the package passes the checks a starting node makes");

    // Without the hold the store lets go of the package's state at its own pace.
    grow_loaded(&mut node, &fixture.owner, &mut coins, GROWN_PAST + 60);
    let store = node.chain().store();
    assert!(
        store
            .settle_state_expiry_for_measurement(Duration::from_secs(60))
            .unwrap()
    );
    let floor = store.state_history_floor();
    assert!(
        floor > exported.height(),
        "the state floor {floor} passed the package's state at {}",
        exported.height()
    );

    let (rules, genesis) = fixture.manifest.build().unwrap();
    let copy =
        ChainStore::restore_from_verified_snapshot(&restored, rules, genesis, storage, recovery)
            .unwrap();
    drop(node);
    let mut started = CutEngine::new(copy, seats()).unwrap();
    for _ in 0..RESTORED_CUTS {
        started.advance().unwrap();
    }
    assert_eq!(
        started.chain().finalized_head().unwrap().height(),
        exported.height() + RESTORED_CUTS,
        "the restored package executes the work queued in it"
    );
    drop(started);
    let _ = std::fs::remove_dir_all(&path);
    let _ = std::fs::remove_dir_all(&restored);
    let _ = std::fs::remove_dir_all(&packages);
}

/// A provider whose last package took longer than an epoch reaches the next end after the cuts
/// below it are released. Its state is still there, but no package of it can be written any more:
/// the export skips it rather than failing again every half minute until the end after it.
#[test]
fn a_package_whose_cuts_below_are_released_is_skipped() {
    let _guard = exclusive();
    let fixture = funded_manifest();
    let path = directory("export-after-release");
    let packages = directory("export-after-release-packages");
    let mut coins = vec![Coin {
        outpoint: fixture.outpoint,
        amount: fixture.amount,
        spendable: true,
    }];
    let mut node = engine(&path, &fixture, Kind::Full.storage());
    node.advance().unwrap();
    grow_loaded(&mut node, &fixture.owner, &mut coins, SNAPSHOT_AT);
    let end = node.chain().finalized_head().unwrap();
    grow_loaded(&mut node, &fixture.owner, &mut coins, GROWN_PAST);
    let chain = node.chain().clone();
    let store = chain.store();
    assert!(
        store
            .settle_state_expiry_for_measurement(Duration::from_secs(60))
            .unwrap()
    );
    let locator = FinalizedStateLocator::new(end.height(), end.cut_id(), end.state_root());
    assert!(
        store
            .finalized_state_at(chain.genesis(), chain.rules(), locator)
            .is_ok(),
        "the end's own state is still read"
    );
    let floor = store
        .snapshot_state_floor(chain.genesis(), chain.rules(), locator)
        .unwrap();
    assert!(
        store.pin_state_history(floor).is_err(),
        "the cuts below the end from {floor} are released"
    );

    for _ in 0..2 {
        assert!(
            export_snapshot_package(&chain, end, &packages, &|| false)
                .expect("a released end is skipped, not failed")
                .is_none()
        );
    }
    let mut staging = packages.file_name().unwrap().to_os_string();
    staging.push(".staging");
    assert!(
        !packages.with_file_name(staging).exists(),
        "a skipped package leaves nothing beside the packages"
    );
    assert!(
        std::fs::read_dir(&packages)
            .ok()
            .is_none_or(|mut entries| entries.next().is_none()),
        "no package was written"
    );
    drop(chain);
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
    let _ = std::fs::remove_dir_all(&packages);
}

#[test]
#[ignore = "acceptance: an epoch end under load; under a minute in a release build"]
fn the_anchors_below_an_epoch_end_go_once_its_package_has_read_them() {
    let _guard = exclusive();
    let fixture = short_day_fixture();
    let path = directory("anchors-below-an-end");
    let packages = directory("anchors-below-an-end-packages");
    let storage = Kind::Pruned.storage();
    let mut coins = vec![Coin {
        outpoint: fixture.outpoint,
        amount: fixture.amount,
        spendable: true,
    }];
    let mut node = engine(&path, &fixture, storage);
    node.advance().unwrap();
    let end = crate::chain::snapshot_bridge_tests::epoch_ends(node.chain(), DAY_CUTS)[0];
    grow_loaded(&mut node, &fixture.owner, &mut coins, end);
    let end_head = node.chain().finalized_head().unwrap();
    assert_eq!(end_head.height(), end);

    // Keep the older anchors until the epoch-end package is published.
    grow_loaded(&mut node, &fixture.owner, &mut coins, end + 40);
    let held = end + 1 - REGISTRATION_WINDOW_HEIGHTS;
    assert_eq!(node.chain().store().state_history_floor(), held);

    assert!(
        export_snapshot_package(node.chain(), end_head, &packages, &|| false)
            .unwrap()
            .is_some()
    );
    // The current install records the bound. The next install advances the floor.
    grow_loaded(&mut node, &fixture.owner, &mut coins, end + 42);
    let floor = node.chain().store().state_history_floor();
    assert!(
        floor > held,
        "once the package read its anchors the floor {floor} follows the node again"
    );

    // After restart, use the persisted package to identify the exported state.
    drop(node);
    let mut node = engine(&path, &fixture, storage);
    grow_loaded(&mut node, &fixture.owner, &mut coins, end + 44);
    assert_eq!(node.chain().store().state_history_floor(), floor);
    assert!(crate::chain::snapshot_packages::package_written(
        &packages, end
    ));
    node.chain().store().note_package_anchors_read(end);
    grow_loaded(&mut node, &fixture.owner, &mut coins, end + 46);
    assert!(node.chain().store().state_history_floor() > floor);
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
    let _ = std::fs::remove_dir_all(&packages);
}
