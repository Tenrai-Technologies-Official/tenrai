use super::*;
use crate::chain::engine::tests::directory;

fn packages(label: &str, heights: &[u64]) -> PathBuf {
    let root = directory(label);
    fs::create_dir_all(&root).unwrap();
    for height in heights {
        fs::create_dir(root.join(package_name(*height))).unwrap();
    }
    root
}

#[test]
fn newer_unbridged_exports_do_not_displace_the_last_usable_package() {
    let root = packages("package-prune-usable", &[10, 20, 30, 40]);
    let (kept, removed) = prune_packages(&root, 2, Some(10)).unwrap();
    assert_eq!(kept, vec![40, 30, 10]);
    assert_eq!(removed, vec![20]);
    for height in [10, 30, 40] {
        assert!(package_written(&root, height));
    }
    // Publication of a replacement makes the older directory reclaimable next pass.
    let (_, removed) = prune_packages(&root, 2, Some(40)).unwrap();
    assert_eq!(removed, vec![10]);
    assert!(!package_written(&root, 10));
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_pruned_provider_holds_one_usable_package_beside_a_newer_export() {
    let root = packages("package-prune-pruned-usable", &[10, 20, 30]);
    let (_, removed) = prune_packages(&root, 1, Some(10)).unwrap();
    assert_eq!(removed, vec![20]);
    assert!(package_written(&root, 10));
    assert!(package_written(&root, 30));
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_failed_directory_publication_keeps_the_previous_usable_directory() {
    let root = packages("package-publication-failure", &[10, 20]);
    let stage = root.join("staging");
    fs::create_dir(&stage).unwrap();
    assert!(
        tenrai_platform::install_directory_durably(&stage, &root.join(package_name(20))).is_err()
    );
    assert!(package_written(&root, 10));
    assert!(package_written(&root, 20));
    assert!(stage.is_dir());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn new_packages_do_not_delete_bounded_active_final_phase_packages() {
    let root = packages("package-prune-active-transfer", &[10, 20, 30, 40, 50]);
    let (kept, removed) = prune_packages_with_transfers(&root, 1, Some(40), &[10, 20]).unwrap();
    assert_eq!(kept, vec![50, 40, 20, 10]);
    assert_eq!(removed, vec![30]);
    let (_, removed) = prune_packages_with_transfers(&root, 1, Some(50), &[]).unwrap();
    assert_eq!(removed, vec![40, 20, 10]);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn an_epoch_end_a_restart_passed_by_is_due_until_its_package_is_written() {
    use crate::chain::engine::{CutEngine, tests::seats};
    use crate::chain::snapshot_bridge_tests::{DAY_CUTS, grow, short_day_manifest};

    let manifest = short_day_manifest();
    let path = directory("missed-package");
    let root = directory("missed-package-packages");
    let mut engine = CutEngine::new(ChainStore::open(&path, &manifest).unwrap(), seats()).unwrap();
    grow(&mut engine, DAY_CUTS + 3);
    let chain = engine.chain().clone();
    let end =
        crate::chain::snapshot_bridges::newest_bridge_target(chain.rules(), DAY_CUTS + 3).unwrap();
    assert_eq!(end, DAY_CUTS - 1);
    let due = missed_package_end(&chain, &root, end).expect("the package of the end is due");
    let locator = chain
        .store()
        .finalized_locator_at(chain.genesis(), chain.rules(), end)
        .unwrap()
        .unwrap();
    assert_eq!(
        (due.height(), due.cut_id(), due.state_root()),
        (end, locator.cut_id(), locator.state_root())
    );
    let written = export_snapshot_package(&chain, due, &root, &|| false)
        .unwrap()
        .unwrap();
    assert!(missed_package_end(&chain, &root, end).is_none());

    // A node that started from that package has no package of it to write.
    let package = BootstrapBundlePackage::open(
        &written,
        chain.genesis(),
        chain.rules(),
        bootstrap_package_limits().unwrap(),
    )
    .unwrap();
    let checkpoint =
        tenrai_traidag::TrustedFinalizedCheckpoint::for_test(chain.genesis().genesis_id(), due);
    let recovery = package
        .verify(checkpoint, &[], snapshot_semantic_limits().unwrap())
        .unwrap();
    let (rules, genesis) = manifest.build().unwrap();
    let restored = ChainStore::restore_from_verified_snapshot(
        directory("missed-package-restored"),
        rules,
        genesis,
        crate::StorageConfig::default(),
        recovery,
    )
    .unwrap();
    assert!(
        missed_package_end(&restored, &directory("missed-package-restored-root"), end).is_none()
    );
}

#[test]
fn a_node_that_stops_ends_its_package_export_and_writes_it_again_after_the_restart() {
    use crate::chain::engine::{CutEngine, tests::seats};
    use crate::chain::snapshot_bridge_tests::{DAY_CUTS, grow, short_day_manifest};

    let manifest = short_day_manifest();
    let path = directory("stopped-package");
    let root = directory("stopped-package-packages");
    let mut engine = CutEngine::new(ChainStore::open(&path, &manifest).unwrap(), seats()).unwrap();
    grow(&mut engine, DAY_CUTS + 3);
    let chain = engine.chain().clone();
    let end =
        crate::chain::snapshot_bridges::newest_bridge_target(chain.rules(), DAY_CUTS + 3).unwrap();
    let due = missed_package_end(&chain, &root, end).expect("the package of the end is due");
    let nothing_staged = |root: &Path| fs::symlink_metadata(staging_root(root).unwrap()).is_err();

    // The node stops while the export walks the maps of the state.
    let stopping = chain.clone();
    chain
        .store()
        .pause_package_after_view_for_test(Box::new(move || stopping.stop_whole_state_walks()));
    let error = export_snapshot_package(&chain, due, &root, &|| false).unwrap_err();
    assert!(error.to_string().contains("the node stops"), "{error}");
    assert!(
        !package_written(&root, end),
        "nothing unfinished is published"
    );
    assert!(
        nothing_staged(&root),
        "the staged part of the package is gone"
    );
    assert!(
        chain
            .store()
            .package_export_hold()
            .unwrap()
            .is_some_and(|hold| hold.locator().height() == end),
        "the hold keeps what the export reads for the restart"
    );
    // An export that starts while the node stops ends before it writes anything.
    let error = export_snapshot_package(&chain, due, &root, &|| false).unwrap_err();
    assert!(error.to_string().contains("the node stops"), "{error}");
    assert!(!package_written(&root, end) && nothing_staged(&root));
    // Cuts are still installed while the walks stay stopped.
    grow(&mut engine, DAY_CUTS + 5);

    // After the restart the package is due again and written whole.
    drop((engine, chain));
    let chain = ChainStore::open(&path, &manifest).unwrap();
    let due = missed_package_end(&chain, &root, end).expect("the package is due again");
    let written = export_snapshot_package(&chain, due, &root, &|| false)
        .unwrap()
        .expect("the package is written");
    BootstrapBundlePackage::open(
        &written,
        chain.genesis(),
        chain.rules(),
        bootstrap_package_limits().unwrap(),
    )
    .unwrap();
    assert!(package_written(&root, end) && nothing_staged(&root));
    assert!(missed_package_end(&chain, &root, end).is_none());
    assert_eq!(
        chain.store().package_export_hold().unwrap(),
        None,
        "the hold goes with the package written whole"
    );
}

#[test]
fn a_disk_short_of_room_stops_the_package_export_and_takes_back_its_staging() {
    use crate::chain::engine::{CutEngine, tests::seats};
    use crate::chain::snapshot_bridge_tests::{DAY_CUTS, grow, short_day_manifest};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let manifest = short_day_manifest();
    let path = directory("short-of-room-package");
    let root = directory("short-of-room-package-packages");
    let mut engine = CutEngine::new(ChainStore::open(&path, &manifest).unwrap(), seats()).unwrap();
    grow(&mut engine, DAY_CUTS + 3);
    let chain = engine.chain().clone();
    let end =
        crate::chain::snapshot_bridges::newest_bridge_target(chain.rules(), DAY_CUTS + 3).unwrap();
    let due = missed_package_end(&chain, &root, end).expect("the package of the end is due");

    // The disk runs short while the export walks the maps of the state.
    let (short, asked) = (
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
    );
    let (running_short, answered) = (Arc::clone(&short), Arc::clone(&asked));
    chain
        .store()
        .pause_package_after_view_for_test(Box::new(move || {
            running_short.store(true, Ordering::Release);
            let until = std::time::Instant::now() + Duration::from_secs(30);
            while !answered.load(Ordering::Acquire) && std::time::Instant::now() < until {
                std::thread::sleep(Duration::from_millis(10));
            }
            std::thread::sleep(ROOM_CHECK);
        }));
    let short_of_room = || {
        let short = short.load(Ordering::Acquire);
        asked.fetch_or(short, Ordering::AcqRel);
        short
    };
    let error = export_snapshot_package(&chain, due, &root, &short_of_room).unwrap_err();
    assert!(
        matches!(error, SnapshotPackageExportError::ShortOfRoom),
        "{error}"
    );
    assert!(
        !package_written(&root, end),
        "nothing unfinished is published"
    );
    assert!(
        fs::symlink_metadata(staging_root(&root).unwrap()).is_err(),
        "the staged part of the package is gone"
    );
    assert_eq!(
        chain.store().package_export_hold().unwrap(),
        None,
        "the hold goes, so the store releases the states the export kept"
    );

    // Cuts go on, and with room again the package is written whole.
    grow(&mut engine, DAY_CUTS + 5);
    short.store(false, Ordering::Release);
    let written = export_snapshot_package(&chain, due, &root, &short_of_room)
        .unwrap()
        .expect("the package is written");
    BootstrapBundlePackage::open(
        &written,
        chain.genesis(),
        chain.rules(),
        bootstrap_package_limits().unwrap(),
    )
    .unwrap();
    assert!(package_written(&root, end));
    assert!(missed_package_end(&chain, &root, end).is_none());
}
