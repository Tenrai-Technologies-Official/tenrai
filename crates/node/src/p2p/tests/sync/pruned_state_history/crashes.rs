use super::*;

/// A store restored from a snapshot checks its anchor each time it opens, so the anchor stays
/// through every cycle; all else below the floor goes.
#[test]
#[ignore = "acceptance: four short days; minutes in a release build"]
fn a_restored_store_keeps_its_anchor_through_the_cycles_and_opens_each_time() {
    let _guard = exclusive();
    let fixture = short_day_fixture();
    let path = directory("pruned-history-restored-source");
    let restored = directory("pruned-history-restored");
    let packages = directory("pruned-history-restored-packages");
    let storage = Kind::Pruned.storage();
    let limits = retention_limits().unwrap();
    let mut coins = vec![Coin {
        outpoint: fixture.outpoint,
        amount: fixture.amount,
        spendable: true,
    }];
    let mut node = engine(&path, &fixture, storage);
    node.advance().unwrap();
    grow_loaded(&mut node, &fixture.owner, &mut coins, SNAPSHOT_AT);
    drop(node);
    let chain = open(&path, &fixture);
    let anchor = chain.finalized_head().unwrap().height();
    let copy = restored_from_new_package(&chain, &fixture.manifest, storage, &packages, &restored);
    drop(chain);
    drop(copy);

    let mut last_cursor = 0;
    for cycle in 1..=CYCLES {
        let store = ChainStore::open_with_storage_mode(&restored, &fixture.manifest, storage)
            .unwrap_or_else(|error| panic!("cycle {cycle}: the store does not open: {error}"));
        let mut node = CutEngine::new(store, seats()).unwrap();
        node.keep_state_history_cuts(0);
        node.chain()
            .store()
            .keep_private_values_for_test(SHORT_VALUE_WINDOW);
        for _ in 0..CYCLE_CUTS {
            node.advance().unwrap();
        }
        drop(node);

        let chain = open(&restored, &fixture);
        passes_under(&chain, short_day_policy(), limits);
        let store = chain.store();
        let cursor = store.history_retirement_cursor().unwrap();
        if cycle > 1 {
            let gates = store
                .history_retirement_gates(chain.genesis(), chain.rules())
                .unwrap();
            assert!(
                cursor > last_cursor,
                "cycle {cycle}: the cursor stands at {cursor}: {gates}"
            );
        }
        assert!(
            store
                .raw_certified_cut_at(chain.genesis(), chain.rules(), anchor)
                .unwrap()
                .is_some(),
            "cycle {cycle}: the anchor at {anchor} went"
        );
        last_cursor = cursor;
    }
    assert!(
        last_cursor > anchor,
        "the retirement passed the anchor at {anchor}: {last_cursor}"
    );
    let _ = std::fs::remove_dir_all(&path);
    let _ = std::fs::remove_dir_all(&restored);
    let _ = std::fs::remove_dir_all(&packages);
}

/// Steps at which a restore has written its slot, but no journal names the slot yet: a crash here
/// must leave what was there before.
const BEFORE_THE_JOURNAL: [&str; 7] = [
    "sink-nodes",
    "sink-merged",
    "install-static",
    "install-nodes",
    "install-flushed",
    "install-committed",
    "slot-opened",
];

/// Steps after the journal: a crash here must lead to the whole new state.
const AFTER_THE_JOURNAL: [&str; 4] = [
    "journal-written",
    "before-activation",
    "slot-activated",
    "journal-cleared",
];

const CRASH_DIR: &str = "TENRAI_CRASH_DIR";

const CRASH_PACKAGE: &str = "TENRAI_CRASH_PACKAGE";

const CRASH_HEAD: &str = "TENRAI_CRASH_HEAD";

const CRASH_REPLACING: &str = "TENRAI_CRASH_REPLACING";

/// The height of the state a node holds when it is replaced in the crash test.
const HELD_AT: u64 = 20;

/// Steps of replacing a held state before the new one is cleared to take over: the held state
/// stays.
const HELD_STATE_STAYS: [&str; 9] = [
    "sink-nodes",
    "sink-merged",
    "install-static",
    "install-nodes",
    "install-flushed",
    "install-committed",
    "slot-opened",
    "journal-written",
    "caught-up",
];

/// Steps after that: the whole new state follows.
const NEW_STATE_FOLLOWS: [&str; 4] = [
    "authorized",
    "before-activation",
    "slot-activated",
    "journal-cleared",
];

fn restore_package(
    dir: &Path,
    package: &Path,
    head: tenrai_traidag::FinalizedHead,
    fixture: &FundedManifest,
) -> ChainStore {
    let (rules, genesis) = fixture.manifest.build().unwrap();
    let descriptor = genesis.descriptor();
    let package = BootstrapBundlePackage::open(
        package,
        descriptor,
        rules,
        bootstrap_package_limits().unwrap(),
    )
    .unwrap();
    let checkpoint = TrustedFinalizedCheckpoint::for_test(descriptor.genesis_id(), head);
    let mut session = ChainStore::begin_session(dir, rules, genesis).unwrap();
    session
        .stage_snapshot_package_for_test(
            Kind::Pruned.storage(),
            &package,
            checkpoint,
            snapshot_semantic_limits().unwrap(),
        )
        .unwrap()
        .activate_at_snapshot()
        .unwrap()
}

/// What a node that fell too far behind does: the new state is staged beside the one it holds,
/// which stays selected until the new one is whole and has caught up.
fn replace_from_package(
    dir: &Path,
    package: &Path,
    head: tenrai_traidag::FinalizedHead,
    fixture: &FundedManifest,
) -> ChainStore {
    let (rules, genesis) = fixture.manifest.build().unwrap();
    let descriptor = genesis.descriptor();
    let package = BootstrapBundlePackage::open(
        package,
        descriptor,
        rules,
        bootstrap_package_limits().unwrap(),
    )
    .unwrap();
    let checkpoint = TrustedFinalizedCheckpoint::for_test(descriptor.genesis_id(), head);
    let mut session = ChainStore::begin_session(dir, rules, genesis).unwrap();
    session
        .require_preserved_snapshot_recovery_target()
        .unwrap();
    let (chain, mut activation) = session
        .stage_snapshot_package_preserving_for_test(
            Kind::Pruned.storage(),
            &package,
            checkpoint,
            snapshot_semantic_limits().unwrap(),
        )
        .unwrap()
        .into_parts();
    activation
        .begin_catch_up(RecoveryTarget::from_head(head))
        .unwrap();
    tenrai_traidag_storage::crash_point("caught-up");
    activation.authorize_preserved_replacement(&chain).unwrap();
    tenrai_traidag_storage::crash_point("authorized");
    activation.activate_for_chain(&chain).unwrap();
    chain
}

/// The process the crash test ends; on its own it does nothing.
#[test]
#[ignore = "started by the crash test"]
fn restore_until_a_crash() {
    let Some(dir) = std::env::var_os(CRASH_DIR) else {
        return;
    };
    let package = std::env::var_os(CRASH_PACKAGE).unwrap();
    let head = hex::decode(std::env::var(CRASH_HEAD).unwrap()).unwrap();
    let head = tenrai_traidag::FinalizedHead::decode_record(&head)
        .unwrap()
        .into_head();
    if std::env::var_os(CRASH_REPLACING).is_some() {
        replace_from_package(
            Path::new(&dir),
            Path::new(&package),
            head,
            &funded_manifest(),
        );
    } else {
        restore_package(
            Path::new(&dir),
            Path::new(&package),
            head,
            &funded_manifest(),
        );
    }
    panic!("the crash point never came");
}

/// A process that restores `package` into `dir` and dies at `point`, as a crash would.
fn crash_at(
    point: &str,
    dir: &Path,
    package: &Path,
    head: tenrai_traidag::FinalizedHead,
    replacing: bool,
) {
    let mut process = std::process::Command::new(std::env::current_exe().unwrap());
    if replacing {
        process.env(CRASH_REPLACING, "1");
    }
    let status = process
        .args([
            "--ignored",
            "--exact",
            "p2p::pruned_state_history_tests::crashes::restore_until_a_crash",
            "--nocapture",
        ])
        .env("TENRAI_CRASH_AT", point)
        .env(CRASH_DIR, dir)
        .env(CRASH_PACKAGE, package)
        .env(CRASH_HEAD, hex::encode(head.encode()))
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap();
    assert_eq!(
        status.code(),
        Some(tenrai_traidag_storage::CRASH_EXIT_CODE),
        "{point}: no crash"
    );
}

/// The state of `head` is there in full: every map walks through all its nodes.
fn whole_state(chain: &ChainStore, head: tenrai_traidag::FinalizedHead, point: &str) {
    assert_eq!(chain.finalized_head().unwrap(), head, "{point}: the head");
    let view = chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())
        .unwrap();
    let state = view.state();
    let reader = view.state_nodes();
    let limits = tenrai_traidag::patricia::ValidationLimits { max_nodes: 1 << 24 };
    let utxos = tenrai_traidag::UtxoMap::from_root(state.utxo().root());
    utxos
        .validate_records(&reader, limits)
        .unwrap_or_else(|error| panic!("{point}: {error}"));
    assert_eq!(
        utxos.commitment(&reader).unwrap(),
        state.utxo(),
        "{point}: the outputs"
    );
    tenrai_traidag::KeyRegistry::from_root(state.key_registry_root())
        .validate_records(&reader, limits)
        .unwrap_or_else(|error| panic!("{point}: {error}"));
    tenrai_traidag::BlockStatus::from_root(state.block_status_root())
        .validate_records(&reader, limits)
        .unwrap_or_else(|error| panic!("{point}: {error}"));
    view.settlement_record()
        .unwrap_or_else(|error| panic!("{point}: {error}"));
    view.registration_queue()
        .unwrap_or_else(|error| panic!("{point}: {error}"));
    view.availability_queue()
        .unwrap_or_else(|error| panic!("{point}: {error}"));
    view.daa_record()
        .unwrap_or_else(|error| panic!("{point}: {error}"));
}

/// At any step of a restore a crash leaves the old state or the whole verified new one, never a
/// state in between, and the next start gets to the same head.
#[test]
fn a_crash_at_any_step_of_a_restore_leaves_the_old_state_or_the_whole_new_one() {
    let _guard = exclusive();
    let fixture = funded_manifest();
    let path = directory("restore-crash-source");
    let packages = directory("restore-crash-packages");
    let storage = Kind::Pruned.storage();
    let mut coins = vec![Coin {
        outpoint: fixture.outpoint,
        amount: fixture.amount,
        spendable: true,
    }];
    let mut node = engine(&path, &fixture, storage);
    node.advance().unwrap();
    grow_loaded(&mut node, &fixture.owner, &mut coins, SNAPSHOT_AT);
    drop(node);
    let chain = open(&path, &fixture);
    let head = chain.finalized_head().unwrap();
    let package = export_snapshot_package(&chain, head, &packages, &|| false)
        .unwrap()
        .unwrap();
    drop(chain);

    for point in BEFORE_THE_JOURNAL.iter().chain(&AFTER_THE_JOURNAL) {
        let before_the_journal = BEFORE_THE_JOURNAL.contains(point);

        // The next start finds one state or the other.
        let dir = directory(&format!("restore-crash-{point}"));
        crash_at(point, &dir, &package, head, false);
        let (rules, genesis) = fixture.manifest.build().unwrap();
        let mut session = ChainStore::begin_session(&dir, rules, genesis).unwrap();
        if let Some(chain) = session.open_completed_snapshot_activation(storage).unwrap() {
            assert!(
                !before_the_journal,
                "{point}: no journal names this slot yet"
            );
            whole_state(&chain, head, point);
        } else if let Some(staged) = session.resume_staged_snapshot_recovery(storage).unwrap() {
            assert!(
                !before_the_journal,
                "{point}: no journal names this slot yet"
            );
            whole_state(staged.chain_for_test(), head, point);
            let (chain, mut activation) = staged.into_parts();
            if activation.target().is_err() {
                let target = activation.anchor_target().unwrap();
                activation.begin_catch_up(target).unwrap();
            }
            activation.activate_for_chain(&chain).unwrap();
            whole_state(&chain, head, point);
        } else {
            let chain = session.open(storage).unwrap();
            if before_the_journal {
                assert_eq!(
                    chain.finalized_head().unwrap().height(),
                    0,
                    "{point}: a state in between became visible"
                );
            } else {
                whole_state(&chain, head, point);
            }
        }
        drop(session);
        let _ = std::fs::remove_dir_all(&dir);

        // And a node that has no state yet restores again over what the crash left.
        if before_the_journal {
            let dir = directory(&format!("restore-crash-again-{point}"));
            crash_at(point, &dir, &package, head, false);
            let chain = restore_package(&dir, &package, head, &fixture);
            whole_state(&chain, head, point);
            drop(chain);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
    let _ = std::fs::remove_dir_all(&path);
    let _ = std::fs::remove_dir_all(&packages);
}

/// A copy of a closed store, every file of it as private as its key file has to be.
pub(super) fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            let mut copy = tenrai_platform::create_private_file(&target).unwrap();
            let mut original = std::fs::File::open(entry.path()).unwrap();
            std::io::copy(&mut original, &mut copy).unwrap();
        }
    }
}

fn slots_left(dir: &Path) -> usize {
    std::fs::read_dir(dir.join("traidag.slots")).map_or(0, Iterator::count)
}

/// A node that holds a state and falls behind replaces it from a package. Wherever that breaks
/// off, the next start finds the held state whole, with nothing of the attempt left on disk, or
/// the whole new one; a state in between never shows.
#[test]
fn a_crash_while_a_held_state_is_replaced_leaves_it_or_the_whole_new_one() {
    let _guard = exclusive();
    let fixture = funded_manifest();
    let path = directory("replace-crash-source");
    let held = directory("replace-crash-held");
    let packages = directory("replace-crash-packages");
    let storage = Kind::Pruned.storage();
    let mut coins = vec![Coin {
        outpoint: fixture.outpoint,
        amount: fixture.amount,
        spendable: true,
    }];
    let mut node = engine(&path, &fixture, storage);
    let mut follower = CutEngine::new(open(&held, &fixture), Vec::new()).unwrap();
    follower
        .apply_certified_cut(node.advance_detailed().unwrap().payload)
        .unwrap();
    grow_loaded_with_follower(
        &mut node,
        &fixture.owner,
        &mut coins,
        HELD_AT,
        Some(&mut follower),
    );
    let held_head = node.chain().finalized_head().unwrap();
    drop(follower);
    grow_loaded(&mut node, &fixture.owner, &mut coins, SNAPSHOT_AT);
    drop(node);
    let chain = open(&path, &fixture);
    let head = chain.finalized_head().unwrap();
    let package = export_snapshot_package(&chain, head, &packages, &|| false)
        .unwrap()
        .unwrap();
    drop(chain);

    for point in HELD_STATE_STAYS {
        let dir = directory(&format!("replace-crash-{point}"));
        copy_tree(&held, &dir);
        crash_at(point, &dir, &package, head, true);
        let (rules, genesis) = fixture.manifest.build().unwrap();
        let mut session = ChainStore::begin_session(&dir, rules, genesis).unwrap();
        assert_eq!(
            session.automatic_snapshot_recovery_target().unwrap(),
            AutomaticSnapshotRecoveryTarget::Existing,
            "{point}: the start keeps the held store"
        );
        let chain = session.open(storage).unwrap();
        whole_state(&chain, held_head, point);
        assert_eq!(
            slots_left(&dir),
            0,
            "{point}: the attempt left a slot behind"
        );
        drop(chain);
        drop(session);

        // Retry once the interrupted attempt's slot has been cleared.
        let chain = replace_from_package(&dir, &package, head, &fixture);
        whole_state(&chain, head, point);
        drop(chain);
        let _ = std::fs::remove_dir_all(&dir);
    }

    for point in NEW_STATE_FOLLOWS {
        let dir = directory(&format!("replace-crash-{point}"));
        copy_tree(&held, &dir);
        crash_at(point, &dir, &package, head, true);
        let (rules, genesis) = fixture.manifest.build().unwrap();
        let mut session = ChainStore::begin_session(&dir, rules, genesis).unwrap();
        if let Some(chain) = session.open_completed_snapshot_activation(storage).unwrap() {
            whole_state(&chain, head, point);
        } else if let Some(staged) = session.resume_staged_snapshot_recovery(storage).unwrap() {
            let (chain, mut activation) = staged.into_parts();
            whole_state(&chain, head, point);
            activation.activate_for_chain(&chain).unwrap();
            whole_state(&chain, head, point);
        } else {
            let chain = session.open(storage).unwrap();
            whole_state(&chain, head, point);
        }
        drop(session);
        let (rules, genesis) = fixture.manifest.build().unwrap();
        let mut session = ChainStore::begin_session(&dir, rules, genesis).unwrap();
        let chain = session.open(storage).unwrap();
        whole_state(&chain, head, point);
        drop(chain);
        drop(session);
        let _ = std::fs::remove_dir_all(&dir);
    }
    let _ = std::fs::remove_dir_all(&path);
    let _ = std::fs::remove_dir_all(&held);
    let _ = std::fs::remove_dir_all(&packages);
}
