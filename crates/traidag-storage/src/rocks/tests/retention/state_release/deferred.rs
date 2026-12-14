//! Old releases expired between installs, by the job or by a test in its place, against a chain
//! whose installs expire them: the same cuts leave the same nodes and records, every kept state
//! reads back whole, and the job hands expiry back when it cannot go on.

use super::*;
use crate::rocks::archive_checkpoint::ARCHIVE_VERIFICATION_CHECKPOINT_KEY;
use std::path::PathBuf;

/// What a store holds of the state history: the key of every node, every release record, the
/// cursor, the floor and whether it still claims to hold every state.
#[derive(Debug, Eq, PartialEq)]
struct History {
    nodes: BTreeSet<Vec<u8>>,
    releases: BTreeMap<Vec<u8>, Vec<u8>>,
    cursor: u64,
    floor: u64,
    archive: bool,
}

fn history(chain: &Chain) -> History {
    let store = chain.store();
    let nodes = store
        .db
        .iterator_cf(
            &store.cf(schema::CF_STATE_NODE).unwrap(),
            IteratorMode::Start,
        )
        .map(|entry| entry.unwrap().0.to_vec())
        .collect();
    let releases = store
        .db
        .iterator_cf(
            &store.cf(schema::CF_STATE_RELEASE).unwrap(),
            IteratorMode::Start,
        )
        .map(|entry| {
            let (key, value) = entry.unwrap();
            (key.to_vec(), value.to_vec())
        })
        .collect();
    History {
        nodes,
        releases,
        cursor: store.release_cursor().unwrap(),
        floor: store.state_history_floor(),
        archive: store.read_archive_checkpoint().unwrap().is_some(),
    }
}

/// Every node of the state at `height` reads back from the disk as the chain built it, so the
/// state's root still stands for it.
fn reads_back(chain: &Chain, height: u64) -> bool {
    chain.nodes_at(height).into_iter().all(|id| {
        chain
            .store()
            .get_value(schema::CF_STATE_NODE, id.as_bytes())
            .unwrap()
            .as_deref()
            == chain.built.node_bytes(id)
    })
}

/// Every state from the floor to the head reads back whole, and no node gone from the disk is
/// still in the shallow part of the node cache, the one part nothing else ages out.
fn kept_states_read_back(chain: &Chain) {
    for height in chain.store().state_history_floor()..=chain.height() {
        assert!(
            reads_back(chain, height),
            "the state at {height} lost a node"
        );
    }
    for height in 0..=chain.height() {
        for id in chain.nodes_at(height) {
            if !chain.stored(id) {
                assert!(
                    !chain.store().nodes().holds_shallow(id),
                    "a node gone from the disk is still in the shallow part of the cache"
                );
            }
        }
    }
}

fn same_history(inline: &Chain, deferred: &Chain, when: &str) {
    same_nodes(inline, deferred, when);
    let (a, b) = (history(inline), history(deferred));
    let differing = a
        .releases
        .iter()
        .filter(|(key, value)| b.releases.get(*key) != Some(value))
        .count()
        + b.releases
            .keys()
            .filter(|key| !a.releases.contains_key(*key))
            .count();
    assert_eq!(differing, 0, "{when}: release records differ");
}

/// The same nodes, cursor, floor and claim, and whole kept states on both sides; the take-back
/// records may differ where one side's releases were pending longer.
fn same_nodes(inline: &Chain, deferred: &Chain, when: &str) {
    let (a, b) = (history(inline), history(deferred));
    assert!(
        a.nodes == b.nodes && (a.cursor, a.floor, a.archive) == (b.cursor, b.floor, b.archive),
        "{when}: {} nodes only inline, {} only deferred; cursor {} / {}, floor {} / {}, \
         archive {} / {}",
        a.nodes.difference(&b.nodes).count(),
        b.nodes.difference(&a.nodes).count(),
        a.cursor,
        b.cursor,
        a.floor,
        b.floor,
        a.archive,
        b.archive
    );
    kept_states_read_back(inline);
    kept_states_read_back(deferred);
}

/// A chain whose installs expire old releases and one that leaves them to the job, which the
/// tests run in its place in parts of `deletes`.
fn pair(name: &str, deletes: usize) -> ([PathBuf; 2], [Chain; 2]) {
    let paths = [
        test_directory(&format!("{name}-inline")),
        test_directory(&format!("{name}-deferred")),
    ];
    let mut chains = paths.each_ref().map(|path| Chain::open(path));
    chains[1].deferred = true;
    chains[1].store().defer_state_expiry_for_test(deletes);
    for chain in &chains {
        chain.store().keep_recent_state_history_for_test();
    }
    (paths, chains)
}

fn remove(paths: [PathBuf; 2], chains: [Chain; 2]) {
    drop(chains);
    for path in paths {
        remove_test_directory(path);
    }
}

fn first_cut(chain: &mut Chain) {
    chain.cut(
        (&(0..64).collect::<Vec<_>>(), &[]),
        (&(0..16).collect::<Vec<_>>(), &[]),
    );
}

/// A cut that changes only block statuses, then a floor one below the head.
fn quiet_cut(chain: &mut Chain, step: u64) {
    chain.cut((&[], &[]), (&[step], &[step - 3]));
    let height = chain.height();
    chain.store().retain_state_history_from(height - 1, 0);
}

/// Expires heights with the job until the cursor stands at `height`.
fn expire_up_to(store: &TraiDagStore, height: u64) {
    while store.release_cursor().unwrap() < height {
        assert!(store.expire_height_for_test(&mut |_| true));
    }
    assert_eq!(store.release_cursor().unwrap(), height);
}

#[test]
fn releases_expired_between_installs_leave_exactly_what_installs_leave() {
    for precheck in [false, true] {
        let name = if precheck {
            "state-release-exact-checked"
        } else {
            "state-release-exact"
        };
        let (paths, mut chains) = pair(name, 5);
        for chain in &mut chains {
            chain.precheck = precheck;
            first_cut(chain);
        }
        same_history(&chains[0], &chains[1], "after the first cut");
        for step in 0..16 {
            if step == 8 {
                // Repeat the check after reopening the store.
                for (chain, path) in chains.iter_mut().zip(&paths) {
                    chain.reopen(path);
                    chain.store().keep_recent_state_history_for_test();
                }
                chains[1].store().defer_state_expiry_for_test(5);
                same_history(&chains[0], &chains[1], "after the restart");
            }
            for chain in &mut chains {
                chain.busy_cuts(step, 1, 3);
            }
            same_history(&chains[0], &chains[1], &format!("after busy cut {step}"));
        }
        assert!(chains[0].store().state_history_floor() > 3);
        remove(paths, chains);
    }
}

#[test]
fn an_install_between_two_parts_keeps_the_nodes_it_writes_again() {
    let (paths, mut chains) = pair("state-release-install-between-parts", 1);
    chains[1].holding = true;
    for chain in &mut chains {
        chain.cut((&(0..32).collect::<Vec<_>>(), &[]), (&[0], &[]));
        chain.cut((&[500], &[]), (&[1], &[]));
        // The release at 3 names the path to 500.
        chain.cut((&[], &[500]), (&[2], &[]));
        for step in 3..8 {
            quiet_cut(chain, step);
        }
    }
    let store = chains[1].store().clone();
    expire_up_to(&store, 3);
    let mut installed = false;
    {
        let deferred = &mut chains[1];
        // After the first part of height 3, an install writes the path to 500 again.
        assert!(store.expire_height_for_test(&mut |parts| {
            if parts == 1 {
                deferred.install((&[500], &[]), (&[8], &[5]));
                installed = true;
            }
            true
        }));
        assert!(installed);
        let head = deferred.height();
        assert!(
            reads_back(deferred, head),
            "the job deleted a node the install wrote again"
        );
        deferred.store().retain_state_history_from(head - 1, 0);
        deferred.store().expire_deferred_for_test();
        deferred.holding = false;
    }
    chains[0].cut((&[500], &[]), (&[8], &[5]));
    let head = chains[0].height();
    chains[0].store().retain_state_history_from(head - 1, 0);
    for step in 9..14 {
        for chain in &mut chains {
            quiet_cut(chain, step);
        }
    }
    same_history(
        &chains[0],
        &chains[1],
        "after the install between two parts",
    );
    assert!(chains[1].utxos_complete(chains[1].height()));
    drop(store);
    remove(paths, chains);
}

#[test]
fn a_take_back_between_two_parts_keeps_its_record() {
    let (paths, mut chains) = pair("state-release-take-back-between-parts", 1);
    chains[1].holding = true;
    for chain in &mut chains {
        chain.cut((&(0..32).collect::<Vec<_>>(), &[]), (&[0], &[]));
        chain.cut((&[500], &[]), (&[1], &[]));
        chain.cut((&[], &[500]), (&[2], &[]));
        // Written again at 4, so height 4 records the take-back of the path to 500 ...
        chain.cut((&[500], &[]), (&[3], &[]));
        // ... and released again at 5.
        chain.cut((&[], &[500]), (&[4], &[]));
        for step in 5..10 {
            quiet_cut(chain, step);
        }
    }
    let store = chains[1].store().clone();
    expire_up_to(&store, 4);
    let mut installed = false;
    {
        let deferred = &mut chains[1];
        // An install between release batches can reacquire a path at height 4.
        // Keep those records for the release at 5.
        assert!(store.expire_height_for_test(&mut |parts| {
            if parts == 1 {
                deferred.install((&[500], &[]), (&[10], &[7]));
                installed = true;
            }
            true
        }));
        assert!(installed);
        let head = deferred.height();
        deferred.store().retain_state_history_from(head - 1, 0);
        deferred.store().expire_deferred_for_test();
        assert!(store.release_cursor().unwrap() > 5);
        assert!(
            reads_back(deferred, head),
            "a take-back record went with the height before it"
        );
        deferred.holding = false;
    }
    chains[0].cut((&[500], &[]), (&[10], &[7]));
    let head = chains[0].height();
    chains[0].store().retain_state_history_from(head - 1, 0);
    for step in 11..16 {
        for chain in &mut chains {
            quiet_cut(chain, step);
        }
    }
    same_history(
        &chains[0],
        &chains[1],
        "after the take-back between two parts",
    );
    drop(store);
    remove(paths, chains);
}

#[test]
fn a_crash_between_two_parts_leaves_a_store_that_goes_on_like_one_without() {
    for job_after_restart in [true, false] {
        let name = if job_after_restart {
            "state-release-crash-job"
        } else {
            "state-release-crash-installs"
        };
        let (paths, mut chains) = pair(name, 3);
        chains[1].holding = true;
        for chain in &mut chains {
            first_cut(chain);
            chain.busy_cuts(0, 8, 2);
        }
        let store = chains[1].store().clone();
        let before = history(&chains[1]);
        assert!(before.cursor <= before.floor, "heights are due");

        assert!(!store.expire_height_for_test(&mut |parts| parts < 2));
        let after = history(&chains[1]);
        assert_eq!(
            after.cursor, before.cursor,
            "the cursor went before the last part"
        );
        assert!(after.nodes.is_subset(&before.nodes) && after.nodes.len() < before.nodes.len());
        drop(store);
        chains[1].reopen(&paths[1]);
        chains[1].store().keep_recent_state_history_for_test();
        kept_states_read_back(&chains[1]);
        assert_eq!(history(&chains[1]), after, "the parts outlast the restart");
        if job_after_restart {
            chains[1].store().defer_state_expiry_for_test(3);
            assert_eq!(
                chains[1].store().expire_deferred_for_test(),
                0,
                "nothing expires before an install hands over its context"
            );
            chains[1].holding = false;
        } else {
            chains[1].deferred = false;
        }
        for step in 8..14 {
            for chain in &mut chains {
                chain.busy_cuts(step, 1, 2);
            }
        }
        same_history(&chains[0], &chains[1], "after the crash");
        remove(paths, chains);
    }
}

#[test]
fn a_pin_holds_the_floor_while_the_job_expires() {
    let (paths, mut chains) = pair("state-release-pin-deferred", 2);
    for chain in &mut chains {
        first_cut(chain);
        chain.busy_cuts(0, 2, 1);
    }
    let stores = chains.each_ref().map(|chain| chain.store().clone());
    let pins = stores
        .each_ref()
        .map(|store| store.pin_state_history(2).unwrap());
    for step in 2..10 {
        for chain in &mut chains {
            chain.busy_cuts(step, 1, 1);
        }
        same_history(&chains[0], &chains[1], &format!("pinned, busy cut {step}"));
    }
    for chain in &chains {
        assert_eq!(chain.store().state_history_floor(), 2);
        for height in 2..=chain.height() {
            assert!(reads_back(chain, height), "the pinned state at {height}");
        }
    }
    drop(pins);
    for step in 10..13 {
        for chain in &mut chains {
            chain.busy_cuts(step, 1, 1);
        }
        same_history(
            &chains[0],
            &chains[1],
            &format!("unpinned, busy cut {step}"),
        );
    }
    let floor = chains[1].store().state_history_floor();
    assert!(floor > 2);
    assert!(!chains[1].complete(2));
    assert!(matches!(
        chains[1].store().pin_state_history(floor - 1),
        Err(StateHistoryError::Released { height, floor: kept }) if height == floor - 1 && kept == floor
    ));
    drop(stores);
    remove(paths, chains);
}

/// Due heights past which the job hands expiry back in the tests that go past it, far fewer than
/// a node allows so that they take few cuts.
const DUE_LIMIT: u64 = 16;

fn limit_due(chains: &[Chain; 2]) {
    for chain in chains {
        chain.store().limit_due_heights_for_test(DUE_LIMIT);
    }
}

fn drain_cut(chains: &mut [Chain; 2], step: &mut u64) {
    let before = chains[1].store().state_history_floor();
    for chain in chains.iter_mut() {
        quiet_cut(chain, *step);
    }
    *step += 1;
    let floor = chains[1].store().state_history_floor();
    assert!(
        floor <= before + 2,
        "the floor went from {before} to {floor} in one install"
    );
    assert_eq!(chains[0].store().state_history_floor(), floor);
    assert_eq!(chains[1].store().deferred_expiry_handed_back(), None);
}

/// Once a hold over more heights than the job may have due goes, the floor follows in steps,
/// through a restart and a newer pin, and the job keeps expiry.
#[test]
fn a_hold_past_the_due_limit_drains_in_steps() {
    let (paths, mut chains) = pair("state-release-long-hold", 64);
    limit_due(&chains);
    for chain in &mut chains {
        first_cut(chain);
    }
    let stores = chains.each_ref().map(|chain| chain.store().clone());
    let pins = stores
        .each_ref()
        .map(|store| store.pin_state_history(1).unwrap());
    let mut step = 16;
    while chains[0].height() < 40 {
        for chain in &mut chains {
            quiet_cut(chain, step);
        }
        step += 1;
    }
    assert_eq!(chains[1].store().state_history_floor(), 1);
    drop(pins);
    drop(stores);
    for _ in 0..6 {
        drain_cut(&mut chains, &mut step);
    }
    let floor = chains[1].store().state_history_floor();
    assert!(floor > 1, "the floor stayed at the hold");
    for (chain, path) in chains.iter_mut().zip(&paths) {
        chain.reopen(path);
        chain.store().keep_recent_state_history_for_test();
    }
    chains[1].store().defer_state_expiry_for_test(64);
    limit_due(&chains);
    assert_eq!(chains[1].store().state_history_floor(), floor);
    for _ in 0..4 {
        drain_cut(&mut chains, &mut step);
    }
    let newer = chains[1].store().state_history_floor() + 8;
    let stores = chains.each_ref().map(|chain| chain.store().clone());
    let pins = stores
        .each_ref()
        .map(|store| store.pin_state_history(newer).unwrap());
    for _ in 0..6 {
        drain_cut(&mut chains, &mut step);
    }
    assert_eq!(chains[1].store().state_history_floor(), newer);
    drop(pins);
    drop(stores);
    let mut installs = 0;
    while chains[1].store().state_history_floor() + 2 < chains[1].height() {
        drain_cut(&mut chains, &mut step);
        installs += 1;
    }
    assert!(installs > 20, "the rest went in {installs} installs");
    same_history(&chains[0], &chains[1], "after the hold");
    remove(paths, chains);
}

/// A cut that changes no state, so its height holds no release, then a floor one below the head.
fn still_cut(chain: &mut Chain) {
    chain.cut((&[], &[]), (&[], &[]));
    let height = chain.height();
    chain.store().retain_state_history_from(height - 1, 0);
}

/// A release far above the cursor with only empty heights before it: once the hold below goes,
/// the install moves the cursor up to it and leaves two heights due, and a pin among the empty
/// heights keeps the cursor one past the floor.
#[test]
fn a_release_behind_empty_heights_leaves_two_heights_due() {
    let (paths, mut chains) = pair("state-release-sparse", 64);
    limit_due(&chains);
    for chain in &mut chains {
        first_cut(chain);
    }
    let stores = chains.each_ref().map(|chain| chain.store().clone());
    let pins = stores
        .each_ref()
        .map(|store| store.pin_state_history(1).unwrap());
    for chain in &mut chains {
        while chain.height() < 29 {
            still_cut(chain);
        }
        quiet_cut(chain, 16);
        while chain.height() < 60 {
            still_cut(chain);
        }
    }
    drop(pins);
    chains[1].holding = true;
    for chain in &mut chains {
        still_cut(chain);
    }
    for chain in &chains {
        assert_eq!(chain.store().state_history_floor(), 31);
    }
    assert_eq!(chains[1].store().release_cursor().unwrap(), 30);
    chains[1].holding = false;
    chains[1].store().expire_deferred_for_test();
    same_history(&chains[0], &chains[1], "after the first gap");

    let pins = stores
        .each_ref()
        .map(|store| store.pin_state_history(31).unwrap());
    for chain in &mut chains {
        while chain.height() < 70 {
            still_cut(chain);
        }
        quiet_cut(chain, 17);
        while chain.height() < 110 {
            still_cut(chain);
        }
    }
    let inside = stores
        .each_ref()
        .map(|store| store.pin_state_history(50).unwrap());
    drop(pins);
    chains[1].holding = true;
    for chain in &mut chains {
        still_cut(chain);
    }
    for chain in &chains {
        assert_eq!(chain.store().state_history_floor(), 50);
        assert_eq!(chain.store().release_cursor().unwrap(), 51);
    }
    drop(inside);
    drop(stores);
    for chain in &mut chains {
        still_cut(chain);
    }
    assert_eq!(chains[1].store().state_history_floor(), 72);
    assert_eq!(chains[1].store().release_cursor().unwrap(), 71);
    chains[1].holding = false;
    chains[1].store().expire_deferred_for_test();
    for chain in &mut chains {
        still_cut(chain);
    }
    assert_eq!(chains[1].store().deferred_expiry_handed_back(), None);
    same_history(&chains[0], &chains[1], "after the second gap");
    remove(paths, chains);
}

#[test]
fn a_job_on_its_own_thread_catches_up_and_hands_expiry_back_when_it_stops() {
    let paths = [
        test_directory("state-release-inline-thread"),
        test_directory("state-release-thread"),
    ];
    let mut chains = paths.each_ref().map(|path| Chain::open(path));
    let job = chains[1].store().defer_state_expiry();
    for chain in &mut chains {
        chain.store().keep_recent_state_history_for_test();
        first_cut(chain);
        chain.busy_cuts(0, 12, 3);
    }
    let caught_up = |chains: &[Chain; 2]| {
        (0..1_000).any(|_| {
            let same = history(&chains[0]) == history(&chains[1]);
            if !same {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            same
        })
    };
    assert!(caught_up(&chains), "the job did not catch up");
    same_history(&chains[0], &chains[1], "with the job on its thread");
    assert_eq!(job.handed_back(), None);
    // Installs resume inline expiry when the deferred job stops.
    drop(job);
    for chain in &mut chains {
        chain.busy_cuts(12, 4, 3);
    }
    same_history(&chains[0], &chains[1], "after the job stopped");
    remove(paths, chains);
}

#[test]
fn a_job_that_ends_hands_expiry_back_to_the_installs() {
    let paths = [
        test_directory("state-release-inline-ended"),
        test_directory("state-release-ended"),
    ];
    let mut chains = paths.each_ref().map(|path| Chain::open(path));
    let job = chains[1].store().defer_state_expiry();
    for chain in &mut chains {
        chain.store().keep_recent_state_history_for_test();
        first_cut(chain);
        chain.busy_cuts(0, 4, 3);
    }
    chains[1].store().end_deferred_expiry_for_test();
    assert!(
        (0..1_000).any(|_| {
            let ended = job.handed_back().is_some();
            if !ended {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            ended
        }),
        "the job never handed expiry back"
    );
    assert_eq!(job.handed_back(), Some("the job ended"));
    for chain in &mut chains {
        chain.busy_cuts(4, 8, 3);
    }
    same_nodes(&chains[0], &chains[1], "after the job ended");
    drop(job);
    remove(paths, chains);
}

#[test]
fn a_job_that_writes_nothing_while_heights_are_due_hands_expiry_back() {
    let (paths, mut chains) = pair("state-release-stalled", 8);
    // The job never runs.
    chains[1].holding = true;
    for chain in &mut chains {
        first_cut(chain);
    }
    let mut step = 0;
    while chains[1].store().deferred_expiry_handed_back().is_none() {
        assert!(step < 200, "the installs never took expiry back");
        for chain in &mut chains {
            chain.busy_cuts(step, 1, 1);
        }
        step += 1;
    }
    assert_eq!(
        chains[1].store().deferred_expiry_handed_back(),
        Some("the job wrote nothing while heights were due")
    );
    // Resume expiry from the deferred cursor until it catches up.
    for chain in &mut chains {
        chain.busy_cuts(step, 2, 1);
    }
    same_nodes(&chains[0], &chains[1], "after the job stalled");
    remove(paths, chains);
}

#[test]
fn the_first_part_that_deletes_nodes_ends_the_archive_claim() {
    let (paths, mut chains) = pair("state-release-archive-claim", 4);
    let claim = |chain: &Chain| {
        let store = chain.store();
        store
            .db
            .get_cf(
                &store.cf(schema::CF_META).unwrap(),
                ARCHIVE_VERIFICATION_CHECKPOINT_KEY,
            )
            .unwrap()
    };
    let genesis_claim = claim(&chains[1]).expect("a new store claims every state");
    chains[1].holding = true;
    for chain in &mut chains {
        first_cut(chain);
        chain.busy_cuts(0, 6, 1);
    }
    // The first install releases the claim in both stores.
    // The deferred job must release it again when its store reacquires the node.
    assert_eq!((claim(&chains[0]), claim(&chains[1])), (None, None));
    let store = chains[1].store().clone();
    store
        .db
        .put_cf(
            &store.cf(schema::CF_META).unwrap(),
            ARCHIVE_VERIFICATION_CHECKPOINT_KEY,
            &genesis_claim,
        )
        .unwrap();
    let before = history(&chains[1]);
    assert!(before.archive && before.cursor <= before.floor);
    // One part, then the job stops: the claim went with its first deleted node.
    store.expire_height_for_test(&mut |_| false);
    let after = history(&chains[1]);
    assert!(
        after.nodes.len() < before.nodes.len(),
        "the part deleted nodes"
    );
    assert!(
        !after.archive,
        "a node went, but the store still claims every state"
    );
    chains[1].holding = false;
    for chain in &mut chains {
        chain.busy_cuts(6, 3, 1);
    }
    same_history(&chains[0], &chains[1], "after the claim ended");
    drop(store);
    remove(paths, chains);
}

/// A store that began from a snapshot holds no release below it and no release cursor: its job
/// goes on instead of counting every height from genesis as due and handing expiry back.
#[test]
fn a_job_on_a_store_without_releases_below_it_goes_on() {
    let path = test_directory("state-release-from-a-snapshot");
    let mut chain = Chain::open(&path);
    chain.store().keep_recent_state_history_for_test();
    chain.store().limit_due_heights_for_test(DUE_LIMIT);
    first_cut(&mut chain);
    for step in 16..56 {
        quiet_cut(&mut chain, step);
    }
    let reached = chain.store().release_cursor().unwrap();
    assert!(reached > DUE_LIMIT, "the installs expired up to {reached}");
    chain.store().forget_release_cursor_for_test();
    chain.deferred = true;
    chain.store().defer_state_expiry_for_test(64);
    for step in 56..60 {
        quiet_cut(&mut chain, step);
    }
    assert_eq!(chain.store().deferred_expiry_handed_back(), None);
    assert!(chain.store().release_cursor().unwrap() >= reached);
    kept_states_read_back(&chain);
    drop(chain);
    remove_test_directory(path);
}
