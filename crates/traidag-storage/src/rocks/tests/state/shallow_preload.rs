use super::*;
use crate::StoreIdentity;
use crate::rocks::schema;
use crate::rocks::test_support::{remove_test_directory, test_directory};
use rocksdb::WriteBatch;
use std::collections::HashMap;
use tenrai_primitives::sha384_domain_hash;
use tenrai_traidag::patricia::maps::{BLOCK_STATUS_MAP, UTXO_MAP};
use tenrai_traidag::patricia::{Key, MapValue, MemoryNodeStore, StateMap};

const DOMAIN: &[u8] = b"TRAI_SHALLOW_PRELOAD_TEST";

fn key(index: u64) -> Key {
    *sha384_domain_hash(DOMAIN, &[&index.to_be_bytes()]).as_bytes()
}

/// A store holding two maps, the root of each, and every node of both with its bytes.
struct Maps {
    path: std::path::PathBuf,
    store: TraiDagStore,
    roots: [(PatriciaConfig, Hash384); 2],
    nodes: Vec<(Hash384, Vec<u8>)>,
}

/// A UTXO map of `utxos` and a block status map of `statuses` entries.
fn store_with_maps(label: &str, utxos: u64, statuses: u64) -> Maps {
    let path = test_directory(label);
    let identity =
        StoreIdentity::new(Hash384([1; 48]), Hash384([2; 48]), Hash384([3; 48])).unwrap();
    let store = TraiDagStore::open(&path, identity).unwrap();
    let mut nodes = Vec::new();
    let mut roots = Vec::new();
    for (config, count) in [(UTXO_MAP, utxos), (BLOCK_STATUS_MAP, statuses)] {
        let built = MemoryNodeStore::default();
        let mut overlay = StateMap::new(config).overlay(&built);
        for index in 0..count {
            overlay
                .put(
                    key(index),
                    MapValue::new(vec![7; 32], u128::from(index) + 1),
                )
                .unwrap();
        }
        let update = overlay.finish().unwrap();
        let map = StateMap::new(config).apply(&update).unwrap();
        nodes.extend(update.nodes().map(|(id, bytes)| (id, bytes.to_vec())));
        roots.push((config, map.root()));
    }
    let mut batch = WriteBatch::default();
    for (id, bytes) in &nodes {
        store
            .put_value(&mut batch, schema::CF_STATE_NODE, id.as_bytes(), bytes)
            .unwrap();
    }
    store.db.write(batch).unwrap();
    Maps {
        path,
        store,
        roots: [roots[0], roots[1]],
        nodes,
    }
}

/// The newest state of walks during which nothing changes: the roots they start from.
fn unchanged(roots: &[(PatriciaConfig, Hash384)]) -> impl Fn() -> Option<Vec<Hash384>> + Sync + '_ {
    move || Some(roots.iter().map(|(_, root)| *root).collect())
}

/// Every node under `root` with the depth of its place, from `nodes`.
fn places(
    config: PatriciaConfig,
    root: Hash384,
    nodes: &HashMap<Hash384, Vec<u8>>,
) -> HashMap<Hash384, u16> {
    let mut found = HashMap::new();
    let mut stack = vec![(([0; KEY_BYTES], 0), root)];
    while let Some((place, id)) = stack.pop() {
        if found.insert(id, place.1).is_none()
            && let Some(bytes) = nodes.get(&id)
        {
            stack.extend(nodes_below(config, id, bytes, place));
        }
    }
    found
}

/// A newer state of the UTXO map in `maps`, with 600 more entries, written to the store, and
/// the nodes of the older one it replaced, with the depths of their places.
fn newer_state(maps: &Maps) -> (Hash384, HashMap<Hash384, u16>, HashMap<Hash384, Vec<u8>>) {
    let (config, old_root) = maps.roots[0];
    let reader = maps.store.state_nodes();
    let old = StateMap::from_root(config, old_root);
    let mut overlay = old.overlay(&reader);
    for index in 10_000..10_600 {
        overlay
            .put(key(index), MapValue::new(vec![9; 32], u128::from(index)))
            .unwrap();
    }
    let update = overlay.finish().unwrap();
    let new_root = old.apply(&update).unwrap().root();
    let mut batch = WriteBatch::default();
    let mut nodes: HashMap<Hash384, Vec<u8>> = maps.nodes.iter().cloned().collect();
    for (id, bytes) in update.nodes() {
        maps.store
            .put_value(&mut batch, schema::CF_STATE_NODE, id.as_bytes(), bytes)
            .unwrap();
        nodes.insert(id, bytes.to_vec());
    }
    maps.store.db.write(batch).unwrap();
    let kept = places(config, new_root, &nodes);
    let released = places(config, old_root, &nodes)
        .into_iter()
        .filter(|(id, _)| !kept.contains_key(id))
        .collect();
    let new_nodes = kept
        .keys()
        .filter_map(|id| Some((*id, nodes.get(id)?.clone())))
        .collect();
    (new_root, released, new_nodes)
}

/// Deletes the released nodes whose places lie at `from` or deeper, as the store lets them go.
fn let_go(maps: &Maps, released: &HashMap<Hash384, u16>, from: u16) {
    let column = maps.store.cf(schema::CF_STATE_NODE).unwrap();
    let mut batch = WriteBatch::default();
    for (id, depth) in released {
        if *depth >= from {
            batch.delete_cf(&column, id.as_bytes());
        }
    }
    maps.store.db.write(batch).unwrap();
}

/// Asserts the shallow part holds every node of `nodes` down to `depth`.
fn holds_upper_nodes(store: &TraiDagStore, nodes: &HashMap<Hash384, Vec<u8>>, depth: u16) {
    let upper = nodes
        .iter()
        .filter(|(_, bytes)| node_depth(bytes).is_some_and(|at| at <= depth))
        .collect::<Vec<_>>();
    assert!(upper.len() > 64, "the map reaches below depth {depth}");
    for (id, _) in upper {
        assert!(
            store.nodes().holds_shallow(*id),
            "an upper node of the newest state was left out"
        );
    }
}

#[test]
fn an_empty_map_does_not_stop_preloading_the_next_map() {
    let Maps {
        path, store, roots, ..
    } = store_with_maps("empty-first-map", 0, 64);
    store.nodes().reshape_shallow_for_test(64 * 1024 * 1024, 6);
    assert_eq!(roots[0].1, UTXO_MAP.empty_root());
    let read = store.preload_shallow_trie(&roots, &unchanged(&roots), &AtomicBool::new(false));
    assert!(read.complete && read.nodes > 0, "{read:?}");
    assert!(store.nodes().holds_shallow(roots[1].1));
    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_released_root_can_become_empty_but_a_missing_current_root_still_stops_the_walk() {
    let Maps {
        path,
        store,
        mut roots,
        ..
    } = store_with_maps("released-first-map", 0, 64);
    store.nodes().reshape_shallow_for_test(64 * 1024 * 1024, 6);
    let latest = roots;
    roots[0].1 = Hash384([19; 48]);
    let stop = AtomicBool::new(false);
    let missing = store.preload_shallow_trie(&roots, &unchanged(&roots), &stop);
    assert!(!missing.complete);
    let released = store.preload_shallow_trie(&roots, &unchanged(&latest), &stop);
    assert!(released.complete && released.nodes > 0, "{released:?}");
    drop(store);
    remove_test_directory(path);
}

#[test]
fn every_map_is_read_down_to_the_shallow_depth_and_no_deeper() {
    let Maps {
        path,
        store,
        roots,
        nodes,
    } = store_with_maps("shallow-preload", 3_000, 500);
    let depth = 6;
    store
        .nodes()
        .reshape_shallow_for_test(64 * 1024 * 1024, depth);

    let read = store.preload_shallow_trie(&roots, &unchanged(&roots), &AtomicBool::new(false));
    assert!(read.complete);
    let upper = nodes
        .iter()
        .filter(|(_, bytes)| node_depth(bytes).is_some_and(|at| at <= depth))
        .collect::<Vec<_>>();
    assert!(upper.len() > 2 * 32, "both maps reach below depth {depth}");
    for (id, _) in &upper {
        assert!(
            store.nodes().holds_shallow(*id),
            "an upper node was left out"
        );
    }
    // What lies below the depth stays on disk, but for the nodes right under it that the walk meets.
    assert!(
        read.nodes < nodes.len() as u64 / 4,
        "read {} of {}",
        read.nodes,
        nodes.len()
    );

    // A second preload finds all it needs in memory.
    let before = store.nodes().reads();
    assert!(
        store
            .preload_shallow_trie(&roots, &unchanged(&roots), &AtomicBool::new(false))
            .complete
    );
    assert_eq!(store.nodes().reads().store_reads, before.store_reads);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_preload_ends_when_asked_and_before_the_shallow_part_would_start_over() {
    let Maps {
        path, store, roots, ..
    } = store_with_maps("shallow-preload-ends", 3_000, 0);
    let read = store.preload_shallow_trie(&roots, &unchanged(&roots), &AtomicBool::new(true));
    assert_eq!((read.nodes, read.complete), (0, false));

    // Room for about forty nodes: the preload stops short of it, so nothing it read is dropped.
    store.nodes().reshape_shallow_for_test(40 * 300, 18);
    let read = store.preload_shallow_trie(&roots, &unchanged(&roots), &AtomicBool::new(false));
    assert!(!read.complete);
    let cache = store.nodes().try_state().unwrap();
    assert_eq!(cache.shallow_resets, 0);
    assert!(cache.shallow_entries > 10, "{cache:?}");

    store.stop_whole_state_walks();
    store.nodes().reshape_shallow_for_test(64 * 1024 * 1024, 18);
    let read = store.preload_shallow_trie(&roots, &unchanged(&roots), &AtomicBool::new(false));
    assert_eq!(
        (read.nodes, read.complete),
        (0, false),
        "a stopping node reads nothing"
    );
    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_walk_that_outlasts_its_start_state_reads_the_newest_one() {
    let maps = store_with_maps("shallow-preload-newest", 3_000, 0);
    let (new_root, released, new_nodes) = newer_state(&maps);
    // The walk meets the start state's upper levels, then nodes the store let go.
    let_go(&maps, &released, 3);
    // Few enough places that one level after another reaches the depth; nothing the newer state
    // read stays in memory.
    let depth = 6;
    maps.store
        .nodes()
        .reshape_shallow_for_test(64 * 1024 * 1024, depth);

    let start = [maps.roots[0]];
    let read =
        maps.store
            .preload_shallow_trie(&start, &|| Some(vec![new_root]), &AtomicBool::new(false));
    assert!(read.complete, "{read:?}");
    assert!(read.replaced > 0, "{read:?}");
    holds_upper_nodes(&maps.store, &new_nodes, depth);
    let Maps { path, store, .. } = maps;
    drop(store);
    remove_test_directory(path);
}

#[test]
fn each_subtree_starts_from_the_newest_state() {
    let maps = store_with_maps("shallow-preload-subtrees", 3_000, 0);
    let (new_root, released, new_nodes) = newer_state(&maps);
    // The old state's upper levels are still there, its subtrees below them are gone.
    let_go(&maps, &released, 9);
    let depth = 10;
    maps.store
        .nodes()
        .reshape_shallow_for_test(64 * 1024 * 1024, depth);

    let start = [maps.roots[0]];
    let read =
        maps.store
            .preload_shallow_trie(&start, &|| Some(vec![new_root]), &AtomicBool::new(false));
    assert!(read.complete, "{read:?}");
    assert_eq!(
        read.replaced, 0,
        "no subtree reaches a node the store let go"
    );
    holds_upper_nodes(&maps.store, &new_nodes, depth);
    let Maps { path, store, .. } = maps;
    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_preload_beside_a_reading_cut_takes_turns_and_reads_the_same() {
    let alone = store_with_maps("shallow-preload-alone", 3_000, 500);
    let beside = store_with_maps("shallow-preload-beside", 3_000, 500);
    let depth = 6;
    for maps in [&alone, &beside] {
        maps.store
            .nodes()
            .reshape_shallow_for_test(64 * 1024 * 1024, depth);
    }
    let read_alone = alone.store.preload_shallow_trie(
        &alone.roots,
        &unchanged(&alone.roots),
        &AtomicBool::new(false),
    );
    let cut = beside.store.reading_for_a_cut();
    assert!(beside.store.walk_turn().takes_turns(), "a cut reads");
    let read_beside = beside.store.preload_shallow_trie(
        &beside.roots,
        &unchanged(&beside.roots),
        &AtomicBool::new(false),
    );
    drop(cut);
    assert!(read_alone.complete && read_beside.complete);
    assert_eq!(
        (read_beside.nodes, read_beside.bytes),
        (read_alone.nodes, read_alone.bytes)
    );
    holds_upper_nodes(
        &beside.store,
        &beside.nodes.iter().cloned().collect(),
        depth,
    );
    for Maps { path, store, .. } in [alone, beside] {
        drop(store);
        remove_test_directory(path);
    }
}

#[test]
fn a_cut_that_begins_after_the_batch_was_chosen_leaves_only_the_reads_made_charged() {
    let Maps { path, store, .. } = store_with_maps("shallow-preload-switch", 10, 10);
    while store.walk_steps_back() {
        std::thread::sleep(Duration::from_millis(10));
    }
    let rate = u32::try_from(crate::rocks::cut_reads::WALK_READS_PER_SECOND).unwrap();
    let slot = |nodes: u64| Duration::from_secs(nodes) / rate;
    let (turn, take) = store.preload_turn(512);
    assert!(!turn.takes_turns());
    assert_eq!(take, 512, "no cut reads: the whole batch");
    drop(turn);
    let before = store.walk_pace.next_start();
    let cut = store.reading_for_a_cut();
    let (turn, take) = store.preload_turn(512);
    let returned = Instant::now();
    let after = store.walk_pace.next_start();
    assert!(turn.takes_turns());
    assert_eq!(take, BATCH_BESIDE_CUTS);
    let rounding = Duration::from_micros(1);
    assert!(
        after + rounding >= before + slot(16),
        "the reads made stay charged"
    );
    assert!(
        after <= returned + slot(16) + rounding,
        "the reads not made went back to the rate"
    );
    drop((turn, cut));
    drop(store);
    remove_test_directory(path);
}

#[test]
fn the_preload_reads_at_most_its_rate_and_earns_no_credit_while_it_waits_elsewhere() {
    let pace = Pace {
        per_second: 1_000,
        next: Mutex::new(Instant::now()),
    };
    let going = AtomicBool::new(false);
    let started = Instant::now();
    pace.take(200, &going);
    pace.take(200, &going);
    assert!(started.elapsed() >= Duration::from_millis(190));

    std::thread::sleep(Duration::from_millis(400));
    let after_a_pause = Instant::now();
    pace.take(100, &going);
    assert!(
        after_a_pause.elapsed() < Duration::from_millis(50),
        "a pause is not paid back"
    );
    pace.take(100, &going);
    assert!(after_a_pause.elapsed() >= Duration::from_millis(90));

    let stopped = AtomicBool::new(true);
    let asked = Instant::now();
    pace.take(10_000, &stopped);
    pace.take(10_000, &stopped);
    assert!(
        asked.elapsed() < Duration::from_millis(50),
        "a stop ends the wait"
    );
}
