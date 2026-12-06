use super::*;
use crate::StoreIdentity;
use crate::rocks::schema;
use crate::rocks::test_support::{remove_test_directory, test_directory};
use rocksdb::WriteBatch;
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

    let read = store.preload_shallow_trie(&roots, &AtomicBool::new(false));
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
            .preload_shallow_trie(&roots, &AtomicBool::new(false))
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
    let read = store.preload_shallow_trie(&roots, &AtomicBool::new(true));
    assert_eq!((read.nodes, read.complete), (0, false));

    // Room for about forty nodes: the preload stops short of it, so nothing it read is dropped.
    store.nodes().reshape_shallow_for_test(40 * 300, 18);
    let read = store.preload_shallow_trie(&roots, &AtomicBool::new(false));
    assert!(!read.complete);
    let cache = store.nodes().try_state().unwrap();
    assert_eq!(cache.shallow_resets, 0);
    assert!(cache.shallow_entries > 10, "{cache:?}");

    store.stop_whole_state_walks();
    store.nodes().reshape_shallow_for_test(64 * 1024 * 1024, 18);
    let read = store.preload_shallow_trie(&roots, &AtomicBool::new(false));
    assert_eq!(
        (read.nodes, read.complete),
        (0, false),
        "a stopping node reads nothing"
    );
    drop(store);
    remove_test_directory(path);
}
