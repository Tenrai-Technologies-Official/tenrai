use super::*;
use std::{io::Write, time::Duration};

const INITIAL_KEYS: u64 = 6_144;
const INITIAL_KEYS_PER_CUT: u64 = 512;
const CHANGES_PER_MAP: u64 = 24;
const KEEP_CUTS: u64 = 512;
const CUTS: u64 = 4_096;
const STATUS_KEYS: u64 = 1 << 32;

fn sample_heap(phase: &str, height: u64) {
    let marker = format!("tenrai_heap_sample {phase}-{height}\n");
    std::io::stderr()
        .lock()
        .write_all(marker.as_bytes())
        .unwrap();
}

fn sample_state(chain: &Chain, phase: &str) {
    let store = chain.store();
    let state_node_property = |name| {
        store
            .rocks_column_property(schema::CF_STATE_NODE, name)
            .unwrap_or_default()
    };
    let (release_heights, release_ids) = {
        let releases = store.state_release_counts_for_measurement().unwrap();
        (
            releases.len(),
            releases.iter().map(|(_, ids)| ids).sum::<usize>(),
        )
    };
    eprintln!(
        "state_release phase={phase} height={} floor={} cursor={} release_heights={release_heights} release_ids={release_ids} state_cache_nodes={} state_cache_bytes={} rocks_block_cache={} rocks_memtables={}",
        chain.height(),
        store.state_history_floor(),
        store.release_cursor().unwrap(),
        store.nodes().len(),
        store.nodes().cached_bytes(),
        state_node_property("rocksdb.block-cache-usage"),
        state_node_property("rocksdb.size-all-mem-tables"),
    );
    sample_heap(phase, chain.height());
}

fn mutate(
    map: &mut StateMap,
    reader: &impl NodeReader,
    remove: std::ops::Range<u64>,
    insert: std::ops::Range<u64>,
    writes: &mut Vec<(Hash384, Vec<u8>)>,
) -> u128 {
    let mut batch = map.batch(reader);
    for index in remove {
        batch.begin();
        assert!(batch.remove(key(index)).unwrap().is_some());
    }
    for index in insert {
        batch.begin();
        batch.insert(key(index), value(index)).unwrap();
    }
    let total = batch.total().unwrap();
    let update = batch.finish().unwrap();
    writes.extend(update.nodes().map(|(id, bytes)| (id, bytes.to_vec())));
    *map = map.apply(&update).unwrap();
    total
}

fn replay_cut(chain: &mut Chain, removed: std::ops::Range<u64>, inserted: std::ops::Range<u64>) {
    let store = chain.store().clone();
    let reader = store.state_node_reader();
    let mut writes = Vec::new();
    let utxo_total = mutate(
        &mut chain.utxos,
        &reader,
        removed.clone(),
        inserted.clone(),
        &mut writes,
    );
    mutate(
        &mut chain.statuses,
        &reader,
        STATUS_KEYS + removed.start..STATUS_KEYS + removed.end,
        STATUS_KEYS + inserted.start..STATUS_KEYS + inserted.end,
        &mut writes,
    );
    chain.install_nodes(writes, utxo_total);
}

#[test]
#[ignore = "isolated allocator and release-window measurement"]
fn heap_replay_across_the_state_release_window() {
    sample_heap("before-open", 0);
    let path = test_directory("release-heap");
    let mut chain = Chain::open(&path);
    chain.precheck = true;
    chain.store().keep_recent_state_history_for_test();
    let expiry = chain.store().defer_state_expiry();
    sample_state(&chain, "opened");
    for start in (0..INITIAL_KEYS).step_by(INITIAL_KEYS_PER_CUT as usize) {
        replay_cut(&mut chain, 0..0, start..start + INITIAL_KEYS_PER_CUT);
    }
    let first_root = chain.utxos.root();
    sample_state(&chain, "initial-state");
    for step in 0..CUTS {
        let start = step * CHANGES_PER_MAP;
        replay_cut(
            &mut chain,
            start..start + CHANGES_PER_MAP,
            INITIAL_KEYS + start..INITIAL_KEYS + start + CHANGES_PER_MAP,
        );
        let height = chain.height();
        let store = chain.store();
        store.retain_state_history_from(height.saturating_sub(KEEP_CUTS), 0);
        if (step + 1).is_multiple_of(32) {
            assert!(
                store
                    .settle_state_expiry_for_measurement(Duration::from_secs(10))
                    .unwrap()
            );
            assert_eq!(expiry.handed_back(), None);
        }
        if (step + 1).is_multiple_of(KEEP_CUTS) {
            sample_state(&chain, "replay");
        }
    }
    let store = chain.store();
    assert_eq!(store.state_history_floor(), chain.height() - 1 - KEEP_CUTS);
    assert!(store.release_cursor().unwrap() > store.state_history_floor());
    assert!(
        !store
            .state_node_on_disk_for_measurement(first_root)
            .unwrap()
    );
    assert!(
        store
            .state_node_on_disk_for_measurement(chain.utxos.root())
            .unwrap()
    );
    sample_state(&chain, "drained");
    store.flush_and_compact_for_measurement().unwrap();
    sample_state(&chain, "compacted");
    let height = chain.height();
    drop(expiry);
    drop(chain);
    sample_heap("closed", height);
    remove_test_directory(path);
}
