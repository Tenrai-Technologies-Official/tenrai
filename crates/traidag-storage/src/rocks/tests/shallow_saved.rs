use super::*;
use crate::StoreIdentity;
use crate::rocks::test_support::{remove_test_directory, test_directory};
use tenrai_primitives::sha384_domain_hash;
use tenrai_traidag::patricia::maps::{BLOCK_STATUS_MAP, UTXO_MAP};
use tenrai_traidag::patricia::{MapValue, MemoryNodeStore, StateMap};

const HEIGHT: u64 = 20_000;

fn identity(seed: u8) -> StoreIdentity {
    StoreIdentity::new(
        Hash384([seed; 48]),
        Hash384([seed + 1; 48]),
        Hash384([seed + 2; 48]),
    )
    .unwrap()
}

/// Nodes with their content hashes, as a map update hands them out.
type Nodes = Vec<(Hash384, Arc<Vec<u8>>)>;

/// The root and every node of a map of `count` entries.
fn map(config: PatriciaConfig, count: u64) -> (Hash384, Nodes) {
    let built = MemoryNodeStore::default();
    let mut overlay = StateMap::new(config).overlay(&built);
    for index in 0..count {
        let key =
            *sha384_domain_hash(b"TRAI_SHALLOW_SAVED_TEST", &[&index.to_be_bytes()]).as_bytes();
        overlay
            .put(key, MapValue::new(vec![9; 32], u128::from(index) + 1))
            .unwrap();
    }
    let update = overlay.finish().unwrap();
    let root = StateMap::new(config).apply(&update).unwrap().root();
    let nodes = update
        .nodes()
        .map(|(id, bytes)| (id, Arc::new(bytes.to_vec())))
        .collect();
    (root, nodes)
}

/// The branches and extensions of `nodes` that the shallow part of a store at `depth` keeps.
fn shallow(nodes: &[(Hash384, Arc<Vec<u8>>)], depth: u16) -> Vec<Hash384> {
    nodes
        .iter()
        .filter(|(_, bytes)| node_depth(bytes).is_some_and(|split| split <= depth))
        .map(|(id, _)| *id)
        .collect()
}

/// A store whose cache holds `nodes`, removed with its directory.
struct Cached {
    path: std::path::PathBuf,
    store: Option<TraiDagStore>,
}

impl Cached {
    fn new(label: &str, seed: u8, nodes: &[(Hash384, Arc<Vec<u8>>)]) -> Self {
        let path = test_directory(label);
        let store = TraiDagStore::open(&path, identity(seed)).unwrap();
        store.nodes().put_shared(nodes.iter().cloned());
        Self {
            path,
            store: Some(store),
        }
    }

    fn store(&self) -> &TraiDagStore {
        self.store.as_ref().unwrap()
    }
}

impl Drop for Cached {
    fn drop(&mut self) {
        drop(self.store.take());
        remove_test_directory(self.path.clone());
    }
}

/// The file a test saves to, removed with its directory.
struct Saved(std::path::PathBuf);

impl Saved {
    fn new(label: &str) -> Self {
        let root = test_directory(label);
        fs::create_dir_all(&root).unwrap();
        Self(root)
    }

    fn file(&self) -> std::path::PathBuf {
        self.0.join("shallow-nodes.bin")
    }
}

impl Drop for Saved {
    fn drop(&mut self) {
        remove_test_directory(self.0.clone());
    }
}

fn save(cached: &Cached, roots: &[(PatriciaConfig, Hash384)], saved: &Saved) -> SavedShallow {
    cached
        .store()
        .save_shallow_trie(roots, HEIGHT, &saved.file(), &AtomicBool::new(false))
        .unwrap()
}

fn load(cached: &Cached, configs: &[PatriciaConfig], height: u64, saved: &Saved) -> SavedShallow {
    cached
        .store()
        .load_shallow_trie(configs, height, &saved.file(), &AtomicBool::new(false))
        .unwrap()
}

#[test]
fn a_failed_cache_replace_leaves_no_partial_file() {
    let saved = Saved::new("shallow-replace");
    let source = Cached::new("shallow-replace-source", 1, &[]);
    fs::create_dir(saved.file()).unwrap();
    assert!(
        source
            .store()
            .save_shallow_trie(&[], HEIGHT, &saved.file(), &AtomicBool::new(false))
            .is_err()
    );
    assert!(saved.file().is_dir());
    assert!(!saved.file().with_extension("partial").exists());
}

#[test]
fn another_save_cannot_remove_an_active_writer_or_replace_a_cache_after_stop() {
    let saved = Saved::new("shallow-stop");
    let source = Cached::new("shallow-stop-source", 1, &[]);
    let file = saved.file();
    let partial = file.with_extension("partial");
    fs::write(&file, b"saved").unwrap();
    fs::write(&partial, b"writing").unwrap();
    let lock = File::create_new(file.with_added_extension("lock")).unwrap();
    lock.try_lock().unwrap();
    let write = |stop| {
        source
            .store()
            .save_shallow_trie(&[], HEIGHT, &file, &AtomicBool::new(stop))
    };
    assert!(write(false).is_err());
    assert_eq!(fs::read(&partial).unwrap(), b"writing");
    drop(lock);
    assert!(!write(true).unwrap().complete);
    assert_eq!(fs::read(&file).unwrap(), b"saved");
    assert!(write(false).unwrap().complete);
    assert!(load(&source, &[], HEIGHT, &saved).complete);
    assert!(!partial.exists());
}

#[test]
fn trailing_bytes_and_truncation_are_not_a_complete_cache() {
    let saved = Saved::new("shallow-end");
    let source = Cached::new("shallow-end-source", 1, &[]);
    assert!(save(&source, &[], &saved).complete);
    let mut bytes = fs::read(saved.file()).unwrap();
    bytes.push(1);
    fs::write(saved.file(), &bytes).unwrap();
    assert!(!load(&source, &[], HEIGHT, &saved).complete);
    fs::write(saved.file(), &bytes[..bytes.len() - 2]).unwrap();
    assert!(!load(&source, &[], HEIGHT, &saved).complete);
}

#[test]
fn a_saved_shallow_part_comes_back_into_a_restarted_store_of_the_same_chain() {
    let (utxo_root, utxos) = map(UTXO_MAP, 2_000);
    let (status_root, statuses) = map(BLOCK_STATUS_MAP, 300);
    let saved = Saved::new("shallow-saved-round-trip");
    let source = Cached::new("shallow-saved-round-trip-source", 1, &utxos);
    source.store().nodes().put_shared(statuses.iter().cloned());
    let written = save(
        &source,
        &[(UTXO_MAP, utxo_root), (BLOCK_STATUS_MAP, status_root)],
        &saved,
    );
    let expected = [
        shallow(&utxos, source.store().nodes().shallow_depth()),
        shallow(&statuses, source.store().nodes().shallow_depth()),
    ]
    .concat();
    assert!(written.complete);
    assert_eq!(written.nodes, expected.len() as u64);

    let restarted = Cached::new("shallow-saved-round-trip-restart", 1, &[]);
    let loaded = load(
        &restarted,
        &[UTXO_MAP, BLOCK_STATUS_MAP],
        HEIGHT + 100,
        &saved,
    );
    assert!(loaded.complete);
    assert_eq!(loaded.nodes, written.nodes);
    let cache = restarted.store().nodes();
    assert!(expected.iter().all(|id| cache.holds_shallow(*id)));
    assert!(
        utxos
            .iter()
            .filter(|(_, bytes)| node_depth(bytes).is_none())
            .all(|(id, _)| cache.peek(*id).is_none()),
        "leaves stay in the store"
    );
}

#[test]
fn a_cached_node_no_root_reaches_is_not_saved() {
    let (utxo_root, utxos) = map(UTXO_MAP, 300);
    let (_, statuses) = map(BLOCK_STATUS_MAP, 300);
    let saved = Saved::new("shallow-saved-reached");
    let source = Cached::new("shallow-saved-reached-source", 1, &utxos);
    source.store().nodes().put_shared(statuses.iter().cloned());
    let written = save(&source, &[(UTXO_MAP, utxo_root)], &saved);
    assert_eq!(
        written.nodes,
        shallow(&utxos, source.store().nodes().shallow_depth()).len() as u64
    );

    let restarted = Cached::new("shallow-saved-reached-restart", 1, &[]);
    load(&restarted, &[UTXO_MAP], HEIGHT, &saved);
    let cache = restarted.store().nodes();
    assert!(
        shallow(&statuses, source.store().nodes().shallow_depth())
            .iter()
            .all(|id| !cache.holds_shallow(*id))
    );
}

#[test]
fn a_file_of_another_chain_or_an_old_or_later_one_puts_back_nothing() {
    let (root, nodes) = map(UTXO_MAP, 200);
    let saved = Saved::new("shallow-saved-refused");
    let source = Cached::new("shallow-saved-refused-source", 1, &nodes);
    save(&source, &[(UTXO_MAP, root)], &saved);

    let other_chain = Cached::new("shallow-saved-refused-chain", 7, &[]);
    assert_eq!(
        load(&other_chain, &[UTXO_MAP], HEIGHT, &saved),
        SavedShallow::default()
    );
    let restarted = Cached::new("shallow-saved-refused-age", 1, &[]);
    for height in [HEIGHT + MAX_SAVED_AGE_CUTS + 1, HEIGHT - 1] {
        assert_eq!(
            load(&restarted, &[UTXO_MAP], height, &saved),
            SavedShallow::default(),
            "{height}"
        );
    }
    assert_eq!(
        load(&restarted, &[UTXO_MAP, BLOCK_STATUS_MAP], HEIGHT, &saved),
        SavedShallow::default(),
        "another set of maps"
    );
}

#[test]
fn a_damaged_chunk_or_a_node_that_does_not_match_its_hash_puts_back_none_of_its_nodes() {
    let (root, nodes) = map(UTXO_MAP, 500);
    let saved = Saved::new("shallow-saved-damaged");
    let source = Cached::new("shallow-saved-damaged-source", 1, &nodes);
    save(&source, &[(UTXO_MAP, root)], &saved);
    let intact = fs::read(saved.file()).unwrap();
    let records = MAGIC.len() + BINDING_BYTES + 8 + CHUNK_HEAD;

    let mut damaged = intact.clone();
    damaged[records + 100] ^= 1;
    fs::write(saved.file(), &damaged).unwrap();
    let restarted = Cached::new("shallow-saved-damaged-restart", 1, &[]);
    assert_eq!(
        load(&restarted, &[UTXO_MAP], HEIGHT, &saved),
        SavedShallow::default()
    );

    // A correct chunk digest cannot replace node hash and record count checks.
    let head = records - CHUNK_HEAD;
    let length = u32::from_be_bytes(intact[head + 5..head + 9].try_into().unwrap()) as usize;
    let forge = |change: &dyn Fn(&mut Vec<u8>)| {
        let mut forged = intact.clone();
        change(&mut forged);
        let digest = Chunk::digest(&forged[head..head + 9], &forged[records..records + length]);
        forged[head + 9..records].copy_from_slice(digest.as_bytes());
        fs::write(saved.file(), &forged).unwrap();
        load(&restarted, &[UTXO_MAP], HEIGHT, &saved)
    };
    assert_eq!(
        forge(&|forged| forged[records + RECORD_HEAD + 5] ^= 1),
        SavedShallow::default()
    );
    for count in [0, 1, u32::MAX] {
        assert_eq!(
            forge(&|forged| forged[head + 1..head + 5].copy_from_slice(&count.to_be_bytes())),
            SavedShallow::default()
        );
    }
    assert!(
        shallow(&nodes, source.store().nodes().shallow_depth())
            .iter()
            .all(|id| !restarted.store().nodes().holds_shallow(*id))
    );
}
