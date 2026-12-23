use crate::ordered_index::*;
use std::collections::BTreeMap;
use tenrai_primitives::Hash384;

const TEST_DOMAIN: &[u8] = b"TRAI_ORDERED_INDEX_TEST_V1";

fn index() -> OrderedIndex {
    OrderedIndex::new(OrderedIndexConfig::new(TEST_DOMAIN, 64, 256)).unwrap()
}

fn commit(
    index: &OrderedIndex,
    store: &mut OrderedIndexMemoryNodeStore,
    update: &OrderedIndexUpdate,
) -> OrderedIndex {
    let next = index.apply(update).unwrap();
    store.apply(index, update).unwrap();
    next
}

fn insert(
    index: OrderedIndex,
    store: &mut OrderedIndexMemoryNodeStore,
    key: &[u8],
    value: &[u8],
) -> OrderedIndex {
    let update = index.insert(store, key.to_vec(), value.to_vec()).unwrap();
    commit(&index, store, &update)
}

fn remove(
    index: OrderedIndex,
    store: &mut OrderedIndexMemoryNodeStore,
    key: &[u8],
) -> OrderedIndex {
    let update = index.remove(store, key).unwrap();
    commit(&index, store, &update)
}

#[test]
fn canonical_root_does_not_depend_on_insertion_order() {
    let entries = [
        (b"".as_slice(), b"empty".as_slice()),
        (b"a".as_slice(), b"a".as_slice()),
        (b"aa".as_slice(), b"aa".as_slice()),
        (b"ab".as_slice(), b"ab".as_slice()),
        (b"b".as_slice(), b"b".as_slice()),
        (&[0xff][..], b"ff".as_slice()),
    ];

    let mut first_store = OrderedIndexMemoryNodeStore::default();
    let mut first = index();
    for (key, value) in entries {
        first = insert(first, &mut first_store, key, value);
    }

    let mut second_store = OrderedIndexMemoryNodeStore::default();
    let mut second = index();
    for (key, value) in entries.into_iter().rev() {
        second = insert(second, &mut second_store, key, value);
    }

    assert_eq!(first.root(), second.root());
    first
        .validate_structure(&first_store, OrderedIndexValidationLimits::default())
        .unwrap();
    second
        .validate_structure(&second_store, OrderedIndexValidationLimits::default())
        .unwrap();
}

#[test]
fn duplicate_insert_is_rejected_without_advancing_the_root() {
    let mut store = OrderedIndexMemoryNodeStore::default();
    let index = insert(index(), &mut store, b"queue", b"one");
    let root = index.root();

    assert_eq!(
        index.insert(&store, b"queue".to_vec(), b"two".to_vec()),
        Err(OrderedIndexError::DuplicateKey)
    );
    assert_eq!(index.root(), root);
    assert_eq!(
        index.get(&store, b"queue").unwrap(),
        Some(OrderedIndexEntry::new(b"queue".to_vec(), b"one".to_vec()))
    );
}

#[test]
fn removal_collapses_branches_and_matches_the_direct_root() {
    let mut store = OrderedIndexMemoryNodeStore::default();
    let mut current = index();
    for key in [b"alpha".as_slice(), b"alpine", b"beta", b"zeta"] {
        current = insert(current, &mut store, key, key);
    }
    current = remove(current, &mut store, b"alpine");
    current = remove(current, &mut store, b"zeta");
    current
        .validate_structure(&store, OrderedIndexValidationLimits::default())
        .unwrap();

    let mut direct_store = OrderedIndexMemoryNodeStore::default();
    let mut direct = index();
    for key in [b"alpha".as_slice(), b"beta"] {
        direct = insert(direct, &mut direct_store, key, key);
    }
    assert_eq!(current.root(), direct.root());

    current = remove(current, &mut store, b"alpha");
    current = remove(current, &mut store, b"beta");
    assert_eq!(current.root(), current.empty_root());
    assert!(current.peek_min(&store).unwrap().is_none());
}

#[test]
fn minimum_and_prefix_pages_preserve_raw_lexical_order() {
    let mut store = OrderedIndexMemoryNodeStore::default();
    let mut current = index();
    for key in [b"b".as_slice(), b"abc", b"a", b"ab", b"c", &[0][..]] {
        current = insert(current, &mut store, key, key);
    }

    assert_eq!(current.peek_min(&store).unwrap().unwrap().key(), &[0]);
    let page = current.prefix_page(&store, b"a", 2).unwrap();
    assert_eq!(
        page.entries()
            .iter()
            .map(|entry| entry.key())
            .collect::<Vec<_>>(),
        vec![b"a".as_slice(), b"ab".as_slice()]
    );
    assert!(page.has_more());

    let page = current.prefix_page(&store, b"a", 3).unwrap();
    assert_eq!(
        page.entries()
            .iter()
            .map(|entry| entry.key())
            .collect::<Vec<_>>(),
        vec![b"a".as_slice(), b"ab".as_slice(), b"abc".as_slice()]
    );
    assert!(!page.has_more());
}

#[test]
fn fixed_readiness_and_block_id_key_uses_height_then_block_id() {
    let mut store = OrderedIndexMemoryNodeStore::default();
    let first = readiness_key(42, 2);
    let second = readiness_key(42, 7);
    let later = readiness_key(43, 0);
    let mut current = index();
    current = insert(current, &mut store, &later, b"later");
    current = insert(current, &mut store, &second, b"second");
    current = insert(current, &mut store, &first, b"first");

    assert_eq!(current.peek_min(&store).unwrap().unwrap().key(), first);
    current
        .validate_structure(&store, OrderedIndexValidationLimits::default())
        .unwrap();
}

#[test]
fn updates_are_bound_to_their_base_root() {
    let mut store = OrderedIndexMemoryNodeStore::default();
    let base = index();
    let first = base
        .insert(&store, b"first".to_vec(), b"one".to_vec())
        .unwrap();
    let stale = base
        .insert(&store, b"second".to_vec(), b"two".to_vec())
        .unwrap();
    let advanced = commit(&base, &mut store, &first);

    assert_eq!(advanced.apply(&stale), Err(OrderedIndexError::StaleUpdate));
    assert_eq!(
        store.apply(&advanced, &stale),
        Err(OrderedIndexError::StaleUpdate)
    );
}

#[test]
fn malformed_and_noncanonical_nodes_are_not_accepted() {
    let index = index();
    let malformed_root = Hash384([9; 48]);
    let malformed = OrderedIndex::from_root(index.config(), malformed_root).unwrap();
    let reader = RawReader::single(malformed_root, vec![2]);
    assert_eq!(
        malformed.validate_structure(&reader, OrderedIndexValidationLimits { max_nodes: 8 }),
        Err(OrderedIndexError::MalformedNode)
    );

    let bad_branch_root = Hash384([7; 48]);
    let mut bad_branch = vec![2];
    bad_branch.extend_from_slice(&0_u16.to_be_bytes());
    bad_branch.extend_from_slice(Hash384([1; 48]).as_bytes());
    bad_branch.extend_from_slice(Hash384([1; 48]).as_bytes());
    let malformed = OrderedIndex::from_root(index.config(), bad_branch_root).unwrap();
    let reader = RawReader::single(bad_branch_root, bad_branch);
    assert_eq!(
        malformed.validate_structure(&reader, OrderedIndexValidationLimits { max_nodes: 8 }),
        Err(OrderedIndexError::NonCanonicalBranch)
    );

    let high = node::Node::leaf(&index, b"z".to_vec(), b"high".to_vec()).unwrap();
    let low = node::Node::leaf(&index, b"a".to_vec(), b"low".to_vec()).unwrap();
    let high_id = high.id(&index);
    let low_id = low.id(&index);
    let bit = node::first_differing_bit(b"a", b"z").unwrap();
    let swapped = node::Node::branch(&index, bit, high_id, low_id).unwrap();
    let swapped_id = swapped.id(&index);
    let malformed = OrderedIndex::from_root(index.config(), swapped_id).unwrap();
    let reader = RawReader::from_nodes([
        (high_id, high.encode()),
        (low_id, low.encode()),
        (swapped_id, swapped.encode()),
    ]);
    assert_eq!(
        malformed.validate_structure(&reader, OrderedIndexValidationLimits { max_nodes: 8 }),
        Err(OrderedIndexError::NonCanonicalBranch)
    );
}

#[test]
fn hard_bounds_apply_to_keys_values_updates_and_pages() {
    assert_eq!(
        OrderedIndex::new(OrderedIndexConfig::new(TEST_DOMAIN, 65, 16)),
        Err(OrderedIndexError::KeyLimitTooLarge)
    );
    assert_eq!(
        OrderedIndex::new(OrderedIndexConfig::new(TEST_DOMAIN, 8, 4_097)),
        Err(OrderedIndexError::ValueLimitTooLarge)
    );

    let index = OrderedIndex::new(OrderedIndexConfig::new(TEST_DOMAIN, 2, 2)).unwrap();
    let store = OrderedIndexMemoryNodeStore::default();
    assert_eq!(
        index.insert(&store, vec![1, 2, 3], vec![4]),
        Err(OrderedIndexError::KeyTooLarge)
    );
    assert_eq!(
        index.insert(&store, vec![1], vec![2, 3, 4]),
        Err(OrderedIndexError::ValueTooLarge)
    );
    assert!(matches!(
        index.overlay_with_limits(
            &store,
            OrderedIndexOverlayLimits {
                max_nodes: 0,
                max_operations: 1,
            }
        ),
        Err(OrderedIndexError::UpdateLimit)
    ));
    assert_eq!(
        index.prefix_page(&store, b"", ORDERED_INDEX_MAX_PREFIX_ITEMS + 1),
        Err(OrderedIndexError::IterationLimit)
    );
}

#[test]
fn content_addressed_writes_are_deferred_until_committed() {
    let mut store = OrderedIndexMemoryNodeStore::default();
    let index = index();
    let update = index
        .insert(&store, b"queued".to_vec(), b"value".to_vec())
        .unwrap();
    assert!(update.node_count() > 0);
    assert_eq!(store.node_count(), 0);
    let advanced = commit(&index, &mut store, &update);
    assert!(store.node_count() >= update.node_count());
    assert_eq!(
        advanced.get(&store, b"queued").unwrap().unwrap().value(),
        b"value"
    );
}

#[test]
fn reachable_nodes_are_content_addressed_and_bounded() {
    let mut store = OrderedIndexMemoryNodeStore::default();
    let mut current = index();
    for key in [b"alpha".as_slice(), b"beta", b"gamma", b"zeta"] {
        current = insert(current, &mut store, key, key);
    }

    let nodes = current
        .reachable_nodes(&store, OrderedIndexValidationLimits { max_nodes: 64 })
        .unwrap();
    assert!(!nodes.is_empty());
    assert!(nodes.windows(2).all(|pair| pair[0].0 < pair[1].0));
    for (id, bytes) in &nodes {
        assert_eq!(store.node_bytes(*id), Some(bytes.as_slice()));
    }
    assert_eq!(
        current.reachable_nodes(&store, OrderedIndexValidationLimits { max_nodes: 1 }),
        Err(OrderedIndexError::ValidationLimit)
    );
}

#[test]
fn streaming_reachable_nodes_match_collection_and_propagate_errors() {
    let mut store = OrderedIndexMemoryNodeStore::default();
    let mut current = index();
    for key in [b"alpha".as_slice(), b"beta", b"gamma", b"zeta"] {
        current = insert(current, &mut store, key, key);
    }

    let expected = current
        .reachable_nodes(&store, OrderedIndexValidationLimits { max_nodes: 64 })
        .unwrap();
    let mut streamed = BTreeMap::new();
    current
        .visit_reachable_nodes(
            &store,
            OrderedIndexValidationLimits { max_nodes: 64 },
            |id, bytes| {
                streamed.insert(id, bytes);
                Ok::<(), ()>(())
            },
        )
        .unwrap();
    assert_eq!(expected, streamed.into_iter().collect::<Vec<_>>());

    assert!(matches!(
        current.visit_reachable_nodes(
            &store,
            OrderedIndexValidationLimits { max_nodes: 64 },
            |_, _| Err::<(), _>("stop"),
        ),
        Err(OrderedIndexWalkError::Visitor("stop"))
    ));
    assert!(matches!(
        current.visit_reachable_nodes(
            &store,
            OrderedIndexValidationLimits { max_nodes: 1 },
            |_, _| Ok::<(), ()>(()),
        ),
        Err(OrderedIndexWalkError::Index(
            OrderedIndexError::ValidationLimit
        ))
    ));
}

#[test]
fn failed_staging_does_not_advance_the_overlay_root() {
    let mut store = OrderedIndexMemoryNodeStore::default();
    let base = insert(index(), &mut store, b"a", b"one");
    let mut overlay = base
        .overlay_with_limits(
            &store,
            OrderedIndexOverlayLimits {
                max_nodes: 1,
                max_operations: 2,
            },
        )
        .unwrap();
    assert_eq!(
        overlay.insert(b"b".to_vec(), b"two".to_vec()),
        Err(OrderedIndexError::UpdateLimit)
    );
    assert_eq!(overlay.root(), base.root());
    let update = overlay.finish().unwrap();
    assert_eq!(update.root(), base.root());
    assert_eq!(update.node_count(), 0);
}

fn readiness_key(height: u64, block_byte: u8) -> Vec<u8> {
    let mut key = Vec::with_capacity(56);
    key.extend_from_slice(&height.to_be_bytes());
    key.extend_from_slice(&[block_byte; 48]);
    key
}

struct RawReader {
    nodes: BTreeMap<Hash384, Vec<u8>>,
}

impl RawReader {
    fn single(id: Hash384, bytes: Vec<u8>) -> Self {
        Self {
            nodes: BTreeMap::from([(id, bytes)]),
        }
    }

    fn from_nodes<const N: usize>(nodes: [(Hash384, Vec<u8>); N]) -> Self {
        Self {
            nodes: BTreeMap::from(nodes),
        }
    }
}

impl OrderedIndexNodeReader for RawReader {
    fn read_ordered_index_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, OrderedIndexError> {
        Ok(self.nodes.get(&id).cloned())
    }
}

#[test]
fn batch_rewrites_keep_the_same_root_and_reachable_nodes_under_pressure() {
    let store = OrderedIndexMemoryNodeStore::default();
    let index = index();
    let build = |max_nodes| {
        let limits = OrderedIndexOverlayLimits {
            max_nodes,
            max_operations: 512,
        };
        let mut batch = index.overlay_with_limits(&store, limits).unwrap();
        for n in 0..256_u16 {
            batch
                .insert(n.to_be_bytes().to_vec(), b"value".to_vec())
                .unwrap();
            assert!(batch.node_count() <= max_nodes);
        }
        for n in (0..256_u16).step_by(2) {
            assert!(batch.remove(&n.to_be_bytes()).unwrap().is_some());
        }
        batch.finish().unwrap()
    };
    let expected = build(ORDERED_INDEX_MAX_UPDATE_NODES);
    let compact = build(528);
    assert_eq!(compact, expected);
    assert_eq!(compact.node_count(), 255);
    let mut store = store;
    let advanced = commit(&index, &mut store, &compact);
    for n in 0..256_u16 {
        assert_eq!(
            advanced.get(&store, &n.to_be_bytes()).unwrap().is_some(),
            n % 2 == 1
        );
    }
}

#[test]
fn compaction_preserves_the_node_and_operation_limits() {
    let store = OrderedIndexMemoryNodeStore::default();
    let index = index();
    let mut batch = index
        .overlay_with_limits(
            &store,
            OrderedIndexOverlayLimits {
                max_nodes: 1,
                max_operations: 2,
            },
        )
        .unwrap();
    batch.insert(vec![1], vec![1]).unwrap();
    let root = batch.root();
    assert_eq!(
        batch.insert(vec![2], vec![2]),
        Err(OrderedIndexError::UpdateLimit)
    );
    assert_eq!(batch.remove(&[1]), Err(OrderedIndexError::UpdateLimit));
    assert_eq!(batch.finish().unwrap().root(), root);
}

#[test]
fn a_full_update_matches_smaller_commits_at_the_standard_limit() {
    let index = index();
    let mut store = OrderedIndexMemoryNodeStore::default();
    let mut expected = index.clone();
    let keys: Vec<_> = (0..ORDERED_INDEX_MAX_UPDATE_OPERATIONS as u32)
        .map(|n| n.reverse_bits().to_be_bytes().to_vec())
        .collect();
    for group in keys.chunks(64) {
        let mut batch = expected.overlay(&store);
        for key in group {
            batch.insert(key.clone(), Vec::new()).unwrap();
        }
        let update = batch.finish().unwrap();
        expected = commit(&expected, &mut store, &update);
    }

    let empty = OrderedIndexMemoryNodeStore::default();
    let mut batch = index.overlay(&empty);
    let mut previous = 0;
    let mut compacted = false;
    for key in keys {
        batch.insert(key, Vec::new()).unwrap();
        compacted |= batch.node_count() < previous;
        previous = batch.node_count();
    }
    let update = batch.finish().unwrap();
    assert!(compacted);
    assert_eq!(update.root(), expected.root());
    assert_eq!(
        update.node_count(),
        2 * ORDERED_INDEX_MAX_UPDATE_OPERATIONS - 1
    );
}

#[test]
fn restoring_stored_work_entries_keeps_the_same_update_after_compaction() {
    let config = OrderedIndexConfig::new(crate::settlement::SETTLEMENT_MEMBER_INDEX_DOMAIN, 48, 0);
    assert!(crate::settlement::work_index(config));
    let index = OrderedIndex::new(config).unwrap();
    let mut store = OrderedIndexMemoryNodeStore::default();
    let mut seed = index.overlay(&store);
    for n in 0..64 {
        seed.insert(vec![n; 48], Vec::new()).unwrap();
    }
    let update = seed.finish().unwrap();
    let stored = commit(&index, &mut store, &update);
    let build = |max_nodes| {
        let limits = OrderedIndexOverlayLimits {
            max_nodes,
            max_operations: 128,
        };
        let mut batch = stored.overlay_with_limits(&store, limits).unwrap();
        for n in (0..64).step_by(2) {
            assert!(batch.remove(&[n; 48]).unwrap().is_some());
        }
        for n in (0..64).step_by(2) {
            batch.insert(vec![n; 48], Vec::new()).unwrap();
        }
        batch.finish().unwrap()
    };
    let compact = build(128);
    assert_eq!(compact, build(ORDERED_INDEX_MAX_UPDATE_NODES));
    assert_eq!(compact.root(), stored.root());
    assert!(compact.node_count() > 0);
}
