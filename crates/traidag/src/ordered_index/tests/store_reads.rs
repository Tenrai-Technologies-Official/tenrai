use crate::ordered_index::{node::Node, *};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use tenrai_primitives::Hash384;

const TEST_DOMAIN: &[u8] = b"TRAI_ORDERED_INDEX_STORE_READS_TEST_V1";

fn index() -> OrderedIndex {
    OrderedIndex::new(OrderedIndexConfig::new(TEST_DOMAIN, 64, 256)).unwrap()
}

/// The store, noting every node asked for.
struct Asked<'a> {
    store: &'a OrderedIndexMemoryNodeStore,
    ids: RefCell<BTreeSet<Hash384>>,
}

impl<'a> Asked<'a> {
    fn new(store: &'a OrderedIndexMemoryNodeStore) -> Self {
        Self {
            store,
            ids: RefCell::new(BTreeSet::new()),
        }
    }
}

impl OrderedIndexNodeReader for Asked<'_> {
    fn read_ordered_index_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, OrderedIndexError> {
        self.ids.borrow_mut().insert(id);
        self.store.read_ordered_index_node(id)
    }
}

fn key(number: u64) -> Vec<u8> {
    tenrai_primitives::sha384_domain_hash(
        b"TRAI_ORDERED_INDEX_STORE_READS_KEY",
        &[number.to_be_bytes().as_slice()],
    )
    .as_bytes()[..16]
        .to_vec()
}

fn filled(count: u64) -> (OrderedIndex, OrderedIndexMemoryNodeStore) {
    let mut store = OrderedIndexMemoryNodeStore::default();
    let mut current = index();
    for number in 0..count {
        let update = current
            .insert(&store, key(number), number.to_be_bytes().to_vec())
            .unwrap();
        store.apply(&current, &update).unwrap();
        current = current.apply(&update).unwrap();
    }
    (current, store)
}

/// The root of the same entries inserted one by one into an empty index.
fn direct_root(entries: &BTreeMap<Vec<u8>, Vec<u8>>) -> Hash384 {
    let mut store = OrderedIndexMemoryNodeStore::default();
    let mut current = index();
    for (key, value) in entries {
        let update = current.insert(&store, key.clone(), value.clone()).unwrap();
        store.apply(&current, &update).unwrap();
        current = current.apply(&update).unwrap();
    }
    current.root()
}

fn staged_branches_over_staged(
    update: &OrderedIndexUpdate,
    index: &OrderedIndex,
) -> BTreeSet<Hash384> {
    let staged: BTreeMap<Hash384, Vec<u8>> = update
        .nodes()
        .map(|(id, bytes)| (id, bytes.to_vec()))
        .collect();
    staged
        .iter()
        .filter(
            |(id, bytes)| match Node::decode(index, **id, bytes).unwrap() {
                Node::Branch(branch) => {
                    staged.contains_key(&branch.left) || staged.contains_key(&branch.right)
                }
                Node::Leaf(_) => false,
            },
        )
        .map(|(id, _)| *id)
        .collect()
}

#[test]
fn a_new_path_asks_the_store_only_for_its_new_leaf() {
    let (current, store) = filled(64);
    let reader = Asked::new(&store);
    let mut overlay = current.overlay(&reader);
    overlay.insert(key(1_000), b"new".to_vec()).unwrap();
    let update = overlay.finish().unwrap();
    let asked = reader.ids.into_inner();
    let staged: BTreeSet<Hash384> = update.nodes().map(|(id, _)| id).collect();
    assert!(staged.len() > 2, "a new leaf and the branches above it");
    let branches = staged_branches_over_staged(&update, &current);
    assert_eq!(branches.len(), staged.len() - 1);
    assert!(asked.is_disjoint(&branches));
    assert_eq!(
        asked.intersection(&staged).count(),
        1,
        "only the new leaf is looked up"
    );
}

#[test]
fn re_inserting_a_removed_entry_stages_nothing() {
    let (current, store) = filled(64);
    let mut overlay = current.overlay(&store);
    let removed = overlay.remove(&key(7)).unwrap().unwrap();
    overlay
        .insert(removed.key().to_vec(), removed.value().to_vec())
        .unwrap();
    let update = overlay.finish().unwrap();
    assert_eq!(update.root(), current.root());
    assert_eq!(update.node_count(), 0);
}

#[test]
fn staged_nodes_are_exactly_the_reachable_ones_the_store_lacks() {
    let (mut current, mut store) = filled(32);
    let mut entries: BTreeMap<Vec<u8>, Vec<u8>> = (0..32)
        .map(|number| (key(number), number.to_be_bytes().to_vec()))
        .collect();
    for round in 0..200_u64 {
        let reader = Asked::new(&store);
        let mut overlay = current.overlay(&reader);
        // Several changes per update, mixing new keys, removals and a key put back.
        for step in 0..3_u64 {
            let number = (round * 7 + step * 13) % 97;
            match entries.get(&key(number)).cloned() {
                Some(value) if (round + step) % 3 == 0 => {
                    overlay.remove(&key(number)).unwrap();
                    if step == 2 {
                        overlay.insert(key(number), value).unwrap();
                    } else {
                        entries.remove(&key(number));
                    }
                }
                Some(_) => {}
                None => {
                    let value = (round * 1_000 + step).to_be_bytes().to_vec();
                    overlay.insert(key(number), value.clone()).unwrap();
                    entries.insert(key(number), value);
                }
            }
        }
        let update = overlay.finish().unwrap();
        for (id, _) in update.nodes() {
            assert!(
                store.node_bytes(id).is_none(),
                "staged a node the store holds"
            );
        }
        let asked = reader.ids.into_inner();
        assert!(asked.is_disjoint(&staged_branches_over_staged(&update, &current)));
        store.apply(&current, &update).unwrap();
        current = current.apply(&update).unwrap();
        assert_eq!(current.root(), direct_root(&entries));
    }
}
