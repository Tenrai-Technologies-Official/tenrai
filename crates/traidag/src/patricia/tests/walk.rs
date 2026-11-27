use super::*;
use crate::patricia::maps::UTXO_MAP;

#[derive(Default)]
struct Nodes(BTreeMap<Hash384, Vec<u8>>);

impl Nodes {
    fn add(&mut self, node: Node) -> Child {
        let id = node.id(UTXO_MAP).unwrap();
        let subtotal = node.subtotal().unwrap();
        self.0.insert(id, node.encode());
        Child::new(id, subtotal)
    }

    /// A leaf with the key `path` and the extension that brings it down from `depth`.
    fn leaf_below(&mut self, depth: u16, path: Key, key: Key) -> Child {
        let leaf = self.add(Node::Leaf {
            key,
            value: vec![1],
            subtotal: 1,
        });
        if depth == KEY_BITS {
            return leaf;
        }
        self.add(Node::Extension {
            start: depth,
            length: KEY_BITS - depth,
            path: crate::patricia::masked_path(&path, depth, KEY_BITS - depth),
            child: leaf,
        })
    }
}

impl NodeReader for Nodes {
    fn read_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, MapError> {
        Ok(self.0.get(&id).cloned())
    }
}

const LIMITS: WalkLimits = WalkLimits::new(64, 64);

fn walk(nodes: &Nodes, root: Child) -> Result<WalkStats, MapError> {
    visit_leaves(UTXO_MAP, nodes, root, LIMITS, |_, _| Ok::<(), ()>(())).map_err(
        |error| match error {
            WalkError::Map(error) => error,
            WalkError::Visitor(()) => unreachable!("the visitor cannot fail"),
        },
    )
}

fn key_with_first_bit(bit: bool) -> Key {
    let mut key = [7_u8; KEY_BYTES];
    set_key_bit(&mut key, 0, bit);
    key
}

/// A map of many keys in memory, and how often it was read.
struct Grown {
    store: crate::patricia::MemoryNodeStore,
    reads: std::cell::Cell<u64>,
}

impl NodeReader for Grown {
    fn read_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, MapError> {
        self.reads.set(self.reads.get() + 1);
        self.store.read_node(id)
    }
}

fn key_of(number: u32) -> Key {
    tenrai_primitives::sha384_domain_hash(b"walk test", &[&number.to_be_bytes()]).0
}

fn with_key(
    grown: &mut Grown,
    map: crate::patricia::StateMap,
    number: u32,
) -> crate::patricia::StateMap {
    let value = MapValue::new(number.to_be_bytes().to_vec(), u128::from(number));
    let update = map.insert(&grown.store, key_of(number), value).unwrap();
    grown.store.apply(&map, update.clone()).unwrap();
    map.apply(&update).unwrap()
}

fn grown_map(keys: impl IntoIterator<Item = u32>) -> (Grown, crate::patricia::StateMap) {
    let mut grown = Grown {
        store: crate::patricia::MemoryNodeStore::default(),
        reads: std::cell::Cell::new(0),
    };
    let mut map = crate::patricia::StateMap::new(UTXO_MAP);
    for number in keys {
        map = with_key(&mut grown, map, number);
    }
    (grown, map)
}

const LARGE: WalkLimits = WalkLimits::new(1 << 20, 1 << 20);

#[test]
fn a_reader_ahead_of_a_walk_knows_where_the_walk_meets_each_node_and_in_what_order() {
    let (grown, map) = grown_map(0..2_048);
    let root = Child::new(map.root(), map.total(&grown).unwrap());
    let mut walk = TreeWalk::new(UTXO_MAP, root, LARGE).unwrap();
    let mut places = BTreeMap::from([(map.root(), ([0_u8; KEY_BYTES], 0_u16))]);
    let mut last = None;
    while let Some(id) = walk.next_node().unwrap() {
        let place = walk.position().unwrap();
        assert_eq!(
            places.remove(&id),
            Some(place),
            "where the walk meets {id:?}"
        );
        assert!(last < Some(place), "in ascending order");
        last = Some(place);
        let bytes = grown.read_node(id).unwrap().unwrap();
        places.extend(
            nodes_below(UTXO_MAP, id, &bytes, place)
                .into_iter()
                .map(|(place, below)| (below, place)),
        );
        walk.accept_node(&bytes).unwrap();
    }
    assert!(
        places.is_empty(),
        "the reader names nothing the walk does not meet"
    );
    walk.finish().unwrap();
}

#[test]
fn bytes_that_do_not_decode_have_nothing_below_them() {
    let (grown, map) = grown_map(0..64);
    let bytes = grown.read_node(map.root()).unwrap().unwrap();
    let place = ([0_u8; KEY_BYTES], 0_u16);
    assert!(!nodes_below(UTXO_MAP, map.root(), &bytes, place).is_empty());
    let mut damaged = bytes.clone();
    *damaged.last_mut().unwrap() ^= 1;
    assert!(nodes_below(UTXO_MAP, map.root(), &damaged, place).is_empty());
    assert!(nodes_below(UTXO_MAP, map.root(), &[], place).is_empty());
}

fn frames_of(store: &Grown, map: &crate::patricia::StateMap) -> Vec<(Hash384, Vec<u8>)> {
    let mut frames = Vec::new();
    map.visit_reachable_nodes(store, LARGE, |id, bytes| {
        frames.push((id, bytes));
        Ok::<(), ()>(())
    })
    .unwrap();
    frames
}

fn beside(
    store: &Grown,
    map: &crate::patricia::StateMap,
    earlier: Vec<(Hash384, Vec<u8>)>,
) -> (Vec<(Hash384, Vec<u8>)>, u64) {
    let mut earlier = earlier.into_iter();
    let mut frames = Vec::new();
    let (_, reused) = map
        .visit_reachable_nodes_beside(
            store,
            LARGE,
            || earlier.next(),
            |id, bytes| {
                frames.push((id, bytes));
                Ok::<(), ()>(())
            },
        )
        .unwrap();
    (frames, reused)
}

/// The same map a few changes later.
fn changed(grown: &mut Grown, map: &crate::patricia::StateMap) -> crate::patricia::StateMap {
    let mut map = *map;
    for number in [1_000_u32, 1_001, 1_002, 1_003, 1_004] {
        map = with_key(grown, map, number);
    }
    for number in [3_u32, 77, 150] {
        let update = map.remove(&grown.store, key_of(number)).unwrap();
        grown.store.apply(&map, update.clone()).unwrap();
        map = map.apply(&update).unwrap();
    }
    map
}

#[test]
fn a_walk_beside_an_earlier_one_takes_all_that_stayed_and_asks_only_for_the_rest() {
    let (mut grown, before) = grown_map(0..400);
    let earlier = frames_of(&grown, &before);
    let after = changed(&mut grown, &before);
    let expected = frames_of(&grown, &after);

    grown.reads.set(0);
    let (frames, reused) = beside(&grown, &after, earlier.clone());
    assert_eq!(frames, expected, "the same nodes in the same order");

    let held: std::collections::BTreeSet<_> = earlier.iter().map(|(id, _)| *id).collect();
    let unchanged = expected.iter().filter(|(id, _)| held.contains(id)).count() as u64;
    assert_eq!(
        reused, unchanged,
        "every node that stayed comes from the earlier walk"
    );
    assert!(
        unchanged * 10 > expected.len() as u64 * 8,
        "few nodes changed"
    );
    assert_eq!(grown.reads.get(), expected.len() as u64 - unchanged + 1);
}

#[test]
fn a_walk_beside_an_earlier_one_that_ends_early_finishes_from_the_store() {
    let (mut grown, before) = grown_map(0..400);
    let mut earlier = frames_of(&grown, &before);
    let after = changed(&mut grown, &before);
    let expected = frames_of(&grown, &after);
    earlier.truncate(earlier.len() / 2);

    let (frames, reused) = beside(&grown, &after, earlier);
    assert_eq!(frames, expected);
    assert!(reused > 0 && reused < expected.len() as u64);
}

#[test]
fn damaged_frames_of_an_earlier_walk_change_nothing_but_the_time() {
    let (mut grown, before) = grown_map(0..400);
    let mut earlier = frames_of(&grown, &before);
    let after = changed(&mut grown, &before);
    let expected = frames_of(&grown, &after);
    let middle = earlier.len() / 2;
    earlier[middle].1[0] ^= 1;

    let (frames, reused) = beside(&grown, &after, earlier);
    assert_eq!(frames, expected);
    assert!(reused < expected.len() as u64);
}

#[test]
fn frames_out_of_order_or_of_another_map_change_nothing_but_the_time() {
    let (mut grown, before) = grown_map(0..400);
    let mut swapped = frames_of(&grown, &before);
    let after = changed(&mut grown, &before);
    let expected = frames_of(&grown, &after);
    swapped.swap(5, 200);
    assert_eq!(beside(&grown, &after, swapped).0, expected);

    let (other, other_map) = grown_map(5_000..5_100);
    let (frames, reused) = beside(&grown, &after, frames_of(&other, &other_map));
    assert_eq!(frames, expected);
    assert_eq!(reused, 0);

    let (frames, reused) = beside(&grown, &after, Vec::new());
    assert_eq!(frames, expected);
    assert_eq!(reused, 0);
}

#[test]
fn a_walk_beside_an_earlier_one_keeps_every_check() {
    let mut nodes = Nodes::default();
    let (low, high) = (key_with_first_bit(false), key_with_first_bit(true));

    let wrong_side = nodes.leaf_below(1, low, high);
    let right = nodes.leaf_below(1, high, high);
    let root = nodes.add(Node::Branch {
        depth: 0,
        left: wrong_side,
        right,
    });
    let walked = visit_reachable_nodes_beside(
        UTXO_MAP,
        &nodes,
        root,
        LIMITS,
        || None,
        |_, _| Ok::<(), ()>(()),
    );
    assert!(matches!(
        walked,
        Err(WalkError::Map(MapError::PathMismatch))
    ));
}

#[test]
fn a_tree_whose_leaves_sit_where_their_keys_say_is_walked_whole() {
    let mut nodes = Nodes::default();
    let (low, high) = (key_with_first_bit(false), key_with_first_bit(true));
    let left = nodes.leaf_below(1, low, low);
    let right = nodes.leaf_below(1, high, high);
    let root = nodes.add(Node::Branch {
        depth: 0,
        left,
        right,
    });
    let stats = walk(&nodes, root).unwrap();
    assert_eq!(
        (stats.leaf_count(), stats.node_count(), stats.total()),
        (2, 5, 2)
    );
}

#[test]
fn a_leaf_under_a_branch_its_key_does_not_take_is_refused() {
    let mut nodes = Nodes::default();
    let (low, high) = (key_with_first_bit(false), key_with_first_bit(true));
    let left = nodes.leaf_below(1, low, low);
    // The extension points right, but the leaf key takes the left branch.
    let right = nodes.leaf_below(1, high, low);
    let root = nodes.add(Node::Branch {
        depth: 0,
        left,
        right,
    });
    assert_eq!(walk(&nodes, root), Err(MapError::PathMismatch));
}

#[test]
fn one_subtree_under_both_sides_of_a_branch_is_refused() {
    // Reject a walk that visits the same leaf twice.
    // Count each leaf once toward the advertised walk size.
    let mut nodes = Nodes::default();
    let low = key_with_first_bit(false);
    let shared = nodes.leaf_below(1, low, low);
    let root = nodes.add(Node::Branch {
        depth: 0,
        left: shared,
        right: shared,
    });
    assert_eq!(walk(&nodes, root), Err(MapError::PathMismatch));
}

#[test]
fn a_branch_below_the_last_key_bit_is_refused_and_does_not_panic() {
    let mut nodes = Nodes::default();
    let key = [7_u8; KEY_BYTES];
    let leaf = nodes.add(Node::Leaf {
        key,
        value: vec![1],
        subtotal: 1,
    });
    let last = nodes.add(Node::Branch {
        depth: KEY_BITS,
        left: leaf,
        right: leaf,
    });
    let root = nodes.add(Node::Extension {
        start: 0,
        length: KEY_BITS,
        path: key,
        child: last,
    });
    assert_eq!(walk(&nodes, root), Err(MapError::PathMismatch));
}

#[test]
fn a_walk_stops_at_known_nodes_and_still_adds_up() {
    let mut nodes = Nodes::default();
    let (low, high) = (key_with_first_bit(false), key_with_first_bit(true));
    let left = nodes.leaf_below(1, low, low);
    let right = nodes.leaf_below(1, high, high);
    let root = nodes.add(Node::Branch {
        depth: 0,
        left,
        right,
    });
    let mut seen = Vec::new();
    let stats = visit_unknown_nodes(
        UTXO_MAP,
        &nodes,
        root,
        LIMITS,
        |id| Ok::<bool, ()>(id == left.hash),
        |id, _| {
            seen.push(id);
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(seen.len(), 3, "the root and the right side");
    assert!(!seen.contains(&left.hash));
    assert_eq!(stats.total(), 2);
}

#[test]
fn a_known_node_with_a_false_subtotal_fails_the_sum() {
    let mut nodes = Nodes::default();
    let (low, high) = (key_with_first_bit(false), key_with_first_bit(true));
    let left = nodes.leaf_below(1, low, low);
    let right = nodes.leaf_below(1, high, high);
    let root = nodes.add(Node::Branch {
        depth: 0,
        left,
        right,
    });
    let result = visit_unknown_nodes(
        UTXO_MAP,
        &nodes,
        Child::new(root.hash, 3),
        LIMITS,
        |_| Ok::<bool, ()>(false),
        |_, _| Ok(()),
    );
    assert!(matches!(
        result,
        Err(WalkError::Map(MapError::SubtotalMismatch))
    ));
}
