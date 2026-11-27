use super::{StoreError, TraiDagStore, local_mask::LocalMask, schema};
use crate::StoreIdentity;
use crate::rocks::test_support::{remove_test_directory, test_directory};
use rocksdb::WriteBatch;
use tenrai_primitives::Hash384;
use tenrai_traidag::patricia::{Node, maps::UTXO_MAP};

const MASK: [u8; 32] = [21; 32];

fn identity() -> StoreIdentity {
    StoreIdentity::new(Hash384([61; 48]), Hash384([62; 48]), Hash384([63; 48])).unwrap()
}

fn leaf(marker: u8) -> (Hash384, Vec<u8>) {
    let node = Node::Leaf {
        key: [marker; 48],
        value: vec![marker; 40],
        subtotal: u128::from(marker),
    };
    (node.id(UTXO_MAP).unwrap(), node.encode())
}

fn stored(store: &TraiDagStore, column: &'static str, key: &[u8]) -> Vec<u8> {
    store
        .db
        .get_cf(&store.cf(column).unwrap(), key)
        .unwrap()
        .unwrap()
}

fn put_raw(store: &TraiDagStore, column: &'static str, key: &[u8], frame: &[u8]) {
    store
        .db
        .put_cf(&store.cf(column).unwrap(), key, frame)
        .unwrap();
}

#[test]
fn a_consensus_node_goes_without_a_tag_and_is_checked_on_every_read() {
    let path = test_directory("state-node-frames");
    let store = TraiDagStore::open_masked(&path, identity(), MASK).unwrap();
    let (id, node) = leaf(5);
    let mut batch = WriteBatch::default();
    store
        .put_state_node(&mut batch, id.as_bytes(), &node)
        .unwrap();
    store.write_sync(batch).unwrap();

    let frame = stored(&store, schema::CF_STATE_NODE, id.as_bytes());
    assert!(LocalMask::is_content_frame(&frame));
    assert_eq!(frame.len(), node.len() + 9, "header only, no tag");
    assert!(
        !frame
            .windows(node.len())
            .any(|window| window == node.as_slice())
    );
    assert_eq!(
        store
            .get_value(schema::CF_STATE_NODE, id.as_bytes())
            .unwrap(),
        Some(node.clone())
    );

    drop(store);
    let store = TraiDagStore::open_masked(&path, identity(), MASK).unwrap();
    assert_eq!(
        store
            .get_values(schema::CF_STATE_NODE, &[id.as_bytes().as_slice()])
            .unwrap(),
        vec![Some(node)],
        "the frame reads back after a restart"
    );
    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_damaged_or_moved_untagged_node_is_refused() {
    let path = test_directory("state-node-frames-damage");
    let store = TraiDagStore::open_masked(&path, identity(), MASK).unwrap();
    let (id, node) = leaf(6);
    let (other, other_node) = leaf(7);
    let mut batch = WriteBatch::default();
    store
        .put_state_node(&mut batch, id.as_bytes(), &node)
        .unwrap();
    store
        .put_state_node(&mut batch, other.as_bytes(), &other_node)
        .unwrap();
    store.write_sync(batch).unwrap();
    let frame = stored(&store, schema::CF_STATE_NODE, id.as_bytes());

    for position in [9, frame.len() / 2, frame.len() - 1, 6] {
        let mut damaged = frame.clone();
        damaged[position] ^= 0x10;
        put_raw(&store, schema::CF_STATE_NODE, id.as_bytes(), &damaged);
        assert!(
            matches!(
                store.get_value(schema::CF_STATE_NODE, id.as_bytes()),
                Err(StoreError::LocalMaskedValue)
            ),
            "a flipped bit at {position} is refused"
        );
    }
    let mut short = frame.clone();
    short.pop();
    put_raw(&store, schema::CF_STATE_NODE, id.as_bytes(), &short);
    assert!(
        store
            .get_value(schema::CF_STATE_NODE, id.as_bytes())
            .is_err()
    );

    put_raw(&store, schema::CF_STATE_NODE, other.as_bytes(), &frame);
    assert!(
        matches!(
            store.get_value(schema::CF_STATE_NODE, other.as_bytes()),
            Err(StoreError::LocalMaskedValue)
        ),
        "a frame moved to another key is refused"
    );
    put_raw(&store, schema::CF_WORK_BODY, id.as_bytes(), &frame);
    assert!(
        matches!(
            store.get_value(schema::CF_WORK_BODY, id.as_bytes()),
            Err(StoreError::LocalMaskedValue)
        ),
        "an untagged frame is never accepted outside the trie nodes"
    );

    drop(store);
    let store = TraiDagStore::open_masked(&path, identity(), MASK).unwrap();
    assert!(
        matches!(
            store.get_value(schema::CF_STATE_NODE, other.as_bytes()),
            Err(StoreError::LocalMaskedValue)
        ),
        "still refused after a restart"
    );
    drop(store);
    remove_test_directory(path);
}

#[test]
fn other_values_and_earlier_tagged_nodes_keep_their_tag() {
    let path = test_directory("state-node-frames-tagged");
    let store = TraiDagStore::open_masked(&path, identity(), MASK).unwrap();
    let (id, node) = leaf(8);
    let (earlier, earlier_node) = leaf(9);
    let foreign = Hash384([10; 48]);
    let junk = Hash384([11; 48]);
    let mut batch = WriteBatch::default();
    store
        .put_state_node(&mut batch, junk.as_bytes(), b"not a trie node")
        .unwrap();
    store
        .put_value(
            &mut batch,
            schema::CF_STATE_NODE,
            earlier.as_bytes(),
            &earlier_node,
        )
        .unwrap();
    store
        .put_state_node(&mut batch, id.as_bytes(), &node)
        .unwrap();
    // A node under the wrong key is no proof of itself and keeps the tag too.
    store
        .put_state_node(&mut batch, foreign.as_bytes(), &node)
        .unwrap();
    store.write_sync(batch).unwrap();

    let foreign_frame = stored(&store, schema::CF_STATE_NODE, foreign.as_bytes());
    for key in [foreign, earlier, junk] {
        assert!(!LocalMask::is_content_frame(&stored(
            &store,
            schema::CF_STATE_NODE,
            key.as_bytes()
        )));
    }

    drop(store);
    let store = TraiDagStore::open_masked(&path, identity(), MASK).unwrap();
    assert_eq!(
        store
            .get_value(schema::CF_STATE_NODE, junk.as_bytes())
            .unwrap(),
        Some(b"not a trie node".to_vec())
    );
    assert_eq!(
        store
            .get_value(schema::CF_STATE_NODE, foreign.as_bytes())
            .unwrap(),
        Some(node.clone())
    );
    assert_eq!(
        store
            .get_value(schema::CF_STATE_NODE, earlier.as_bytes())
            .unwrap(),
        Some(earlier_node),
        "a node framed before the change still reads"
    );
    assert_eq!(
        store
            .get_value(schema::CF_STATE_NODE, id.as_bytes())
            .unwrap(),
        Some(node)
    );
    let mut damaged = foreign_frame;
    let last = damaged.len() - 1;
    damaged[last] ^= 1;
    put_raw(&store, schema::CF_STATE_NODE, foreign.as_bytes(), &damaged);
    assert!(matches!(
        store.get_value(schema::CF_STATE_NODE, foreign.as_bytes()),
        Err(StoreError::LocalMaskedValue)
    ));
    drop(store);
    remove_test_directory(path);
}
