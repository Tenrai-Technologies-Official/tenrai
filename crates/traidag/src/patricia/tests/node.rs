use crate::patricia::{
    CHILD_BYTES, Child, KEY_BITS, KEY_BYTES, Key, MapError, Node, PatriciaConfig, TAG_LEAF,
    key_bit, masked_path, set_key_bit,
};
use crate::patricia::{max_node_bytes, node_depth};
use tenrai_primitives::Hash384;

const DOMAIN: &[u8] = b"TRAI_PATRICIA_NODE_TEST";
const CONFIG: PatriciaConfig = PatriciaConfig::new(DOMAIN, 230);

fn key(marker: u8) -> Key {
    [marker; KEY_BYTES]
}

fn child(marker: u8, subtotal: u128) -> Child {
    Child::new(Hash384([marker; 48]), subtotal)
}

fn leaf() -> Node {
    Node::Leaf {
        key: key(1),
        value: vec![9; 64],
        subtotal: 77,
    }
}

fn branch() -> Node {
    Node::Branch {
        depth: 17,
        left: child(2, 5),
        right: child(3, 6),
    }
}

fn extension() -> Node {
    Node::Extension {
        start: 0,
        length: 16,
        path: masked_path(&key(0xf0), 0, 16),
        child: child(4, 11),
    }
}

fn round_trip(node: &Node) {
    let id = node.id(CONFIG).unwrap();
    let bytes = node.encode();
    assert_eq!(Node::decode(CONFIG, id, &bytes).unwrap(), *node);
}

#[test]
fn every_node_kind_round_trips_through_storage() {
    for node in [leaf(), branch(), extension()] {
        round_trip(&node);
    }
}

#[test]
fn path_mask_preserves_the_requested_bits_at_every_boundary() {
    let path = core::array::from_fn(|byte| (byte as u8).wrapping_mul(71) ^ 0xa5);
    for start in 0..=KEY_BITS + 1 {
        for end in start..=KEY_BITS + 1 {
            let length = end - start;
            let mut expected = [0; KEY_BYTES];
            for bit in start..end.min(KEY_BITS) {
                set_key_bit(&mut expected, bit, key_bit(&path, bit));
            }
            assert_eq!(masked_path(&path, start, length), expected);
        }
    }
}

#[test]
fn a_node_stored_under_the_wrong_key_is_rejected() {
    for node in [leaf(), branch(), extension()] {
        assert_eq!(
            Node::decode(CONFIG, Hash384([0xaa; 48]), &node.encode()),
            Err(MapError::NodeHashMismatch)
        );
    }
}

#[test]
fn a_tampered_subtotal_changes_the_identity() {
    let node = leaf();
    let id = node.id(CONFIG).unwrap();
    let mut bytes = node.encode();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    assert_eq!(
        Node::decode(CONFIG, id, &bytes),
        Err(MapError::NodeHashMismatch)
    );
}

#[test]
fn trailing_bytes_are_not_ignored() {
    for node in [leaf(), branch(), extension()] {
        let id = node.id(CONFIG).unwrap();
        let mut bytes = node.encode();
        bytes.push(0);
        assert_eq!(
            Node::decode(CONFIG, id, &bytes),
            Err(MapError::MalformedNode)
        );
    }
}

#[test]
fn a_truncated_node_is_not_read_as_a_shorter_one() {
    for node in [leaf(), branch(), extension()] {
        let id = node.id(CONFIG).unwrap();
        let bytes = node.encode();
        assert_eq!(
            Node::decode(CONFIG, id, &bytes[..bytes.len() - 1]),
            Err(MapError::MalformedNode)
        );
    }
    assert_eq!(
        Node::decode(CONFIG, Hash384([0; 48]), &[]),
        Err(MapError::MalformedNode)
    );
}

#[test]
fn an_unknown_tag_is_refused() {
    assert_eq!(
        Node::decode(CONFIG, Hash384([0; 48]), &[9, 0, 0]),
        Err(MapError::UnknownNodeTag)
    );
}

#[test]
fn a_record_wider_than_the_map_is_refused_before_it_is_read() {
    let node = Node::Leaf {
        key: key(1),
        value: vec![3; 231],
        subtotal: 1,
    };
    let id = node.id(CONFIG).unwrap();
    assert_eq!(
        Node::decode(CONFIG, id, &node.encode()),
        Err(MapError::NodeTooLarge)
    );

    let mut oversized = vec![TAG_LEAF];
    oversized.extend_from_slice(&key(1));
    oversized.extend_from_slice(&5_000_u32.to_be_bytes());
    oversized.extend_from_slice(&[0; 16]);
    assert_eq!(
        Node::decode(CONFIG, id, &oversized),
        Err(MapError::ValueTooLarge)
    );
}

#[test]
fn padding_outside_an_extension_span_is_refused() {
    let node = extension();
    let id = node.id(CONFIG).unwrap();
    let mut bytes = node.encode();
    let path_start = 5;
    let mut path: Key = bytes[path_start..path_start + KEY_BYTES]
        .try_into()
        .unwrap();
    set_key_bit(&mut path, 300, true);
    bytes[path_start..path_start + KEY_BYTES].copy_from_slice(&path);
    assert_eq!(
        Node::decode(CONFIG, id, &bytes),
        Err(MapError::NonCanonicalPadding)
    );
}

#[test]
fn a_zero_length_or_overrunning_extension_is_refused() {
    let node = extension();
    let id = node.id(CONFIG).unwrap();

    let mut empty_span = node.encode();
    empty_span[3..5].copy_from_slice(&0_u16.to_be_bytes());
    assert_eq!(
        Node::decode(CONFIG, id, &empty_span),
        Err(MapError::ZeroLengthExtension)
    );

    let mut overrun = node.encode();
    overrun[1..3].copy_from_slice(&(KEY_BITS - 1).to_be_bytes());
    overrun[3..5].copy_from_slice(&64_u16.to_be_bytes());
    assert_eq!(
        Node::decode(CONFIG, id, &overrun),
        Err(MapError::DepthOutOfRange)
    );
}

#[test]
fn the_storage_bound_covers_every_node_kind() {
    let bound = max_node_bytes(CONFIG);
    let widest = Node::Leaf {
        key: key(1),
        value: vec![3; 230],
        subtotal: 1,
    };
    for node in [leaf(), branch(), extension(), widest.clone()] {
        assert!(node.encode().len() <= bound);
    }
    assert_eq!(widest.encode().len(), bound);
    assert_eq!(bound, 1 + KEY_BYTES + 4 + 16 + 230);
    assert!(bound > 1 + 2 + CHILD_BYTES * 2);
}

#[test]
fn the_depth_of_a_node_reads_from_its_encoding() {
    assert_eq!(node_depth(&branch().encode()), Some(17));
    assert_eq!(node_depth(&extension().encode()), Some(0));
    assert_eq!(node_depth(&leaf().encode()), None);
    assert_eq!(node_depth(&[]), None);
    assert_eq!(node_depth(&branch().encode()[..2]), None);
}
