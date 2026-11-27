use super::StagedNodeReader;
use crate::{
    ordered_index::{OrderedIndex, OrderedIndexConfig, OrderedIndexError, OrderedIndexNodeReader},
    patricia::{MapError, NodeReader},
};
use std::collections::BTreeMap;
use tenrai_primitives::Hash384;

const DOMAIN: &[u8] = b"TRAI_STAGED_ORDERED_INDEX_TEST_V1";

#[derive(Default)]
struct Reader {
    nodes: BTreeMap<Hash384, Vec<u8>>,
}

impl NodeReader for Reader {
    fn read_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, MapError> {
        Ok(self.nodes.get(&id).cloned())
    }
}

impl OrderedIndexNodeReader for Reader {
    fn read_ordered_index_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, OrderedIndexError> {
        Ok(self.nodes.get(&id).cloned())
    }
}

fn commit(reader: &mut Reader, update: &crate::ordered_index::OrderedIndexUpdate) {
    reader
        .nodes
        .extend(update.nodes().map(|(id, bytes)| (id, bytes.to_vec())));
}

#[test]
fn ordered_index_reader_prefers_staged_bytes_and_falls_back_to_the_base_reader() {
    let id = Hash384([7; 48]);
    let fallback_id = Hash384([8; 48]);
    let mut base = Reader::default();
    base.nodes.insert(id, b"base".to_vec());
    base.nodes.insert(fallback_id, b"fallback".to_vec());
    let staged = BTreeMap::from([(id, b"staged".to_vec())]);
    let reader = StagedNodeReader::new(&base, &staged);

    assert_eq!(
        OrderedIndexNodeReader::read_ordered_index_node(&reader, id),
        Ok(Some(b"staged".to_vec()))
    );
    assert_eq!(
        OrderedIndexNodeReader::read_ordered_index_node(&reader, fallback_id),
        Ok(Some(b"fallback".to_vec()))
    );
}

#[test]
fn ordered_index_reads_staged_nodes_before_the_base_reader() {
    let mut base = Reader::default();
    let index = OrderedIndex::new(OrderedIndexConfig::new(DOMAIN, 64, 128)).unwrap();
    let initial = index
        .insert(&base, b"alpha".to_vec(), b"one".to_vec())
        .unwrap();
    let index = index.apply(&initial).unwrap();
    commit(&mut base, &initial);

    let update = index
        .insert(&base, b"beta".to_vec(), b"two".to_vec())
        .unwrap();
    let successor = index.apply(&update).unwrap();
    let staged: BTreeMap<Hash384, Vec<u8>> = update
        .nodes()
        .map(|(id, bytes)| (id, bytes.to_vec()))
        .collect();
    let reader = StagedNodeReader::new(&base, &staged);

    assert_eq!(
        successor.get(&reader, b"alpha").unwrap().unwrap().value(),
        b"one"
    );
    assert_eq!(
        successor.get(&reader, b"beta").unwrap().unwrap().value(),
        b"two"
    );
}
