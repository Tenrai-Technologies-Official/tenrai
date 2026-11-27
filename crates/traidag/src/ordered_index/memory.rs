use super::{
    OrderedIndex, OrderedIndexError, OrderedIndexNodeReader, OrderedIndexUpdate,
    node::{Node, load_node},
};
use std::collections::BTreeMap;
use tenrai_primitives::Hash384;

/// In-memory content-addressed node store used by deterministic state tests and callers.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct OrderedIndexMemoryNodeStore {
    config_id: Option<Hash384>,
    nodes: BTreeMap<Hash384, Vec<u8>>,
}

impl OrderedIndexMemoryNodeStore {
    pub fn apply(
        &mut self,
        index: &OrderedIndex,
        update: &OrderedIndexUpdate,
    ) -> Result<(), OrderedIndexError> {
        if update.config_id() != index.config_id()
            || self.config_id.is_some_and(|id| id != index.config_id())
        {
            return Err(OrderedIndexError::ConfigMismatch);
        }
        if update.base_root() != index.root() {
            return Err(OrderedIndexError::StaleUpdate);
        }

        for (id, bytes) in &update.nodes {
            Node::decode(index, *id, bytes)?;
            if let Some(existing) = self.nodes.get(id)
                && existing != bytes
            {
                return Err(OrderedIndexError::NodeConflict);
            }
        }

        let combined = CombinedReader {
            existing: &self.nodes,
            staged: &update.nodes,
        };
        for (id, bytes) in &update.nodes {
            match Node::decode(index, *id, bytes)? {
                Node::Leaf(_) => {}
                Node::Branch(branch) => {
                    load_node(index, &combined, branch.left)?;
                    load_node(index, &combined, branch.right)?;
                }
            }
        }
        if update.root() != index.empty_root() {
            load_node(index, &combined, update.root())?;
        }

        self.nodes
            .extend(update.nodes.iter().map(|(id, bytes)| (*id, bytes.clone())));
        self.config_id = Some(index.config_id());
        Ok(())
    }

    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    pub fn node_bytes(&self, id: Hash384) -> Option<&[u8]> {
        self.nodes.get(&id).map(Vec::as_slice)
    }
}

impl OrderedIndexNodeReader for OrderedIndexMemoryNodeStore {
    fn read_ordered_index_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, OrderedIndexError> {
        Ok(self.nodes.get(&id).cloned())
    }
}

struct CombinedReader<'a> {
    existing: &'a BTreeMap<Hash384, Vec<u8>>,
    staged: &'a BTreeMap<Hash384, Vec<u8>>,
}

impl OrderedIndexNodeReader for CombinedReader<'_> {
    fn read_ordered_index_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, OrderedIndexError> {
        Ok(self
            .staged
            .get(&id)
            .or_else(|| self.existing.get(&id))
            .cloned())
    }
}
