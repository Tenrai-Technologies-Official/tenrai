use super::{Child, MapError, Node, NodeReader, StateMap, StateUpdate};
use std::collections::BTreeMap;
use tenrai_primitives::Hash384;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct MemoryNodeStore {
    nodes: BTreeMap<Hash384, Vec<u8>>,
}

impl MemoryNodeStore {
    pub fn apply(&mut self, map: &StateMap, update: StateUpdate) -> Result<(), MapError> {
        if update.config_id() != map.config_id() {
            return Err(MapError::ConfigMismatch);
        }

        let staged: BTreeMap<Hash384, Vec<u8>> = update
            .nodes()
            .map(|(id, bytes)| (id, bytes.to_vec()))
            .collect();
        for (id, bytes) in &staged {
            if let Some(existing) = self.nodes.get(id)
                && existing != bytes
            {
                return Err(MapError::NodeConflict);
            }
        }

        let combined = CombinedReader {
            existing: &self.nodes,
            staged: &staged,
        };
        for (id, bytes) in &staged {
            let node = Node::decode(map.config(), *id, bytes)?;
            validate_children(map, &combined, &node)?;
        }
        if update.root() != map.config().empty_root()
            && combined.read_node(update.root())?.is_none()
        {
            return Err(MapError::MissingNode);
        }

        self.nodes.extend(staged);
        Ok(())
    }

    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    pub fn node_bytes(&self, id: Hash384) -> Option<&[u8]> {
        self.nodes.get(&id).map(Vec::as_slice)
    }
}

impl NodeReader for MemoryNodeStore {
    fn read_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, MapError> {
        Ok(self.nodes.get(&id).cloned())
    }
}

struct CombinedReader<'a> {
    existing: &'a BTreeMap<Hash384, Vec<u8>>,
    staged: &'a BTreeMap<Hash384, Vec<u8>>,
}

impl NodeReader for CombinedReader<'_> {
    fn read_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, MapError> {
        Ok(self
            .staged
            .get(&id)
            .or_else(|| self.existing.get(&id))
            .cloned())
    }
}

fn validate_children(
    map: &StateMap,
    reader: &CombinedReader<'_>,
    node: &Node,
) -> Result<(), MapError> {
    match node {
        Node::Leaf { .. } => Ok(()),
        Node::Branch { left, right, .. } => {
            check_child(map, reader, *left)?;
            check_child(map, reader, *right)
        }
        Node::Extension { child, .. } => {
            let resolved = map.node(reader, child.hash)?;
            if resolved.subtotal()? != child.subtotal {
                return Err(MapError::SubtotalMismatch);
            }
            if matches!(resolved, Node::Extension { .. }) {
                return Err(MapError::ExtensionChainsExtension);
            }
            Ok(())
        }
    }
}

fn check_child(map: &StateMap, reader: &CombinedReader<'_>, child: Child) -> Result<(), MapError> {
    if child.hash == map.config().empty_root() {
        return Err(MapError::NonCanonicalBranch);
    }
    if map.node(reader, child.hash)?.subtotal()? != child.subtotal {
        return Err(MapError::SubtotalMismatch);
    }
    Ok(())
}
