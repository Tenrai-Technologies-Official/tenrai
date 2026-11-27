use crate::{
    ordered_index::{OrderedIndexError, OrderedIndexNodeReader},
    patricia::{MapError, NodeReader},
};
use std::collections::BTreeMap;
use tenrai_primitives::Hash384;

pub(crate) struct StagedNodeReader<'a, R> {
    base: &'a R,
    staged: &'a BTreeMap<Hash384, Vec<u8>>,
}

impl<'a, R> StagedNodeReader<'a, R> {
    pub(crate) const fn new(base: &'a R, staged: &'a BTreeMap<Hash384, Vec<u8>>) -> Self {
        Self { base, staged }
    }
}

impl<R: NodeReader> NodeReader for StagedNodeReader<'_, R> {
    fn read_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, MapError> {
        if let Some(bytes) = self.staged.get(&id) {
            return Ok(Some(bytes.clone()));
        }
        self.base.read_node(id)
    }
}

impl<R: OrderedIndexNodeReader> OrderedIndexNodeReader for StagedNodeReader<'_, R> {
    fn read_ordered_index_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, OrderedIndexError> {
        if let Some(bytes) = self.staged.get(&id) {
            return Ok(Some(bytes.clone()));
        }
        self.base.read_ordered_index_node(id)
    }
}

#[cfg(test)]
#[path = "tests/staged_node_reader.rs"]
mod tests;
