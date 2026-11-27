use super::staged_node_reader::StagedNodeReader;
use crate::{
    KeyRegistry, KeyRegistryError, KeyRegistryNodeReader, KeyRegistryOverlayLimits,
    KeyRegistryRecord, KeyRegistryUpdate,
};
use std::collections::BTreeMap;
use tenrai_primitives::Hash384;
use thiserror::Error;

/// Sequential key-registry staging for transparent cut execution.
pub(crate) struct KeyRegistryStage<'a, R: KeyRegistryNodeReader> {
    base: KeyRegistry,
    current: KeyRegistry,
    reader: &'a R,
    staged_nodes: BTreeMap<Hash384, Vec<u8>>,
    updates: Vec<KeyRegistryUpdate>,
}

impl<'a, R: KeyRegistryNodeReader> Clone for KeyRegistryStage<'a, R> {
    fn clone(&self) -> Self {
        Self {
            base: self.base.clone(),
            current: self.current.clone(),
            reader: self.reader,
            staged_nodes: self.staged_nodes.clone(),
            updates: self.updates.clone(),
        }
    }
}

/// One key-registry transition checked before it becomes visible to later operations.
#[derive(Clone)]
pub(crate) struct PreparedKeyRegistryStageUpdate {
    next: KeyRegistry,
    update: KeyRegistryUpdate,
}

#[derive(Debug, Error)]
pub(crate) enum KeyRegistryStageError {
    #[error("a staged key-registry node conflicts with an existing node ID")]
    NodeConflict,
    #[error(transparent)]
    Registry(#[from] KeyRegistryError),
}

impl<'a, R: KeyRegistryNodeReader> KeyRegistryStage<'a, R> {
    pub(crate) fn new(base: KeyRegistry, reader: &'a R) -> Self {
        Self {
            current: base.clone(),
            base,
            reader,
            staged_nodes: BTreeMap::new(),
            updates: Vec::new(),
        }
    }

    pub(crate) const fn current_root(&self) -> Hash384 {
        self.current.root()
    }

    pub(crate) const fn base_root(&self) -> Hash384 {
        self.base.root()
    }

    /// Builds a key update without exposing it to later registrations.
    pub(crate) fn prepare_records(
        &self,
        records: &[KeyRegistryRecord],
    ) -> Result<Option<PreparedKeyRegistryStageUpdate>, KeyRegistryStageError> {
        if records.is_empty() {
            return Ok(None);
        }

        let reader = StagedNodeReader::new(self.reader, &self.staged_nodes);
        let mut overlay = self
            .current
            .overlay(&reader, KeyRegistryOverlayLimits::default())?;
        for record in records {
            overlay.insert(record.clone())?;
        }
        let update = overlay.finish()?;
        if update.root() == self.current.root() {
            return Ok(None);
        }
        let next = self.current.apply(&update)?;
        self.ensure_nodes_are_consistent(&update)?;
        Ok(Some(PreparedKeyRegistryStageUpdate { next, update }))
    }

    pub(crate) fn commit(&mut self, prepared: PreparedKeyRegistryStageUpdate) {
        for (id, bytes) in prepared.update.nodes() {
            self.staged_nodes
                .entry(id)
                .or_insert_with(|| bytes.to_vec());
        }
        self.current = prepared.next;
        self.updates.push(prepared.update);
    }

    pub(crate) fn into_updates(self) -> (Hash384, Hash384, Vec<KeyRegistryUpdate>) {
        (self.base.root(), self.current.root(), self.updates)
    }

    fn ensure_nodes_are_consistent(
        &self,
        update: &KeyRegistryUpdate,
    ) -> Result<(), KeyRegistryStageError> {
        for (id, bytes) in update.nodes() {
            if self
                .staged_nodes
                .get(&id)
                .is_some_and(|existing| existing.as_slice() != bytes)
            {
                return Err(KeyRegistryStageError::NodeConflict);
            }
        }
        Ok(())
    }
}

impl PreparedKeyRegistryStageUpdate {
    pub(crate) fn nodes(&self) -> impl Iterator<Item = (Hash384, &[u8])> {
        self.update.nodes()
    }
}
