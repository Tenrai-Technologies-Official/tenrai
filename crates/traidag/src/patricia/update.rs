use super::{Key, MapError};
use std::collections::BTreeMap;
use tenrai_primitives::Hash384;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OverlayLimits {
    pub max_nodes: usize,
    pub max_changes: usize,
}

impl Default for OverlayLimits {
    fn default() -> Self {
        Self {
            max_nodes: 65_536,
            max_changes: 16_384,
        }
    }
}

impl OverlayLimits {
    pub(crate) fn validate(self) -> Result<(), MapError> {
        if self.max_nodes == 0 || self.max_changes == 0 {
            return Err(MapError::UpdateLimit);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MapValue {
    bytes: Vec<u8>,
    subtotal: u128,
}

impl MapValue {
    pub fn new(bytes: Vec<u8>, subtotal: u128) -> Self {
        Self { bytes, subtotal }
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub const fn subtotal(&self) -> u128 {
        self.subtotal
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MapChange {
    pub(super) key: Key,
    pub(super) before: Option<MapValue>,
    pub(super) after: Option<MapValue>,
}

impl MapChange {
    pub const fn key(&self) -> Key {
        self.key
    }

    pub fn before(&self) -> Option<&MapValue> {
        self.before.as_ref()
    }

    pub fn after(&self) -> Option<&MapValue> {
        self.after.as_ref()
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct StateDelta {
    pub(super) changes: Vec<MapChange>,
}

impl StateDelta {
    pub fn changes(&self) -> &[MapChange] {
        &self.changes
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StateUpdate {
    pub(super) config_id: Hash384,
    pub(super) base_root: Hash384,
    pub(super) root: Hash384,
    pub(super) total: u128,
    pub(super) nodes: BTreeMap<Hash384, Vec<u8>>,
    pub(super) delta: StateDelta,
}

impl StateUpdate {
    pub const fn config_id(&self) -> Hash384 {
        self.config_id
    }

    pub const fn base_root(&self) -> Hash384 {
        self.base_root
    }

    pub const fn root(&self) -> Hash384 {
        self.root
    }

    pub const fn total(&self) -> u128 {
        self.total
    }

    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    pub fn nodes(&self) -> impl Iterator<Item = (Hash384, &[u8])> {
        self.nodes.iter().map(|(id, bytes)| (*id, bytes.as_slice()))
    }

    pub const fn delta(&self) -> &StateDelta {
        &self.delta
    }
}
