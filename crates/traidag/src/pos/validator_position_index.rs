use crate::patricia::{
    Key, MapError, MapValue, NodeReader, OverlayLimits, StateMap, StateUpdate, WalkError,
    WalkLimits,
};
use crate::state::StateNodeClosureSink;
use tenrai_primitives::{Hash384, sha384_domain_hash};
use thiserror::Error;

/// Domain of the authenticated, per-validator live-position set.
pub const VALIDATOR_POSITION_INDEX_MAP_DOMAIN: &[u8] = b"TRAI_VALIDATOR_POSITION_INDEX_V1";
pub const VALIDATOR_POSITION_INDEX_KEY_DOMAIN: &[u8] = b"TRAI_VALIDATOR_POSITION_INDEX_KEY_V1";
pub const VALIDATOR_POSITION_INDEX_VALUE_BYTES: usize = 48;

use crate::patricia::maps::VALIDATOR_POSITION_INDEX_MAP as INDEX_MAP_CONFIG;

/// A validator's live stake positions; its root is committed by the validator record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ValidatorPositionIndex {
    validator_id: Hash384,
    map: StateMap,
}

/// A nested-index update, bound to the validator record that adopts its root.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ValidatorPositionIndexUpdate {
    validator_id: Hash384,
    inner: StateUpdate,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum ValidatorPositionIndexError {
    #[error("validator-position index entry is not canonically encoded")]
    Value,
    #[error("validator-position index contains a zero position identifier")]
    ZeroPosition,
    #[error("validator-position index contains a duplicate position identifier")]
    DuplicatePosition,
    #[error("validator-position index exceeds its profiled position capacity")]
    Capacity,
    #[error("validator-position index arithmetic overflowed")]
    Overflow,
    #[error(transparent)]
    Map(#[from] MapError),
}

impl ValidatorPositionIndex {
    pub(crate) fn empty(validator_id: Hash384) -> Self {
        Self {
            validator_id,
            map: StateMap::new(INDEX_MAP_CONFIG),
        }
    }

    pub(crate) fn from_root(validator_id: Hash384, root: Hash384) -> Self {
        Self {
            validator_id,
            map: StateMap::from_root(INDEX_MAP_CONFIG, root),
        }
    }

    pub(crate) fn insert<R: NodeReader>(
        &self,
        reader: &R,
        position_id: Hash384,
        max_positions: u32,
    ) -> Result<StateUpdate, ValidatorPositionIndexError> {
        if position_id == Hash384::ZERO {
            return Err(ValidatorPositionIndexError::ZeroPosition);
        }
        let mut overlay = self.map.overlay_with_limits(
            reader,
            OverlayLimits {
                max_nodes: update_node_budget(max_positions)?,
                max_changes: 1,
            },
        )?;
        overlay.insert(
            self.position_key(position_id),
            MapValue::new(position_id.as_bytes().to_vec(), 0),
        )?;
        Ok(overlay.finish()?)
    }

    pub(crate) fn remove<R: NodeReader>(
        &self,
        reader: &R,
        position_id: Hash384,
        max_positions: u32,
    ) -> Result<StateUpdate, ValidatorPositionIndexError> {
        if position_id == Hash384::ZERO {
            return Err(ValidatorPositionIndexError::ZeroPosition);
        }
        let mut overlay = self.map.overlay_with_limits(
            reader,
            OverlayLimits {
                max_nodes: update_node_budget(max_positions)?,
                max_changes: 1,
            },
        )?;
        if overlay.remove(self.position_key(position_id))?.is_none() {
            return Err(ValidatorPositionIndexError::Value);
        }
        Ok(overlay.finish()?)
    }

    pub(crate) fn position_ids<R: NodeReader>(
        &self,
        reader: &R,
        limits: WalkLimits,
    ) -> Result<Vec<Hash384>, ValidatorPositionIndexError> {
        let mut ids = Vec::new();
        match self.map.visit_leaves(reader, limits, |key, value| {
            if value.subtotal() != 0 {
                return Err(ValidatorPositionIndexError::Value);
            }
            let bytes: [u8; VALIDATOR_POSITION_INDEX_VALUE_BYTES] = value
                .bytes()
                .try_into()
                .map_err(|_| ValidatorPositionIndexError::Value)?;
            let position_id = Hash384(bytes);
            if position_id == Hash384::ZERO || self.position_key(position_id) != key {
                return Err(ValidatorPositionIndexError::Value);
            }
            ids.push(position_id);
            Ok(())
        }) {
            Ok(_) => {}
            Err(WalkError::Map(error)) => return Err(error.into()),
            Err(WalkError::Visitor(error)) => return Err(error),
        }
        ids.sort_unstable();
        if ids.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(ValidatorPositionIndexError::DuplicatePosition);
        }
        Ok(ids)
    }

    pub(crate) fn contains<R: NodeReader>(
        &self,
        reader: &R,
        position_id: Hash384,
    ) -> Result<bool, ValidatorPositionIndexError> {
        if position_id == Hash384::ZERO {
            return Err(ValidatorPositionIndexError::ZeroPosition);
        }
        let key = self.position_key(position_id);
        let Some(value) = self.map.get(reader, key)? else {
            return Ok(false);
        };
        let bytes: [u8; VALIDATOR_POSITION_INDEX_VALUE_BYTES] = value
            .bytes()
            .try_into()
            .map_err(|_| ValidatorPositionIndexError::Value)?;
        if value.subtotal() != 0 || Hash384(bytes) != position_id {
            return Err(ValidatorPositionIndexError::Value);
        }
        Ok(true)
    }

    pub(crate) fn collect_closure_nodes<S: StateNodeClosureSink + ?Sized>(
        &self,
        sink: &mut S,
    ) -> Result<(), ValidatorPositionIndexError> {
        sink.retain_state_map_nodes(&self.map)?;
        Ok(())
    }

    fn position_key(&self, position_id: Hash384) -> Key {
        position_key(self.validator_id, position_id)
    }
}

/// Verifies a position against the retained index of one validator.
pub fn validator_position_index_contains<R: NodeReader>(
    reader: &R,
    validator_id: Hash384,
    root: Hash384,
    position_id: Hash384,
) -> Result<bool, ValidatorPositionIndexError> {
    ValidatorPositionIndex::from_root(validator_id, root).contains(reader, position_id)
}

/// The singleton index for a first self-bond; persist its nodes with the adopting update.
pub fn initial_validator_position_index_update<R: NodeReader>(
    reader: &R,
    validator_id: Hash384,
    self_bond_position_id: Hash384,
    max_positions: u32,
) -> Result<StateUpdate, ValidatorPositionIndexError> {
    ValidatorPositionIndex::empty(validator_id).insert(reader, self_bond_position_id, max_positions)
}

impl ValidatorPositionIndexUpdate {
    pub(crate) fn new(validator_id: Hash384, inner: StateUpdate) -> Self {
        Self {
            validator_id,
            inner,
        }
    }

    pub(crate) const fn validator_id(&self) -> Hash384 {
        self.validator_id
    }

    pub(crate) const fn base_root(&self) -> Hash384 {
        self.inner.base_root()
    }

    pub(crate) const fn root(&self) -> Hash384 {
        self.inner.root()
    }

    pub(crate) fn nodes(&self) -> impl Iterator<Item = (Hash384, &[u8])> {
        self.inner.nodes()
    }

    #[cfg(test)]
    pub(crate) fn apply_to_memory_store(
        &self,
        store: &mut crate::patricia::MemoryNodeStore,
    ) -> Result<(), ValidatorPositionIndexError> {
        let index = ValidatorPositionIndex::from_root(self.validator_id, self.base_root());
        store.apply(&index.map, self.inner.clone())?;
        Ok(())
    }
}

pub(crate) fn walk_limits(max_positions: u32) -> Result<WalkLimits, ValidatorPositionIndexError> {
    let leaves =
        usize::try_from(max_positions).map_err(|_| ValidatorPositionIndexError::Capacity)?;
    if leaves == 0 {
        return Err(ValidatorPositionIndexError::Capacity);
    }
    // Fewer than 4N nodes for N leaves, plus a root slot for the first insert.
    let nodes = leaves
        .checked_mul(4)
        .and_then(|value| value.checked_add(1))
        .ok_or(ValidatorPositionIndexError::Overflow)?;
    Ok(WalkLimits::new(nodes, leaves))
}

fn update_node_budget(max_positions: u32) -> Result<usize, ValidatorPositionIndexError> {
    Ok(walk_limits(max_positions)?.max_nodes)
}

fn position_key(validator_id: Hash384, position_id: Hash384) -> Key {
    *sha384_domain_hash(
        VALIDATOR_POSITION_INDEX_KEY_DOMAIN,
        &[validator_id.as_bytes(), position_id.as_bytes()],
    )
    .as_bytes()
}

#[cfg(test)]
#[path = "tests/validator_position_index.rs"]
mod tests;
