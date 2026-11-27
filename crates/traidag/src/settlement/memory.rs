use super::layout::{forfeiture_expiry_index_config, member_index_config, ready_index_config};
use super::{SettlementError, SettlementState, SettlementUpdate};
use crate::ordered_index::{
    OrderedIndex, OrderedIndexError, OrderedIndexMemoryNodeStore, OrderedIndexNodeReader,
};
use crate::patricia::{MemoryNodeStore, NodeReader};
use tenrai_primitives::Hash384;

/// In-memory authenticated storage used by settlement tests and transition staging.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SettlementMemoryNodeStore {
    anchors: MemoryNodeStore,
    members: OrderedIndexMemoryNodeStore,
    ready: OrderedIndexMemoryNodeStore,
    stake_pools: MemoryNodeStore,
    slash_forfeitures: MemoryNodeStore,
    slash_forfeiture_expiry: OrderedIndexMemoryNodeStore,
}

impl SettlementMemoryNodeStore {
    pub fn apply(
        &mut self,
        state: &SettlementState,
        update: &SettlementUpdate,
    ) -> Result<(), SettlementError> {
        state.apply(update)?;
        let mut staged = self.clone();

        if let Some(anchor_update) = update.anchor_update() {
            staged
                .anchors
                .apply(state.anchors(), anchor_update.clone())?;
        }
        if let Some(member_update) = update.member_update() {
            let base = OrderedIndex::from_root(member_index_config(), member_update.base_root())?;
            staged.members.apply(&base, member_update)?;
        }
        if let Some(ready_update) = update.ready_update() {
            let base = OrderedIndex::from_root(ready_index_config(), ready_update.base_root())?;
            staged.ready.apply(&base, ready_update)?;
        }
        if let Some(pool_update) = update.stake_pool_update() {
            staged
                .stake_pools
                .apply(state.stake_pools(), pool_update.clone())?;
        }
        if let Some(forfeiture_update) = update.slash_forfeiture_update() {
            staged
                .slash_forfeitures
                .apply(state.slash_forfeitures(), forfeiture_update.clone())?;
        }
        if let Some(expiry_update) = update.slash_forfeiture_expiry_update() {
            let base = OrderedIndex::from_root(
                forfeiture_expiry_index_config(),
                expiry_update.base_root(),
            )?;
            staged.slash_forfeiture_expiry.apply(&base, expiry_update)?;
        }

        *self = staged;
        Ok(())
    }

    pub fn anchor_node_count(&self) -> usize {
        self.anchors.node_count()
    }

    pub fn member_node_count(&self) -> usize {
        self.members.node_count()
    }

    pub fn ready_node_count(&self) -> usize {
        self.ready.node_count()
    }
}

impl NodeReader for SettlementMemoryNodeStore {
    fn read_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, crate::patricia::MapError> {
        let mut found = None;
        for node in [
            self.anchors.read_node(id)?,
            self.stake_pools.read_node(id)?,
            self.slash_forfeitures.read_node(id)?,
        ]
        .into_iter()
        .flatten()
        {
            if found.as_ref().is_some_and(|existing| existing != &node) {
                return Err(crate::patricia::MapError::NodeConflict);
            }
            found = Some(node);
        }
        Ok(found)
    }
}

impl OrderedIndexNodeReader for SettlementMemoryNodeStore {
    fn read_ordered_index_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, OrderedIndexError> {
        let mut found = None;
        for node in [
            self.members.read_ordered_index_node(id)?,
            self.ready.read_ordered_index_node(id)?,
            self.slash_forfeiture_expiry.read_ordered_index_node(id)?,
        ]
        .into_iter()
        .flatten()
        {
            if found.as_ref().is_some_and(|existing| existing != &node) {
                return Err(OrderedIndexError::NodeConflict);
            }
            found = Some(node);
        }
        Ok(found)
    }
}
