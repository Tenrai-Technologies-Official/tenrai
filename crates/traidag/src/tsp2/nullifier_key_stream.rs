//! Bounded replay of the already committed permanent-nullifier key set.

use super::nullifier_set::{
    TSP2_NULLIFIER_SET_MAP_CONFIG, TSP2_NULLIFIER_SET_MARKER, tsp2_nullifier_set_map_key,
};
use super::{Tsp2NoteNullifier, Tsp2NullifierUpdateError};
use crate::patricia::SortedKeyRoot;
use tenrai_primitives::Hash384;

#[derive(Clone)]
pub struct Tsp2NullifierKeyRootCheck {
    frontier: SortedKeyRoot,
}

impl Default for Tsp2NullifierKeyRootCheck {
    fn default() -> Self {
        Self {
            frontier: SortedKeyRoot::new(TSP2_NULLIFIER_SET_MAP_CONFIG, &TSP2_NULLIFIER_SET_MARKER),
        }
    }
}

impl Tsp2NullifierKeyRootCheck {
    /// A wallet derives its own comparison keys locally and sends none of them to a node.
    pub fn key_of(nullifier: Tsp2NoteNullifier) -> Hash384 {
        tsp2_nullifier_set_map_key(nullifier)
    }

    pub fn insert_keys(&mut self, keys: &[Hash384]) -> Result<(), Tsp2NullifierUpdateError> {
        for key in keys {
            self.frontier.insert(*key.as_bytes())?;
        }
        Ok(())
    }

    pub fn root(&self) -> Result<Hash384, Tsp2NullifierUpdateError> {
        Ok(self.frontier.root()?)
    }

    pub const fn count(&self) -> u64 {
        self.frontier.count()
    }

    pub fn previous(&self) -> Option<Hash384> {
        self.frontier.previous().map(Hash384)
    }

    pub fn checkpoint(&self) -> Vec<u8> {
        self.frontier.checkpoint()
    }

    pub fn from_checkpoint(bytes: &[u8]) -> Result<Self, Tsp2NullifierUpdateError> {
        Ok(Self {
            frontier: SortedKeyRoot::from_checkpoint(
                TSP2_NULLIFIER_SET_MAP_CONFIG,
                &TSP2_NULLIFIER_SET_MARKER,
                bytes,
            )?,
        })
    }
}
