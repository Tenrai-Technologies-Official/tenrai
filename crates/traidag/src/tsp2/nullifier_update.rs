//! Verify public nullifier updates between certified roots without revealing
//! wallet interests. Archive nodes serve retained paths. Other nodes can
//! rebuild a one-page gap from the later set.

use std::cell::RefCell;
use std::collections::BTreeMap;

use tenrai_primitives::Hash384;
use thiserror::Error;

use super::Tsp2NoteNullifier;
use super::nullifier_set::{
    TSP2_NULLIFIER_SET_MAP_CONFIG, TSP2_NULLIFIER_SET_MARKER, tsp2_nullifier_set_map_key,
};
use crate::Decoder;
use crate::patricia::{
    Key, MapError, MapValue, NodeReader, OverlayLimits, StateMap, max_node_bytes,
};

/// The most nullifiers one proof covers: a node builds it per request, and at this size it stays
/// below half the size of a signed answer even for a set of a billion nullifiers.
pub const TSP2_NULLIFIER_UPDATE_MAX_ROWS: usize = 512;
/// A node holds at most this many nodes per row of a proof.
const NODES_PER_ROW: usize = 1_024;

#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum Tsp2NullifierUpdateError {
    #[error("the update covers more than {TSP2_NULLIFIER_UPDATE_MAX_ROWS} nullifiers")]
    TooManyRows,
    #[error("the update is malformed")]
    Malformed,
    #[error("a nullifier of the update is not in the later set")]
    NotInLaterSet,
    #[error("the nullifiers and nodes do not lead from the earlier root to the later one")]
    RootMismatch,
    #[error("the nullifier rows repeat a nullifier")]
    Repeated,
    #[error("the nullifier set refused the update: {0}")]
    Map(#[from] MapError),
}

fn key_of(nullifier: Tsp2NoteNullifier) -> Key {
    *tsp2_nullifier_set_map_key(nullifier).as_bytes()
}

fn marker() -> MapValue {
    MapValue::new(TSP2_NULLIFIER_SET_MARKER.to_vec(), 0)
}

fn limits(rows: usize) -> OverlayLimits {
    OverlayLimits {
        max_nodes: rows.saturating_add(1).saturating_mul(NODES_PER_ROW),
        max_changes: rows.max(1),
    }
}

/// What joined the nullifier set between two roots, with the nodes that prove it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Tsp2NullifierUpdateProof {
    nullifiers: Vec<Tsp2NoteNullifier>,
    nodes: BTreeMap<Hash384, Vec<u8>>,
}

impl Tsp2NullifierUpdateProof {
    /// Builds the proof from the set at `earlier_root`, whose nodes `reader` still holds, and gives
    /// the root after `nullifiers` joined.
    pub fn build_forward<R: NodeReader>(
        reader: &R,
        earlier_root: Hash384,
        nullifiers: Vec<Tsp2NoteNullifier>,
    ) -> Result<(Self, Hash384), Tsp2NullifierUpdateError> {
        if nullifiers.len() > TSP2_NULLIFIER_UPDATE_MAX_ROWS {
            return Err(Tsp2NullifierUpdateError::TooManyRows);
        }
        let recording = RecordingReader {
            staged: BTreeMap::new(),
            reader,
            seen: RefCell::new(BTreeMap::new()),
        };
        let earlier = StateMap::from_root(TSP2_NULLIFIER_SET_MAP_CONFIG, earlier_root);
        let mut forward = earlier.overlay_with_limits(&recording, limits(nullifiers.len()))?;
        for nullifier in &nullifiers {
            forward.insert(key_of(*nullifier), marker())?;
        }
        let later_root = forward.finish()?.root();
        let nodes = recording.seen.into_inner();
        Ok((Self { nullifiers, nodes }, later_root))
    }

    /// Builds the proof from the set at `later_root`, read through `reader`, and gives the root
    /// the set held before `nullifiers` joined.
    pub fn build_back<R: NodeReader>(
        reader: &R,
        later_root: Hash384,
        nullifiers: Vec<Tsp2NoteNullifier>,
    ) -> Result<(Self, Hash384), Tsp2NullifierUpdateError> {
        if nullifiers.len() > TSP2_NULLIFIER_UPDATE_MAX_ROWS {
            return Err(Tsp2NullifierUpdateError::TooManyRows);
        }
        let config = TSP2_NULLIFIER_SET_MAP_CONFIG;
        let later = StateMap::from_root(config, later_root);
        let mut back = later.overlay_with_limits(reader, limits(nullifiers.len()))?;
        for nullifier in &nullifiers {
            back.remove(key_of(*nullifier))?
                .ok_or(Tsp2NullifierUpdateError::NotInLaterSet)?;
        }
        let earlier_update = back.finish()?;
        let earlier_root = earlier_update.root();

        let recording = RecordingReader {
            staged: earlier_update
                .nodes()
                .map(|(id, bytes)| (id, bytes.to_vec()))
                .collect(),
            reader,
            seen: RefCell::new(BTreeMap::new()),
        };
        let earlier = StateMap::from_root(config, earlier_root);
        let mut forward = earlier.overlay_with_limits(&recording, limits(nullifiers.len()))?;
        for nullifier in &nullifiers {
            forward.insert(key_of(*nullifier), marker())?;
        }
        if forward.finish()?.root() != later_root {
            return Err(Tsp2NullifierUpdateError::RootMismatch);
        }
        let nodes = recording.seen.into_inner();
        Ok((Self { nullifiers, nodes }, earlier_root))
    }

    pub fn nullifiers(&self) -> &[Tsp2NoteNullifier] {
        &self.nullifiers
    }

    /// Inserts the list as a validator inserts: every nullifier joins once, on the nodes of the
    /// earlier set. The root it gives counts only once it is the root of a finalized cut.
    pub fn apply(&self, earlier_root: Hash384) -> Result<Hash384, Tsp2NullifierUpdateError> {
        let earlier = StateMap::from_root(TSP2_NULLIFIER_SET_MAP_CONFIG, earlier_root);
        let reader = WitnessReader(&self.nodes);
        let mut overlay = earlier.overlay_with_limits(&reader, limits(self.nullifiers.len()))?;
        for nullifier in &self.nullifiers {
            overlay.insert(key_of(*nullifier), marker())?;
        }
        Ok(overlay.finish()?.root())
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&(self.nullifiers.len() as u32).to_be_bytes());
        for nullifier in &self.nullifiers {
            bytes.extend_from_slice(nullifier.as_hash384().as_bytes());
        }
        bytes.extend_from_slice(&(self.nodes.len() as u32).to_be_bytes());
        for (id, node) in &self.nodes {
            bytes.extend_from_slice(id.as_bytes());
            bytes.extend_from_slice(&(node.len() as u32).to_be_bytes());
            bytes.extend_from_slice(node);
        }
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Tsp2NullifierUpdateError> {
        let malformed = |_| Tsp2NullifierUpdateError::Malformed;
        let mut decoder = Decoder::new(bytes);
        let rows = decoder.u32().map_err(malformed)? as usize;
        if rows > TSP2_NULLIFIER_UPDATE_MAX_ROWS {
            return Err(Tsp2NullifierUpdateError::TooManyRows);
        }
        let mut nullifiers = Vec::with_capacity(rows);
        for _ in 0..rows {
            nullifiers.push(
                Tsp2NoteNullifier::from_hash384(Hash384(decoder.fixed().map_err(malformed)?))
                    .map_err(|_| Tsp2NullifierUpdateError::Malformed)?,
            );
        }
        let count = decoder.u32().map_err(malformed)? as usize;
        if count > rows.saturating_add(1).saturating_mul(NODES_PER_ROW) {
            return Err(Tsp2NullifierUpdateError::Malformed);
        }
        let largest = max_node_bytes(TSP2_NULLIFIER_SET_MAP_CONFIG);
        let mut nodes = BTreeMap::new();
        let mut last = None;
        for _ in 0..count {
            let id = Hash384(decoder.fixed().map_err(malformed)?);
            if last.is_some_and(|previous| id <= previous) {
                return Err(Tsp2NullifierUpdateError::Malformed);
            }
            last = Some(id);
            let length = decoder.u32().map_err(malformed)? as usize;
            if length > largest {
                return Err(Tsp2NullifierUpdateError::Malformed);
            }
            nodes.insert(id, decoder.bytes(length).map_err(malformed)?.to_vec());
        }
        decoder.ensure_finished().map_err(malformed)?;
        Ok(Self { nullifiers, nodes })
    }
}

/// The nodes of a proof. A node it lacks ends the check, and the overlay checks each node it
/// reads against its hash.
struct WitnessReader<'a>(&'a BTreeMap<Hash384, Vec<u8>>);

impl NodeReader for WitnessReader<'_> {
    fn read_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, MapError> {
        Ok(self.0.get(&id).cloned())
    }
}

/// Reads the rebuilt nodes of the earlier set first, the shared ones from the store, and keeps what
/// the insertion read: the nodes a client needs for the same insertion.
struct RecordingReader<'a, R> {
    staged: BTreeMap<Hash384, Vec<u8>>,
    reader: &'a R,
    seen: RefCell<BTreeMap<Hash384, Vec<u8>>>,
}

impl<R: NodeReader> NodeReader for RecordingReader<'_, R> {
    fn read_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, MapError> {
        let node = match self.staged.get(&id) {
            Some(bytes) => Some(bytes.clone()),
            None => self.reader.read_node(id)?,
        };
        if let Some(bytes) = &node {
            self.seen.borrow_mut().insert(id, bytes.clone());
        }
        Ok(node)
    }
}

#[cfg(test)]
#[path = "nullifier_update_tests.rs"]
mod tests;
