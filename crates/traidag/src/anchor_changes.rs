//! Undo records for rebuilding work-anchor maps below a snapshot.
//! Replay one height at a time and verify each reconstructed root against
//! its certified cut.

use crate::patricia::{
    Key, MapError, MapValue, NodeReader, OverlayLimits, PatriciaConfig, StateMap, StateUpdate,
    maps::{KEY_REGISTRY_MAP, UTXO_MAP},
};
use crate::{
    CanonicalDecodeError, Decoder, Encoder, KeyRegistry, KeyRegistryError, StateCommitment,
    UtxoMap, UtxoMapError,
};
use std::error::Error as StdError;
use tenrai_primitives::Hash384;
use thiserror::Error;

const ABSENT: u8 = 0;
const PRESENT: u8 = 1;
/// The changes one batch applies before its new nodes are written; a cut that changed more is
/// rebuilt in several, so the memory of a rebuild never follows what one height holds.
const MAX_BATCH_CHANGES: usize = 16_384;
/// A change rebuilds the path above its key; a map of billions of keys is far less deep.
const BATCH_NODES_PER_CHANGE: usize = 64;

/// The maps a block's transactions are checked against at its anchor, beside the stakes.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum AnchorChangeMap {
    Utxo = 0,
    KeyRegistry = 1,
}

impl AnchorChangeMap {
    pub const ALL: [Self; 2] = [Self::Utxo, Self::KeyRegistry];

    pub const fn config(self) -> PatriciaConfig {
        match self {
            Self::Utxo => UTXO_MAP,
            Self::KeyRegistry => KEY_REGISTRY_MAP,
        }
    }

    pub fn root(self, state: StateCommitment) -> Hash384 {
        match self {
            Self::Utxo => state.utxo().root(),
            Self::KeyRegistry => state.key_registry_root(),
        }
    }

    /// The roots of both maps in one state, in the order of [`Self::ALL`].
    pub fn roots(state: StateCommitment) -> [Hash384; 2] {
        Self::ALL.map(|map| map.root(state))
    }

    pub const fn as_byte(self) -> u8 {
        self as u8
    }

    pub fn from_byte(value: u8) -> Result<Self, AnchorChangeError> {
        match value {
            0 => Ok(Self::Utxo),
            1 => Ok(Self::KeyRegistry),
            _ => Err(AnchorChangeError::UnknownMap(value)),
        }
    }

    const fn index(self) -> usize {
        self as usize
    }

    /// Applies the map's leaf validation rules.
    fn check_leaf(self, key: Key, value: &MapValue) -> Result<(), AnchorChangeError> {
        match self {
            Self::Utxo => UtxoMap::check_leaf(key, value)?,
            Self::KeyRegistry => KeyRegistry::check_leaf(key, value)?,
        }
        Ok(())
    }
}

/// The value one key held at `height`, where the state one height above holds another: `None`
/// where the key was absent there.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AnchorChange {
    height: u64,
    map: AnchorChangeMap,
    key: Key,
    value: Option<MapValue>,
}

/// Takes the anchor changes of a snapshot one at a time, each by its key and encoded frame.
pub type AnchorChangeVisit<'a> = dyn FnMut(Hash384, &[u8]) -> Result<(), AnchorChangeError> + 'a;

#[derive(Debug, Error)]
pub enum AnchorChangeError {
    #[error("an anchor change names map {0}, which no anchor is checked against")]
    UnknownMap(u8),
    #[error("an anchor change marks its value with {0}, neither absent nor present")]
    Presence(u8),
    #[error("anchor changes do not run down by height and up by map and key")]
    Order,
    #[error("an anchor change is for height {height}, which the snapshot does not lead down to")]
    Height { height: u64 },
    #[error("an anchor change at height {height} gives a key the value it already holds")]
    Unchanged { height: u64 },
    #[error("no certified state is known at height {height}")]
    MissingState { height: u64 },
    #[error("the {map:?} map rebuilt at height {height} is not the one its certified cut commits")]
    RootMismatch { height: u64, map: AnchorChangeMap },
    #[error("the store of rebuilt anchor nodes failed: {0}")]
    Store(String),
    #[error(transparent)]
    Utxo(#[from] UtxoMapError),
    #[error(transparent)]
    KeyRegistry(#[from] KeyRegistryError),
    #[error(transparent)]
    StateMap(#[from] MapError),
    #[error(transparent)]
    Decode(#[from] CanonicalDecodeError),
}

impl AnchorChange {
    pub const fn new(height: u64, map: AnchorChangeMap, key: Key, value: Option<MapValue>) -> Self {
        Self {
            height,
            map,
            key,
            value,
        }
    }

    pub const fn height(&self) -> u64 {
        self.height
    }

    pub const fn map(&self) -> AnchorChangeMap {
        self.map
    }

    pub const fn key(&self) -> Key {
        self.key
    }

    pub fn value(&self) -> Option<&MapValue> {
        self.value.as_ref()
    }

    /// The value of the frame that carries this change; the frame's key is the map key.
    pub fn encode_value(&self) -> Vec<u8> {
        let mut encoder = Encoder::default();
        encoder.u64(self.height);
        encoder.u8(self.map.as_byte());
        match &self.value {
            None => encoder.u8(ABSENT),
            Some(value) => {
                encoder.u8(PRESENT);
                encoder.u128(value.subtotal());
                encoder.bytes(value.bytes());
            }
        }
        encoder.finish()
    }

    /// A change from its frame. A present value must be a leaf its map could hold at that key.
    pub fn decode(key: Hash384, bytes: &[u8]) -> Result<Self, AnchorChangeError> {
        let change = Self::decode_kept(key, bytes)?;
        if let Some(value) = &change.value {
            change.map.check_leaf(change.key, value)?;
        }
        Ok(change)
    }

    /// A change a store wrote itself from the leaves of its own maps, which were checked when
    /// they came in; what a package brings goes through [`Self::decode`].
    fn decode_kept(key: Hash384, bytes: &[u8]) -> Result<Self, AnchorChangeError> {
        let mut decoder = Decoder::new(bytes);
        let height = decoder.u64()?;
        let map = AnchorChangeMap::from_byte(decoder.u8()?)?;
        let value = match decoder.u8()? {
            ABSENT => None,
            PRESENT => {
                let subtotal = decoder.u128()?;
                let rest = decoder.bytes(decoder.remaining())?;
                Some(MapValue::new(rest.to_vec(), subtotal))
            }
            other => return Err(AnchorChangeError::Presence(other)),
        };
        decoder.ensure_finished()?;
        Ok(Self {
            height,
            map,
            key: *key.as_bytes(),
            value,
        })
    }
}

/// The changes of one cut, as a store keeps them: the frames of every change in their order. The
/// store reads them back with [`decode_anchor_changes`], without the leaf checks a package gets.
pub fn encode_anchor_changes(changes: &[AnchorChange]) -> Vec<u8> {
    let mut encoder = Encoder::default();
    for change in changes {
        encoder.bytes(&change.key);
        encoder.length_prefixed(&change.encode_value());
    }
    encoder.finish()
}

pub fn decode_anchor_changes(bytes: &[u8]) -> Result<Vec<AnchorChange>, AnchorChangeError> {
    let mut decoder = Decoder::new(bytes);
    let mut changes = Vec::new();
    while !decoder.is_finished() {
        let key = decoder.hash384()?;
        let value = decoder.length_prefixed(crate::MAX_SNAPSHOT_FRAME_VALUE_BYTES)?;
        changes.push(AnchorChange::decode_kept(key, value)?);
    }
    Ok(changes)
}

/// The order changes travel in: heights run down from just below the snapshot, and within one
/// height the maps and then their keys run up, each key once.
#[derive(Clone, Copy, Debug)]
pub struct AnchorChangeOrder {
    snapshot_height: u64,
    last: Option<(u64, AnchorChangeMap, Key)>,
}

impl AnchorChangeOrder {
    pub const fn new(snapshot_height: u64) -> Self {
        Self {
            snapshot_height,
            last: None,
        }
    }

    pub fn accept(&mut self, change: &AnchorChange) -> Result<(), AnchorChangeError> {
        if change.height == 0 || change.height >= self.snapshot_height {
            return Err(AnchorChangeError::Height {
                height: change.height,
            });
        }
        if let Some((height, map, key)) = self.last {
            let next = change.height < height
                || (change.height == height && (change.map, change.key) > (map, key));
            if !next {
                return Err(AnchorChangeError::Order);
            }
        }
        self.last = Some((change.height, change.map, change.key));
        Ok(())
    }
}

/// Stores rebuilt anchor nodes and makes them readable for the next height.
pub trait AnchorNodeStore: NodeReader {
    type WriteError: StdError + 'static;

    /// Takes the nodes of a map rebuilt at `height`. One the store did not hold yet belongs to
    /// no state above `height`: the cut above released it, and a store that keeps recent states
    /// only lets it go with that cut's other releases.
    fn write_anchor_nodes(&self, height: u64, update: &StateUpdate)
    -> Result<(), Self::WriteError>;
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AnchorRebuildStats {
    pub heights: u64,
    pub changes: u64,
    pub nodes: u64,
}

/// Rebuilds the maps of the states below a snapshot from the changes that lead to them, one
/// height at a time down to `lowest`. Each state rebuilt must have the roots its certified cut
/// commits, and every change must change its key, so the changes a package may carry are exactly
/// those of the chain.
pub struct AnchorStateRebuild<'a, S, F> {
    store: &'a S,
    roots_at: F,
    lowest: u64,
    /// The height the maps below stand at: the snapshot's, then each one rebuilt.
    height: u64,
    roots: [Hash384; 2],
    order: AnchorChangeOrder,
    batch: Option<ChangeBatch>,
    stats: AnchorRebuildStats,
}

/// The changes of one map at the current height, gathered before they are applied together.
type ChangeBatch = (AnchorChangeMap, Vec<(Key, Option<MapValue>)>);

impl<'a, S, F> AnchorStateRebuild<'a, S, F>
where
    S: AnchorNodeStore,
    F: Fn(u64) -> Option<[Hash384; 2]>,
{
    /// Starts at the snapshot's maps, `roots` at `height`. `roots_at` names the roots the
    /// certified state of each height from `lowest` up to just below the snapshot commits, see
    /// [`AnchorChangeMap::roots`].
    pub fn new(height: u64, roots: [Hash384; 2], lowest: u64, store: &'a S, roots_at: F) -> Self {
        Self {
            store,
            roots_at,
            lowest: lowest.min(height),
            height,
            roots,
            order: AnchorChangeOrder::new(height),
            batch: None,
            stats: AnchorRebuildStats::default(),
        }
    }

    /// Takes the next change in the order they travel in.
    pub fn accept(&mut self, change: AnchorChange) -> Result<(), AnchorChangeError> {
        self.order.accept(&change)?;
        if change.height < self.lowest {
            return Err(AnchorChangeError::Height {
                height: change.height,
            });
        }
        while self.height > change.height + 1 {
            self.finish_height()?;
        }
        if self
            .batch
            .as_ref()
            .is_some_and(|(map, changes)| *map != change.map || changes.len() == MAX_BATCH_CHANGES)
        {
            self.apply_batch()?;
        }
        self.batch
            .get_or_insert_with(|| (change.map, Vec::new()))
            .1
            .push((change.key, change.value));
        self.stats.changes += 1;
        Ok(())
    }

    /// Rebuilds what is left down to `lowest`; a height without changes keeps the maps above it.
    pub fn finish(mut self) -> Result<AnchorRebuildStats, AnchorChangeError> {
        while self.height > self.lowest {
            self.finish_height()?;
        }
        Ok(self.stats)
    }

    fn finish_height(&mut self) -> Result<(), AnchorChangeError> {
        self.apply_batch()?;
        let height = self.height - 1;
        let roots = (self.roots_at)(height).ok_or(AnchorChangeError::MissingState { height })?;
        for map in AnchorChangeMap::ALL {
            if self.roots[map.index()] != roots[map.index()] {
                return Err(AnchorChangeError::RootMismatch { height, map });
            }
        }
        self.height = height;
        self.stats.heights += 1;
        Ok(())
    }

    fn apply_batch(&mut self) -> Result<(), AnchorChangeError> {
        let Some((map, changes)) = self.batch.take() else {
            return Ok(());
        };
        let height = self.height - 1;
        let limits = OverlayLimits {
            max_nodes: changes.len().saturating_mul(BATCH_NODES_PER_CHANGE).max(1),
            max_changes: changes.len().saturating_mul(2).max(1),
        };
        let mut batch = StateMap::from_root(map.config(), self.roots[map.index()])
            .batch_with_limits(self.store, limits)?;
        for (key, value) in changes {
            let current = batch.get(key)?;
            if current == value {
                return Err(AnchorChangeError::Unchanged { height });
            }
            if current.is_some() {
                batch.remove(key)?;
            }
            if let Some(value) = value {
                batch.insert(key, value)?;
            }
        }
        let update = batch.finish()?;
        self.store
            .write_anchor_nodes(height, &update)
            .map_err(|error| AnchorChangeError::Store(error.to_string()))?;
        self.stats.nodes += u64::try_from(update.node_count()).unwrap_or(u64::MAX);
        self.roots[map.index()] = update.root();
        Ok(())
    }
}

#[cfg(test)]
#[path = "tests/anchor_changes.rs"]
mod tests;
