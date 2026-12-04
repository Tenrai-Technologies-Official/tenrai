use crate::cut::ValueRoot;
#[cfg(test)]
use crate::patricia::WalkStats;
use crate::state::StateNodeClosureSink;
use crate::{
    OutPoint, UtxoRecord, UtxoRecordError,
    patricia::{
        BatchMark, Key, LeafChange, MapError, MapValue, PatriciaBatch, PatriciaOverlay, StateMap,
        StateUpdate, ValidationLimits, WalkError, WalkLimits, diff_leaves,
    },
    utxo_map_key,
};
use thiserror::Error;

/// A lock scan is a full map walk, so it carries its own node ceiling.
const MAX_LOCK_SCAN_NODES: usize = 1_048_576;

pub use crate::patricia::{
    MemoryNodeStore as UtxoMemoryNodeStore, NodeReader as UtxoNodeReader, Proof as UtxoProof,
};

use crate::patricia::maps::UTXO_MAP as UTXO_MAP_CONFIG;

/// Maximum encoded size of one authenticated UTXO membership proof.
pub(crate) const MAX_UTXO_MEMBERSHIP_PROOF_BYTES: usize = UTXO_MAP_CONFIG.max_proof_bytes();

/// Outputs one map version removed and created relative to an earlier root.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct UtxoChanges {
    pub spent: Vec<UtxoRecord>,
    pub created: Vec<UtxoRecord>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UtxoMap {
    map: StateMap,
}

impl UtxoMap {
    pub fn empty() -> Self {
        Self {
            map: StateMap::new(UTXO_MAP_CONFIG),
        }
    }

    pub fn from_root(root: tenrai_primitives::Hash384) -> Self {
        Self {
            map: StateMap::from_root(UTXO_MAP_CONFIG, root),
        }
    }

    pub const fn root(&self) -> tenrai_primitives::Hash384 {
        self.map.root()
    }

    pub fn total<R: UtxoNodeReader>(&self, reader: &R) -> Result<u128, UtxoMapError> {
        Ok(self.map.total(reader)?)
    }

    pub fn commitment<R: UtxoNodeReader>(&self, reader: &R) -> Result<ValueRoot, UtxoMapError> {
        Ok(ValueRoot::new(self.root(), self.total(reader)?))
    }

    pub fn get<R: UtxoNodeReader>(
        &self,
        reader: &R,
        outpoint: OutPoint,
    ) -> Result<Option<UtxoRecord>, UtxoMapError> {
        let key = map_key(outpoint);
        self.map
            .get(reader, key)?
            .map(|value| decode_value(outpoint, key, &value))
            .transpose()
    }

    /// Reads what spending `outpoint`, or creating it when the map lacks it, reads; see
    /// `StateMap::read_change_path`.
    pub fn read_change_path<R: UtxoNodeReader>(
        &self,
        reader: &R,
        outpoint: OutPoint,
    ) -> Result<(), UtxoMapError> {
        Ok(self.map.read_change_path(reader, map_key(outpoint))?)
    }

    /// Warms the paths of several independent changes against this root.
    pub fn prefetch_change_paths<R: UtxoNodeReader>(
        &self,
        reader: &R,
        outpoints: impl IntoIterator<Item = OutPoint>,
    ) {
        self.map
            .prefetch_change_paths(reader, outpoints.into_iter().map(map_key));
    }

    pub fn overlay<'a, R: UtxoNodeReader>(&'a self, reader: &'a R) -> UtxoOverlay<'a, R> {
        UtxoOverlay {
            inner: self.map.overlay(reader),
        }
    }

    /// For the many spends of one cut; see `PatriciaBatch`.
    pub fn batch<'a, R: UtxoNodeReader>(&self, reader: &'a R) -> UtxoBatch<'a, R> {
        UtxoBatch {
            inner: self.map.batch(reader),
        }
    }

    pub fn insert<R: UtxoNodeReader>(
        &self,
        reader: &R,
        record: UtxoRecord,
    ) -> Result<UtxoUpdate, UtxoMapError> {
        let mut overlay = self.overlay(reader);
        overlay.insert(record)?;
        overlay.finish()
    }

    pub fn remove<R: UtxoNodeReader>(
        &self,
        reader: &R,
        outpoint: OutPoint,
    ) -> Result<UtxoUpdate, UtxoMapError> {
        let mut overlay = self.overlay(reader);
        overlay.remove(outpoint)?;
        overlay.finish()
    }

    pub fn apply(&self, update: &UtxoUpdate) -> Result<Self, UtxoMapError> {
        Ok(Self {
            map: self.map.apply(&update.inner)?,
        })
    }

    /// Applies an update to an in-memory node store after checking its base root.
    pub fn apply_to_memory_store(
        &self,
        store: &mut UtxoMemoryNodeStore,
        update: &UtxoUpdate,
    ) -> Result<Self, UtxoMapError> {
        let next = self.apply(update)?;
        store.apply(&self.map, update.inner.clone())?;
        Ok(next)
    }

    pub fn validate_structure<R: UtxoNodeReader>(
        &self,
        reader: &R,
        limits: ValidationLimits,
    ) -> Result<(), UtxoMapError> {
        self.map.validate(reader, limits)?;
        Ok(())
    }

    pub(crate) fn collect_closure_nodes<S: StateNodeClosureSink + ?Sized>(
        &self,
        sink: &mut S,
    ) -> Result<(), UtxoMapError> {
        sink.retain_state_map_nodes(&self.map)?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn visit_reachable_nodes<R, E, F>(
        &self,
        reader: &R,
        limits: WalkLimits,
        visit: F,
    ) -> Result<WalkStats, UtxoMapWalkError<E>>
    where
        R: UtxoNodeReader,
        F: FnMut(tenrai_primitives::Hash384, Vec<u8>) -> Result<(), E>,
    {
        self.map
            .visit_reachable_nodes(reader, limits, visit)
            .map_err(|error| match error {
                WalkError::Map(error) => UtxoMapWalkError::Utxo(error.into()),
                WalkError::Visitor(error) => UtxoMapWalkError::Visitor(error),
            })
    }

    /// The bounded set of live outputs a lock can spend, in map order.
    pub fn records_for_lock<R: UtxoNodeReader>(
        &self,
        reader: &R,
        lock: tenrai_primitives::SpendLock,
        limit: usize,
    ) -> Result<Vec<UtxoRecord>, UtxoMapError> {
        let mut records = Vec::new();
        let result = self.map.visit_leaves(
            reader,
            WalkLimits::new(MAX_LOCK_SCAN_NODES, MAX_LOCK_SCAN_NODES),
            |_, value| {
                if records.len() >= limit {
                    return Ok(());
                }
                let record = UtxoRecord::decode(value.bytes())?;
                if record.lock() == lock {
                    records.push(record);
                }
                Ok(())
            },
        );
        match result {
            Ok(_) => Ok(records),
            Err(WalkError::Map(error)) => Err(error.into()),
            Err(WalkError::Visitor(error)) => Err(error),
        }
    }

    /// What every leaf of this map must hold.
    pub(crate) fn check_leaf(key: Key, value: &MapValue) -> Result<(), UtxoMapError> {
        validate_record_at_key(key, value)
    }

    pub fn validate_records<R: UtxoNodeReader>(
        &self,
        reader: &R,
        limits: ValidationLimits,
    ) -> Result<(), UtxoMapError> {
        let result = self.map.visit_leaves(
            reader,
            WalkLimits::new(limits.max_nodes, limits.max_nodes),
            validate_record_at_key,
        );
        match result {
            Ok(_) => Ok(()),
            Err(WalkError::Map(error)) => Err(error.into()),
            Err(WalkError::Visitor(error)) => Err(error),
        }
    }

    /// Reads only the subtrees that differ from `before`, bounded by `max_nodes` loads.
    pub fn changes_since<R: UtxoNodeReader>(
        &self,
        reader: &R,
        before: tenrai_primitives::Hash384,
        max_nodes: usize,
    ) -> Result<UtxoChanges, UtxoMapError> {
        let mut changes = UtxoChanges::default();
        for change in diff_leaves(UTXO_MAP_CONFIG, reader, before, self.root(), max_nodes)? {
            match change {
                LeafChange::Removed(key, value) => changes.spent.push(decode_leaf(key, &value)?),
                LeafChange::Inserted(key, value) => changes.created.push(decode_leaf(key, &value)?),
            }
        }
        Ok(changes)
    }

    pub fn prove<R: UtxoNodeReader>(
        &self,
        reader: &R,
        outpoint: OutPoint,
    ) -> Result<UtxoProof, UtxoMapError> {
        Ok(self.map.prove(reader, map_key(outpoint))?)
    }

    /// Encodes a proof with the fixed UTXO Patricia configuration.
    pub fn encode_membership_proof(proof: &UtxoProof) -> Vec<u8> {
        proof.encode()
    }

    /// Decodes a proof without accepting sender-provided limits.
    pub fn decode_membership_proof(bytes: &[u8]) -> Result<UtxoProof, UtxoMapError> {
        Ok(UtxoProof::decode(bytes, UTXO_MAP_CONFIG)?)
    }

    /// Verifies that `record_bytes` is a live output at this map root.
    pub fn verify_membership(
        &self,
        outpoint: OutPoint,
        record_bytes: &[u8],
        proof: &UtxoProof,
    ) -> Result<UtxoRecord, UtxoMapError> {
        self.verify_membership_with_total(outpoint, record_bytes, proof)
            .map(|(record, _)| record)
    }

    /// Authenticates the leaf amount and separately returns the proven map total.
    pub(crate) fn verify_membership_with_total(
        &self,
        outpoint: OutPoint,
        record_bytes: &[u8],
        proof: &UtxoProof,
    ) -> Result<(UtxoRecord, u128), UtxoMapError> {
        let key = map_key(outpoint);
        let record = decode_membership_record(outpoint, key, record_bytes)?;
        let total = self
            .map
            .verify_record(key, record_bytes, record.subtotal(), proof)?;
        Ok((record, total))
    }

    /// Authenticates that this exact outpoint is absent and returns the proven map total.
    pub fn verify_absence_with_total(
        &self,
        outpoint: OutPoint,
        proof: &UtxoProof,
    ) -> Result<u128, UtxoMapError> {
        Ok(self.map.verify(map_key(outpoint), None, proof)?)
    }

    /// Decodes and verifies one wire-format membership proof.
    pub fn verify_membership_bytes(
        &self,
        outpoint: OutPoint,
        record_bytes: &[u8],
        proof_bytes: &[u8],
    ) -> Result<UtxoRecord, UtxoMapError> {
        let proof = Self::decode_membership_proof(proof_bytes)?;
        self.verify_membership(outpoint, record_bytes, &proof)
    }
}

pub struct UtxoOverlay<'a, R: UtxoNodeReader> {
    inner: PatriciaOverlay<'a, R>,
}

impl<R: UtxoNodeReader> UtxoOverlay<'_, R> {
    pub fn get(&self, outpoint: OutPoint) -> Result<Option<UtxoRecord>, UtxoMapError> {
        let key = map_key(outpoint);
        self.inner
            .get(key)?
            .map(|value| decode_value(outpoint, key, &value))
            .transpose()
    }

    pub fn insert(&mut self, record: UtxoRecord) -> Result<(), UtxoMapError> {
        let outpoint = record.outpoint();
        let key = map_key(outpoint);
        if self
            .inner
            .get(key)?
            .map(|value| decode_value(outpoint, key, &value))
            .transpose()?
            .is_some()
        {
            return Err(UtxoMapError::DuplicateOutpoint);
        }
        self.inner.insert(key, record_value(record))?;
        Ok(())
    }

    pub fn remove(&mut self, outpoint: OutPoint) -> Result<Option<UtxoRecord>, UtxoMapError> {
        let key = map_key(outpoint);
        let current = self
            .inner
            .get(key)?
            .map(|value| decode_value(outpoint, key, &value))
            .transpose()?;
        if current.is_some() {
            self.inner.remove(key)?;
        }
        Ok(current)
    }

    pub fn finish(self) -> Result<UtxoUpdate, UtxoMapError> {
        Ok(UtxoUpdate {
            inner: self.inner.finish()?,
        })
    }
}

/// Spends applied to one map in order, each seeing the ones before it.
pub struct UtxoBatch<'a, R: UtxoNodeReader> {
    inner: PatriciaBatch<'a, R>,
}

impl<R: UtxoNodeReader> Clone for UtxoBatch<'_, R> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl<R: UtxoNodeReader> UtxoBatch<'_, R> {
    pub fn root(&self) -> tenrai_primitives::Hash384 {
        self.inner.root()
    }

    pub fn changed(&self) -> bool {
        self.inner.changed()
    }

    pub fn begin(&mut self) -> BatchMark {
        self.inner.begin()
    }

    pub fn rollback(&mut self, mark: BatchMark) {
        self.inner.rollback(mark);
    }

    pub fn get(&self, outpoint: OutPoint) -> Result<Option<UtxoRecord>, UtxoMapError> {
        let key = map_key(outpoint);
        self.inner
            .get(key)?
            .map(|value| decode_value(outpoint, key, &value))
            .transpose()
    }

    pub fn insert(&mut self, record: UtxoRecord) -> Result<(), UtxoMapError> {
        let outpoint = record.outpoint();
        let key = map_key(outpoint);
        match self.inner.insert(key, record_value(record)) {
            Err(MapError::DuplicateKey) => {
                self.inner
                    .get(key)?
                    .map(|value| decode_value(outpoint, key, &value))
                    .transpose()?;
                Err(UtxoMapError::DuplicateOutpoint)
            }
            other => Ok(other?),
        }
    }

    pub fn remove(&mut self, outpoint: OutPoint) -> Result<Option<UtxoRecord>, UtxoMapError> {
        let key = map_key(outpoint);
        let current = self
            .inner
            .get(key)?
            .map(|value| decode_value(outpoint, key, &value))
            .transpose()?;
        if current.is_some() {
            self.inner.remove(key)?;
        }
        Ok(current)
    }

    pub fn finish(self) -> Result<UtxoUpdate, UtxoMapError> {
        Ok(UtxoUpdate {
            inner: self.inner.finish()?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UtxoUpdate {
    inner: StateUpdate,
}

impl UtxoUpdate {
    pub const fn base_root(&self) -> tenrai_primitives::Hash384 {
        self.inner.base_root()
    }

    pub const fn root(&self) -> tenrai_primitives::Hash384 {
        self.inner.root()
    }

    pub fn node_count(&self) -> usize {
        self.inner.node_count()
    }

    pub fn nodes(&self) -> impl Iterator<Item = (tenrai_primitives::Hash384, &[u8])> {
        self.inner.nodes()
    }
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum UtxoMapError {
    #[error("UTXO key resolves to a different outpoint")]
    KeyCollision,
    #[error("UTXO already exists")]
    DuplicateOutpoint,
    #[error(transparent)]
    Record(#[from] UtxoRecordError),
    #[error(transparent)]
    StateMap(#[from] MapError),
}

#[cfg(test)]
#[derive(Debug)]
pub(crate) enum UtxoMapWalkError<E> {
    Utxo(UtxoMapError),
    Visitor(E),
}

fn map_key(outpoint: OutPoint) -> Key {
    *utxo_map_key(outpoint).as_bytes()
}

fn record_value(record: UtxoRecord) -> MapValue {
    MapValue::new(record.encode().to_vec(), record.subtotal())
}

fn decode_value(
    expected_outpoint: OutPoint,
    expected_key: Key,
    value: &MapValue,
) -> Result<UtxoRecord, UtxoMapError> {
    let record = UtxoRecord::decode(value.bytes())?;
    if record.outpoint() != expected_outpoint || map_key(record.outpoint()) != expected_key {
        return Err(UtxoMapError::KeyCollision);
    }
    validate_record_value(record, value)?;
    Ok(record)
}

fn decode_membership_record(
    expected_outpoint: OutPoint,
    expected_key: Key,
    record_bytes: &[u8],
) -> Result<UtxoRecord, UtxoMapError> {
    let record = UtxoRecord::decode(record_bytes)?;
    if record.outpoint() != expected_outpoint || map_key(record.outpoint()) != expected_key {
        return Err(UtxoMapError::KeyCollision);
    }
    if record.encode().as_slice() != record_bytes {
        return Err(UtxoMapError::StateMap(MapError::MalformedNode));
    }
    Ok(record)
}

fn decode_leaf(key: Key, value: &MapValue) -> Result<UtxoRecord, UtxoMapError> {
    let record = UtxoRecord::decode(value.bytes())?;
    if map_key(record.outpoint()) != key {
        return Err(UtxoMapError::KeyCollision);
    }
    validate_record_value(record, value)?;
    Ok(record)
}

fn validate_record_at_key(key: Key, value: &MapValue) -> Result<(), UtxoMapError> {
    let record = UtxoRecord::decode(value.bytes())?;
    if map_key(record.outpoint()) != key {
        return Err(UtxoMapError::KeyCollision);
    }
    validate_record_value(record, value)
}

fn validate_record_value(record: UtxoRecord, value: &MapValue) -> Result<(), UtxoMapError> {
    if record.encode().as_slice() != value.bytes() || record.subtotal() != value.subtotal() {
        return Err(UtxoMapError::StateMap(MapError::MalformedNode));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
