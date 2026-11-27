use super::{BlockStatusRecord, BlockStatusRecordError};
#[cfg(test)]
use crate::patricia::WalkStats;
use crate::patricia::{
    Key, MapError, MapValue, NodeReader, OverlayLimits, PatriciaOverlay, StateMap, StateUpdate,
    ValidationLimits, WalkError, WalkLimits,
};
use crate::state::StateNodeClosureSink;
use crate::{RegisteredWork, WorkHeader};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use thiserror::Error;

pub use crate::patricia::{
    MemoryNodeStore as BlockStatusMemoryNodeStore, NodeReader as BlockStatusNodeReader,
    Proof as BlockStatusProof,
};

pub const BLOCK_STATUS_MAP_DOMAIN: &[u8] = b"TRAI_BLOCK_STATUS_MAP_V1";
pub const BLOCK_STATUS_KEY_DOMAIN: &[u8] = b"TRAI_BLOCK_STATUS_KEY_V1";
/// Node budget for the block-status writes one cut may stage.
pub const BLOCK_STATUS_CUT_UPDATE_NODES: usize = 65_536;

pub const BLOCK_STATUS_SINGLE_UPDATE_LIMITS: BlockStatusOverlayLimits = BlockStatusOverlayLimits {
    max_nodes: 1_024,
    max_changes: 1,
};

use crate::patricia::maps::BLOCK_STATUS_MAP as BLOCK_STATUS_MAP_CONFIG;

pub type BlockStatusOverlayLimits = OverlayLimits;

/// Authenticated lifecycle records for registered work blocks.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlockStatus {
    map: StateMap,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum BlockStatusError {
    #[error("block status record is missing")]
    MissingRecord,
    #[error("a different immutable status record already exists for this block")]
    RegistrationConflict,
    #[error("block status map key resolves to another block")]
    KeyMismatch,
    #[error("block status map value is not canonical")]
    RecordValue,
    #[error(transparent)]
    Record(#[from] BlockStatusRecordError),
    #[error(transparent)]
    StateMap(#[from] MapError),
}

#[cfg(test)]
#[derive(Debug)]
pub(crate) enum BlockStatusWalkError<E> {
    Status(BlockStatusError),
    Visitor(E),
}

impl BlockStatus {
    pub fn empty() -> Self {
        Self {
            map: StateMap::new(BLOCK_STATUS_MAP_CONFIG),
        }
    }

    pub fn from_root(root: Hash384) -> Self {
        Self {
            map: StateMap::from_root(BLOCK_STATUS_MAP_CONFIG, root),
        }
    }

    pub const fn root(&self) -> Hash384 {
        self.map.root()
    }

    /// The map subtotal counts active lifecycle records.
    pub fn record_count<R: NodeReader>(&self, reader: &R) -> Result<u128, BlockStatusError> {
        Ok(self.map.total(reader)?)
    }

    pub fn record<R: NodeReader>(
        &self,
        reader: &R,
        block_id: Hash384,
    ) -> Result<Option<BlockStatusRecord>, BlockStatusError> {
        let key = map_key(block_id);
        self.map
            .get(reader, key)?
            .map(|value| decode_record_for_block(block_id, key, &value))
            .transpose()
    }

    /// Reads what changing the record of `block_id` reads; see `StateMap::read_change_path`.
    pub fn read_change_path<R: NodeReader>(
        &self,
        reader: &R,
        block_id: Hash384,
    ) -> Result<(), BlockStatusError> {
        Ok(self.map.read_change_path(reader, map_key(block_id))?)
    }

    /// Registers one admitted work block with a fixed staging budget.
    pub fn register<R: NodeReader>(
        &self,
        reader: &R,
        work: RegisteredWork,
        header: &WorkHeader,
    ) -> Result<BlockStatusUpdate, BlockStatusError> {
        let mut overlay = self.overlay(reader, BLOCK_STATUS_SINGLE_UPDATE_LIMITS)?;
        overlay.register(work, header)?;
        overlay.finish()
    }

    pub fn overlay<'a, R: NodeReader>(
        &'a self,
        reader: &'a R,
        limits: BlockStatusOverlayLimits,
    ) -> Result<BlockStatusOverlay<'a, R>, BlockStatusError> {
        Ok(BlockStatusOverlay {
            inner: self.map.overlay_with_limits(reader, limits)?,
        })
    }

    pub fn apply(&self, update: &BlockStatusUpdate) -> Result<Self, BlockStatusError> {
        Ok(Self {
            map: self.map.apply(&update.inner)?,
        })
    }

    pub fn apply_to_memory_store(
        &self,
        store: &mut BlockStatusMemoryNodeStore,
        update: &BlockStatusUpdate,
    ) -> Result<Self, BlockStatusError> {
        let next = self.apply(update)?;
        store.apply(&self.map, update.inner.clone())?;
        Ok(next)
    }

    pub fn validate_structure<R: NodeReader>(
        &self,
        reader: &R,
        limits: ValidationLimits,
    ) -> Result<(), BlockStatusError> {
        self.map.validate(reader, limits)?;
        Ok(())
    }

    pub(crate) fn collect_closure_nodes<S: StateNodeClosureSink + ?Sized>(
        &self,
        sink: &mut S,
    ) -> Result<(), BlockStatusError> {
        sink.retain_state_map_nodes(&self.map)?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn visit_reachable_nodes<R, E, F>(
        &self,
        reader: &R,
        limits: WalkLimits,
        visit: F,
    ) -> Result<WalkStats, BlockStatusWalkError<E>>
    where
        R: NodeReader,
        F: FnMut(Hash384, Vec<u8>) -> Result<(), E>,
    {
        self.map
            .visit_reachable_nodes(reader, limits, visit)
            .map_err(|error| match error {
                WalkError::Map(error) => BlockStatusWalkError::Status(error.into()),
                WalkError::Visitor(error) => BlockStatusWalkError::Visitor(error),
            })
    }

    /// What every leaf of this map must hold.
    pub(crate) fn check_leaf(key: Key, value: &MapValue) -> Result<(), BlockStatusError> {
        decode_record_at_key(key, value).map(|_| ())
    }

    pub fn validate_records<R: NodeReader>(
        &self,
        reader: &R,
        limits: ValidationLimits,
    ) -> Result<(), BlockStatusError> {
        let result = self.map.visit_leaves(
            reader,
            WalkLimits::new(limits.max_nodes, limits.max_nodes),
            |key, value| decode_record_at_key(key, value).map(|_| ()),
        );
        match result {
            Ok(_) => Ok(()),
            Err(WalkError::Map(error)) => Err(error.into()),
            Err(WalkError::Visitor(error)) => Err(error),
        }
    }

    pub fn prove<R: NodeReader>(
        &self,
        reader: &R,
        block_id: Hash384,
    ) -> Result<BlockStatusProof, BlockStatusError> {
        Ok(self.map.prove(reader, map_key(block_id))?)
    }
}

pub struct BlockStatusOverlay<'a, R: NodeReader> {
    inner: PatriciaOverlay<'a, R>,
}

impl<R: NodeReader> BlockStatusOverlay<'_, R> {
    pub const fn base_root(&self) -> Hash384 {
        self.inner.base_root()
    }

    pub const fn root(&self) -> Hash384 {
        self.inner.root()
    }

    pub fn record(&self, block_id: Hash384) -> Result<Option<BlockStatusRecord>, BlockStatusError> {
        let key = map_key(block_id);
        self.inner
            .get(key)?
            .map(|value| decode_record_for_block(block_id, key, &value))
            .transpose()
    }

    /// Repeating the exact registration is a no-op; immutable fields cannot be replaced.
    pub fn register(
        &mut self,
        work: RegisteredWork,
        header: &WorkHeader,
    ) -> Result<(), BlockStatusError> {
        self.insert_record(BlockStatusRecord::registered(work, header)?)
    }

    fn insert_record(&mut self, record: BlockStatusRecord) -> Result<(), BlockStatusError> {
        record.validate()?;
        let block_id = record.block_id();
        let key = map_key(block_id);
        match self
            .inner
            .get(key)?
            .map(|value| decode_record_for_block(block_id, key, &value))
            .transpose()?
        {
            None => self.inner.insert(key, record_value(record))?,
            Some(existing) if existing == record => {}
            Some(_) => return Err(BlockStatusError::RegistrationConflict),
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn insert_test_record(
        &mut self,
        record: BlockStatusRecord,
    ) -> Result<(), BlockStatusError> {
        self.insert_record(record)
    }

    pub fn mark_executed(
        &mut self,
        block_id: Hash384,
        execution_height: u64,
        work_fee_claim: u128,
    ) -> Result<BlockStatusRecord, BlockStatusError> {
        self.update(block_id, |record| {
            record.mark_executed(execution_height, work_fee_claim)
        })
    }

    pub fn mark_anchor_closed(
        &mut self,
        block_id: Hash384,
        closed_bucket_index: u32,
        work_subsidy_claim: u128,
    ) -> Result<BlockStatusRecord, BlockStatusError> {
        self.update(block_id, |record| {
            record.mark_anchor_closed(closed_bucket_index, work_subsidy_claim)
        })
    }

    pub fn enqueue_payment(
        &mut self,
        block_id: Hash384,
        readiness_height: u64,
    ) -> Result<BlockStatusRecord, BlockStatusError> {
        self.update(block_id, |record| record.enqueue_payment(readiness_height))
    }

    pub fn mark_paid(&mut self, block_id: Hash384) -> Result<BlockStatusRecord, BlockStatusError> {
        self.update(block_id, BlockStatusRecord::mark_paid)
    }

    /// Removes a ready claim after its settlement is committed elsewhere in the cut.
    pub fn retire_payment(
        &mut self,
        block_id: Hash384,
    ) -> Result<BlockStatusRecord, BlockStatusError> {
        let key = map_key(block_id);
        let record = self
            .inner
            .get(key)?
            .map(|value| decode_record_for_block(block_id, key, &value))
            .transpose()?
            .ok_or(BlockStatusError::MissingRecord)?;
        if !record.is_payment_queued() {
            return Err(BlockStatusRecordError::PaymentNotQueued.into());
        }
        if record.is_paid() {
            return Err(BlockStatusRecordError::AlreadyPaid.into());
        }
        let removed = self
            .inner
            .remove(key)?
            .ok_or(BlockStatusError::MissingRecord)?;
        if decode_record_for_block(block_id, key, &removed)? != record {
            return Err(BlockStatusError::RecordValue);
        }
        Ok(record)
    }

    pub fn finish(self) -> Result<BlockStatusUpdate, BlockStatusError> {
        Ok(BlockStatusUpdate {
            inner: self.inner.finish()?,
        })
    }

    fn update(
        &mut self,
        block_id: Hash384,
        transition: impl FnOnce(BlockStatusRecord) -> Result<BlockStatusRecord, BlockStatusRecordError>,
    ) -> Result<BlockStatusRecord, BlockStatusError> {
        let key = map_key(block_id);
        let current = self
            .inner
            .get(key)?
            .map(|value| decode_record_for_block(block_id, key, &value))
            .transpose()?
            .ok_or(BlockStatusError::MissingRecord)?;
        let next = transition(current)?;
        next.validate()?;
        self.inner.put(key, record_value(next))?;
        Ok(next)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlockStatusUpdate {
    inner: StateUpdate,
}

impl BlockStatusUpdate {
    pub const fn base_root(&self) -> Hash384 {
        self.inner.base_root()
    }

    pub const fn root(&self) -> Hash384 {
        self.inner.root()
    }

    pub fn node_count(&self) -> usize {
        self.inner.node_count()
    }

    pub fn nodes(&self) -> impl Iterator<Item = (Hash384, &[u8])> {
        self.inner.nodes()
    }
}

pub fn block_status_map_key(block_id: Hash384) -> Hash384 {
    sha384_domain_hash(BLOCK_STATUS_KEY_DOMAIN, &[block_id.as_bytes()])
}

fn map_key(block_id: Hash384) -> Key {
    *block_status_map_key(block_id).as_bytes()
}

fn record_value(record: BlockStatusRecord) -> MapValue {
    MapValue::new(record.to_bytes().to_vec(), 1)
}

fn decode_record_for_block(
    expected_block_id: Hash384,
    expected_key: Key,
    value: &MapValue,
) -> Result<BlockStatusRecord, BlockStatusError> {
    let record = decode_record_at_key(expected_key, value)?;
    if record.block_id() != expected_block_id {
        return Err(BlockStatusError::KeyMismatch);
    }
    Ok(record)
}

fn decode_record_at_key(
    expected_key: Key,
    value: &MapValue,
) -> Result<BlockStatusRecord, BlockStatusError> {
    let record = BlockStatusRecord::from_bytes(value.bytes())?;
    if map_key(record.block_id()) != expected_key {
        return Err(BlockStatusError::KeyMismatch);
    }
    if record.to_bytes().as_slice() != value.bytes() || value.subtotal() != 1 {
        return Err(BlockStatusError::RecordValue);
    }
    Ok(record)
}

#[cfg(test)]
#[path = "tests/state.rs"]
mod tests;
