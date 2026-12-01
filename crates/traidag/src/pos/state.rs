use super::{
    StakePositionError, StakePositionRecord, ValidatorPositionIndex, ValidatorPositionIndexError,
    ValidatorPositionIndexUpdate, ValidatorRecord, ValidatorRecordError,
    validator_position_walk_limits,
};
use crate::ordered_index::{OrderedIndexNodeReader, OrderedIndexOverlayLimits, OrderedIndexUpdate};
#[cfg(test)]
use crate::patricia::MemoryNodeStore;
use crate::patricia::{
    Key, MapError, MapValue, NodeReader, PatriciaOverlay, StateMap, StateUpdate, ValidationLimits,
    WalkError, WalkLimits,
};
use crate::state::StateNodeClosureSink;
use std::collections::{BTreeMap, BTreeSet};
use tenrai_primitives::{
    Hash384,
    params::staking::{MAX_STAKE_POSITIONS, MAX_VALIDATOR_RECORDS},
    sha384_domain_hash,
};
use thiserror::Error;

mod updates;
pub use updates::*;

pub const VALIDATOR_REGISTRY_MAP_DOMAIN: &[u8] = b"TRAI_VALIDATOR_MAP_V1";
pub const VALIDATOR_REGISTRY_KEY_DOMAIN: &[u8] = b"TRAI_VALIDATOR_KEY_V1";
pub const STAKE_STATE_MAP_DOMAIN: &[u8] = b"TRAI_STAKE_MAP_V1";
pub const STAKE_STATE_KEY_DOMAIN: &[u8] = b"TRAI_STAKE_KEY_V1";
const STAKE_POSITION_COUNT_KEY_DOMAIN: &[u8] = b"TRAI_STAKE_COUNT_KEY_V1";
const STAKE_POSITION_COUNT_VALUE_BYTES: usize = 4;
// The counter is metadata, not a stake-position record.
const STAKE_POSITION_COUNT_LEAF_ALLOWANCE: usize = 1;

use crate::patricia::maps::{
    STAKE_STATE_MAP as STAKE_MAP_CONFIG, VALIDATOR_REGISTRY_MAP as VALIDATOR_MAP_CONFIG,
};

/// Authenticated validator and stake-position state for one finalized cut.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PosState {
    validators: StateMap,
    positions: StateMap,
    pending_exits: super::PendingExitQueue,
}

impl PosState {
    pub fn empty() -> Self {
        Self {
            validators: StateMap::new(VALIDATOR_MAP_CONFIG),
            positions: StateMap::new(STAKE_MAP_CONFIG),
            pending_exits: super::PendingExitQueue::empty(),
        }
    }

    pub fn from_roots(
        validator_registry_root: Hash384,
        stake_state_root: Hash384,
        pending_exit_root: Hash384,
    ) -> Result<Self, PosStateError> {
        Ok(Self {
            validators: StateMap::from_root(VALIDATOR_MAP_CONFIG, validator_registry_root),
            positions: StateMap::from_root(STAKE_MAP_CONFIG, stake_state_root),
            pending_exits: super::PendingExitQueue::from_root(pending_exit_root)?,
        })
    }

    pub const fn validator_registry_root(&self) -> Hash384 {
        self.validators.root()
    }

    pub const fn stake_state_root(&self) -> Hash384 {
        self.positions.root()
    }

    pub const fn pending_exit_root(&self) -> Hash384 {
        self.pending_exits.root()
    }

    pub const fn pending_exits(&self) -> &super::PendingExitQueue {
        &self.pending_exits
    }

    pub fn stake_principal<R: NodeReader>(
        &self,
        position_reader: &R,
    ) -> Result<u128, PosStateError> {
        Ok(self.positions.total(position_reader)?)
    }

    pub fn unbonding_principal<R: NodeReader>(
        &self,
        reader: &R,
        limits: WalkLimits,
        previous: Option<(Hash384, u128)>,
    ) -> Result<u128, PosStateError> {
        if let Some((root, principal)) = previous {
            match unbonding_after_changes(&self.positions, reader, limits, root, principal) {
                Ok(amount) => return Ok(amount),
                // Pruning may have removed nodes between two API snapshots.
                Err(PosStateError::StateMap(MapError::MissingNode | MapError::ValidationLimit)) => {
                }
                Err(error) => return Err(error),
            }
        }
        let principal = self
            .position_records(reader, limits)?
            .into_iter()
            .filter(|record| !record.principal_is_bonded())
            .try_fold(0_u128, |total, record| {
                total
                    .checked_add(record.principal_atoms())
                    .ok_or(MapError::SubtotalOverflow)
            })?;
        Ok(principal)
    }

    pub fn position_count<R: NodeReader>(&self, reader: &R) -> Result<u32, PosStateError> {
        position_count_from_map(&self.positions, reader)
    }

    /// The registry map commits to one unit for every validator record.
    pub fn validator_count<R: NodeReader>(&self, reader: &R) -> Result<u128, PosStateError> {
        Ok(self.validators.total(reader)?)
    }

    pub fn validator<R: NodeReader>(
        &self,
        reader: &R,
        validator_id: Hash384,
    ) -> Result<Option<ValidatorRecord>, PosStateError> {
        let key = validator_key(validator_id);
        self.validators
            .get(reader, key)?
            .map(|value| decode_validator(validator_id, key, &value))
            .transpose()
    }

    pub fn position<R: NodeReader>(
        &self,
        reader: &R,
        position_id: Hash384,
    ) -> Result<Option<StakePositionRecord>, PosStateError> {
        let key = position_key(position_id);
        self.positions
            .get(reader, key)?
            .map(|value| decode_position(position_id, key, &value))
            .transpose()
    }

    pub fn validator_records<R: NodeReader>(
        &self,
        reader: &R,
        limits: WalkLimits,
    ) -> Result<Vec<ValidatorRecord>, PosStateError> {
        collect_records(&self.validators, reader, limits, decode_validator_at_key)
    }

    pub fn position_records<R: NodeReader>(
        &self,
        reader: &R,
        limits: WalkLimits,
    ) -> Result<Vec<StakePositionRecord>, PosStateError> {
        collect_position_records(&self.positions, reader, limits)
    }

    /// The live positions of one validator in identifier order, read through the index its record commits to.
    pub fn validator_position_ids<R: NodeReader>(
        reader: &R,
        validator: &ValidatorRecord,
        max_positions_per_validator: u32,
    ) -> Result<Vec<Hash384>, PosStateError> {
        let index = ValidatorPositionIndex::from_root(
            validator.validator_id(),
            validator.live_position_index_root(),
        );
        let ids = index.position_ids(
            reader,
            validator_position_walk_limits(max_positions_per_validator)?,
        )?;
        if ids.len() != validator.live_position_count() as usize {
            return Err(PosStateError::ValidatorPositionIndexCount);
        }
        Ok(ids)
    }

    pub fn overlay<'a, V: NodeReader, P: NodeReader, Q: OrderedIndexNodeReader>(
        &'a self,
        validator_reader: &'a V,
        position_reader: &'a P,
        pending_exit_reader: &'a Q,
    ) -> PosStateOverlay<'a, V, P, Q> {
        PosStateOverlay {
            validators: self.validators.overlay(validator_reader),
            positions: self.positions.overlay(position_reader),
            pending_exits: self
                .pending_exits
                .overlay(pending_exit_reader, OrderedIndexOverlayLimits::default())
                .expect("fixed pending-exit overlay limits"),
        }
    }

    pub fn apply(&self, update: &PosStateUpdate) -> Result<Self, PosStateError> {
        Ok(Self {
            validators: self.validators.apply(&update.validators)?,
            positions: self.positions.apply(&update.positions)?,
            pending_exits: self.pending_exits.apply(&update.pending_exits)?,
        })
    }

    #[cfg(test)]
    pub(crate) fn apply_to_memory_store(
        &self,
        store: &mut PosMemoryNodeStore,
        update: &PosStateUpdate,
    ) -> Result<Self, PosStateError> {
        let next = self.apply(update)?;
        let mut staged = store.clone();
        staged
            .validators
            .apply(&self.validators, update.validators.clone())?;
        staged
            .positions
            .apply(&self.positions, update.positions.clone())?;
        for position_index_update in &update.validator_position_updates {
            position_index_update.apply_to_memory_store(&mut staged.positions)?;
        }
        staged
            .pending_exits
            .apply(self.pending_exits.index(), &update.pending_exits)
            .map_err(super::PendingExitError::from)?;
        *store = staged;
        Ok(next)
    }

    pub fn validate_structure<V: NodeReader, P: NodeReader, Q: OrderedIndexNodeReader>(
        &self,
        validator_reader: &V,
        position_reader: &P,
        pending_exit_reader: &Q,
        limits: ValidationLimits,
    ) -> Result<(), PosStateError> {
        self.validators.validate(validator_reader, limits)?;
        self.positions.validate(position_reader, limits)?;
        let validators = self.validator_records(
            validator_reader,
            WalkLimits::new(limits.max_nodes, MAX_VALIDATOR_RECORDS as usize),
        )?;
        let positions = self.position_records(
            position_reader,
            WalkLimits::new(limits.max_nodes, MAX_STAKE_POSITIONS as usize),
        )?;
        self.pending_exits.validate_against_positions(
            pending_exit_reader,
            &positions,
            super::PendingExitValidationLimits::new(
                limits
                    .max_nodes
                    .min(crate::ordered_index::ORDERED_INDEX_MAX_VALIDATION_NODES),
                MAX_STAKE_POSITIONS as usize,
                MAX_STAKE_POSITIONS as usize,
            ),
        )?;
        let max_positions_per_validator = MAX_STAKE_POSITIONS / MAX_VALIDATOR_RECORDS;
        let position_by_id: BTreeMap<_, _> = positions
            .iter()
            .map(|position| (position.position_id(), position))
            .collect();
        let validator_ids: BTreeSet<_> = validators
            .iter()
            .map(ValidatorRecord::validator_id)
            .collect();
        let mut indexed = BTreeSet::new();
        for validator in validators {
            if validator.live_position_count() > max_positions_per_validator {
                return Err(PosStateError::ValidatorPositionIndexCount);
            }
            let index = ValidatorPositionIndex::from_root(
                validator.validator_id(),
                validator.live_position_index_root(),
            );
            let position_ids = index.position_ids(
                position_reader,
                validator_position_walk_limits(max_positions_per_validator)?,
            )?;
            if position_ids.len() != validator.live_position_count() as usize
                || !position_ids.contains(&validator.self_bond_position_id())
            {
                return Err(PosStateError::ValidatorPositionIndexCount);
            }
            for position_id in position_ids {
                let position = position_by_id
                    .get(&position_id)
                    .ok_or(PosStateError::ValidatorPositionIndexMembership)?;
                if position.validator_id() != validator.validator_id()
                    || position.validator_generation() != validator.penalty_generation()
                    || (position_id == validator.self_bond_position_id()
                        && (position.kind() != super::StakePositionKind::SelfBond
                            || position.owner_lock() != validator.owner_lock()))
                    || (position_id != validator.self_bond_position_id()
                        && position.kind() != super::StakePositionKind::Delegated)
                    || !indexed.insert(position_id)
                {
                    return Err(PosStateError::ValidatorPositionIndexMembership);
                }
            }
        }
        for position in positions {
            if !validator_ids.contains(&position.validator_id()) {
                if position.can_outlive_validator() {
                    continue;
                }
                return Err(PosStateError::ValidatorPositionIndexMembership);
            }
            if !indexed.contains(&position.position_id()) {
                return Err(PosStateError::ValidatorPositionIndexMembership);
            }
        }
        Ok(())
    }

    pub(crate) fn collect_closure_nodes<S: StateNodeClosureSink + ?Sized>(
        &self,
        sink: &mut S,
    ) -> Result<(), PosStateError> {
        Self::collect_validator_registry_closure_nodes(self.validator_registry_root(), sink)?;
        Self::collect_stake_state_closure_nodes(self.stake_state_root(), sink)?;
        Self::collect_pending_exit_closure_nodes(self.pending_exit_root(), sink)
    }

    pub(crate) fn collect_validator_registry_closure_nodes<S: StateNodeClosureSink + ?Sized>(
        validator_root: Hash384,
        sink: &mut S,
    ) -> Result<(), PosStateError> {
        let validators = StateMap::from_root(VALIDATOR_MAP_CONFIG, validator_root);
        let validator_leaves = sink.retain_state_map(&validators)?;
        for (key, value) in validator_leaves {
            let record = decode_validator_at_key(key, &value)?;
            ValidatorPositionIndex::from_root(
                record.validator_id(),
                record.live_position_index_root(),
            )
            .collect_closure_nodes(sink)?;
        }
        Ok(())
    }

    pub(crate) fn collect_stake_state_closure_nodes<S: StateNodeClosureSink + ?Sized>(
        stake_root: Hash384,
        sink: &mut S,
    ) -> Result<(), PosStateError> {
        let positions = StateMap::from_root(STAKE_MAP_CONFIG, stake_root);
        sink.retain_state_map_nodes(&positions)?;
        Ok(())
    }

    pub(crate) fn collect_pending_exit_closure_nodes<S: StateNodeClosureSink + ?Sized>(
        pending_exit_root: Hash384,
        sink: &mut S,
    ) -> Result<(), PosStateError> {
        let pending_exits = super::PendingExitQueue::from_root(pending_exit_root)?;
        sink.retain_ordered_index(pending_exits.index())
            .map_err(super::PendingExitError::from)?;
        Ok(())
    }

    /// Retains state an epoch snapshot references, without assuming the current exit queue.
    pub(crate) fn collect_snapshot_closure_nodes<S: StateNodeClosureSink + ?Sized>(
        validator_root: Hash384,
        stake_root: Hash384,
        sink: &mut S,
    ) -> Result<(), PosStateError> {
        Self::collect_validator_registry_closure_nodes(validator_root, sink)?;
        Self::collect_stake_state_closure_nodes(stake_root, sink)?;
        Ok(())
    }
}

pub struct PosStateOverlay<'a, V: NodeReader, P: NodeReader, Q: OrderedIndexNodeReader> {
    validators: PatriciaOverlay<'a, V>,
    positions: PatriciaOverlay<'a, P>,
    pending_exits: super::PendingExitOverlay<'a, Q>,
}

impl<V: NodeReader, P: NodeReader, Q: OrderedIndexNodeReader> PosStateOverlay<'_, V, P, Q> {
    /// Queues one exit. The caller must stage the matching position in the same overlay.
    pub fn enqueue_exit(&mut self, entry: super::PendingExit) -> Result<(), PosStateError> {
        self.pending_exits.enqueue(entry)?;
        Ok(())
    }

    /// Removes one queued exit. The caller must stage the matching position too.
    pub fn dequeue_exit(&mut self, entry: super::PendingExit) -> Result<(), PosStateError> {
        self.pending_exits.dequeue(entry)?;
        Ok(())
    }

    pub fn pending_exit_root(&self) -> Hash384 {
        self.pending_exits.root()
    }

    pub fn validator(
        &self,
        validator_id: Hash384,
    ) -> Result<Option<ValidatorRecord>, PosStateError> {
        let key = validator_key(validator_id);
        self.validators
            .get(key)?
            .map(|value| decode_validator(validator_id, key, &value))
            .transpose()
    }

    pub fn position(
        &self,
        position_id: Hash384,
    ) -> Result<Option<StakePositionRecord>, PosStateError> {
        let key = position_key(position_id);
        self.positions
            .get(key)?
            .map(|value| decode_position(position_id, key, &value))
            .transpose()
    }

    pub fn position_count(&self) -> Result<u32, PosStateError> {
        position_count_from_overlay(&self.positions)
    }

    pub fn insert_validator(&mut self, record: ValidatorRecord) -> Result<(), PosStateError> {
        self.validators.insert(
            validator_key(record.validator_id()),
            validator_value(&record),
        )?;
        Ok(())
    }

    pub fn insert_position(
        &mut self,
        record: StakePositionRecord,
        max_positions: u32,
    ) -> Result<(), PosStateError> {
        let count = self.position_count()?;
        if count >= max_positions {
            return Err(PosStateError::PositionCapacity);
        }
        self.positions
            .insert(position_key(record.position_id()), position_value(record))?;
        self.positions.put(
            position_count_key(),
            position_count_value(
                count
                    .checked_add(1)
                    .ok_or(PosStateError::PositionCountOverflow)?,
            ),
        )?;
        Ok(())
    }

    pub fn replace_validator(
        &mut self,
        record: ValidatorRecord,
    ) -> Result<Option<ValidatorRecord>, PosStateError> {
        let validator_id = record.validator_id();
        let key = validator_key(validator_id);
        self.validators
            .put(key, validator_value(&record))?
            .map(|value| decode_validator(validator_id, key, &value))
            .transpose()
    }

    pub fn replace_position(
        &mut self,
        record: StakePositionRecord,
    ) -> Result<Option<StakePositionRecord>, PosStateError> {
        self.position_count()?;
        let position_id = record.position_id();
        let key = position_key(position_id);
        let previous = self
            .positions
            .put(key, position_value(record))?
            .map(|value| decode_position(position_id, key, &value))
            .transpose()?;
        if previous.is_none() {
            return Err(PosStateError::ExpectedPositionMissing);
        }
        Ok(previous)
    }

    pub fn remove_position(
        &mut self,
        position_id: Hash384,
    ) -> Result<Option<StakePositionRecord>, PosStateError> {
        let count = self.position_count()?;
        let key = position_key(position_id);
        let removed = self
            .positions
            .remove(key)?
            .map(|value| decode_position(position_id, key, &value))
            .transpose()?;
        if removed.is_some() {
            self.positions.put(
                position_count_key(),
                position_count_value(
                    count
                        .checked_sub(1)
                        .ok_or(PosStateError::PositionCountUnderflow)?,
                ),
            )?;
        }
        Ok(removed)
    }

    pub fn remove_validator(
        &mut self,
        validator_id: Hash384,
    ) -> Result<Option<ValidatorRecord>, PosStateError> {
        let key = validator_key(validator_id);
        self.validators
            .remove(key)?
            .map(|value| decode_validator(validator_id, key, &value))
            .transpose()
    }

    pub fn finish(self) -> Result<PosStateUpdate, PosStateError> {
        Ok(PosStateUpdate {
            validators: self.validators.finish()?,
            positions: self.positions.finish()?,
            pending_exits: self.pending_exits.finish()?,
            validator_position_updates: Vec::new(),
        })
    }
}
