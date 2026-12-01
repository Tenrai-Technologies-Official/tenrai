use super::*;

/// Two state updates that must be persisted in the same cut batch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PosStateUpdate {
    pub(super) validators: StateUpdate,
    pub(super) positions: StateUpdate,
    pub(super) pending_exits: OrderedIndexUpdate,
    pub(super) validator_position_updates: Vec<ValidatorPositionIndexUpdate>,
}

impl PosStateUpdate {
    pub const fn validator_root(&self) -> Hash384 {
        self.validators.root()
    }

    pub const fn stake_root(&self) -> Hash384 {
        self.positions.root()
    }

    pub const fn validator_base_root(&self) -> Hash384 {
        self.validators.base_root()
    }

    pub const fn stake_base_root(&self) -> Hash384 {
        self.positions.base_root()
    }

    pub fn validator_nodes(&self) -> impl Iterator<Item = (Hash384, &[u8])> {
        self.validators.nodes()
    }

    pub fn stake_nodes(&self) -> impl Iterator<Item = (Hash384, &[u8])> {
        self.positions.nodes()
    }

    pub(crate) fn with_validator_position_updates(
        mut self,
        updates: Vec<ValidatorPositionIndexUpdate>,
    ) -> Self {
        self.validator_position_updates = updates;
        self
    }

    pub(crate) fn validator_position_updates(&self) -> &[ValidatorPositionIndexUpdate] {
        &self.validator_position_updates
    }

    pub(crate) fn validator_position_nodes(&self) -> impl Iterator<Item = (Hash384, &[u8])> {
        self.validator_position_updates
            .iter()
            .flat_map(|update| update.nodes())
    }

    pub const fn pending_exit_root(&self) -> Hash384 {
        self.pending_exits.root()
    }

    pub const fn pending_exit_base_root(&self) -> Hash384 {
        self.pending_exits.base_root()
    }

    pub fn pending_exit_nodes(&self) -> impl Iterator<Item = (Hash384, &[u8])> {
        self.pending_exits.nodes()
    }
}

#[cfg(test)]
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct PosMemoryNodeStore {
    pub(super) validators: MemoryNodeStore,
    pub(super) positions: MemoryNodeStore,
    pub(super) pending_exits: crate::ordered_index::OrderedIndexMemoryNodeStore,
}

#[cfg(test)]
impl PosMemoryNodeStore {
    pub(crate) const fn validator_reader(&self) -> &MemoryNodeStore {
        &self.validators
    }

    pub(crate) const fn position_reader(&self) -> &MemoryNodeStore {
        &self.positions
    }

    pub(crate) const fn pending_exit_reader(
        &self,
    ) -> &crate::ordered_index::OrderedIndexMemoryNodeStore {
        &self.pending_exits
    }

    pub(crate) fn validator_node_count(&self) -> usize {
        self.validators.node_count()
    }

    pub(crate) fn position_node_count(&self) -> usize {
        self.positions.node_count()
    }
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum PosStateError {
    #[error("the pending-exit queue is invalid: {0}")]
    PendingExit(#[from] super::super::PendingExitError),
    #[error("stake position disappeared while its transition was staged")]
    ExpectedPositionMissing,
    #[error("validator disappeared while its transition was staged")]
    ExpectedValidatorMissing,
    #[error("validator registry key resolves to another record")]
    ValidatorKeyMismatch,
    #[error("validator registry value is not canonical")]
    ValidatorValue,
    #[error("stake position key resolves to another record")]
    PositionKeyMismatch,
    #[error("stake position value is not canonical")]
    PositionValue,
    #[error("stake position count record is missing")]
    PositionCountMissing,
    #[error("stake position count record is not canonical")]
    PositionCountValue,
    #[error("stake position count does not match the committed records")]
    PositionCountMismatch,
    #[error("stake position capacity is exhausted")]
    PositionCapacity,
    #[error("stake position count overflowed")]
    PositionCountOverflow,
    #[error("stake position count underflowed")]
    PositionCountUnderflow,
    #[error(transparent)]
    Validator(#[from] ValidatorRecordError),
    #[error(transparent)]
    Position(#[from] StakePositionError),
    #[error("validator live-position index count does not match its committed membership")]
    ValidatorPositionIndexCount,
    #[error("validator live-position index does not match the committed stake positions")]
    ValidatorPositionIndexMembership,
    #[error(transparent)]
    ValidatorPositionIndex(#[from] ValidatorPositionIndexError),
    #[error(transparent)]
    StateMap(#[from] MapError),
}

pub(super) fn validator_key(validator_id: Hash384) -> Key {
    map_key(VALIDATOR_REGISTRY_KEY_DOMAIN, validator_id)
}

pub(super) fn position_key(position_id: Hash384) -> Key {
    map_key(STAKE_STATE_KEY_DOMAIN, position_id)
}

pub(super) fn position_count_key() -> Key {
    *sha384_domain_hash(STAKE_POSITION_COUNT_KEY_DOMAIN, &[b"COUNT"]).as_bytes()
}

pub(super) fn map_key(domain: &[u8], id: Hash384) -> Key {
    *sha384_domain_hash(domain, &[id.as_bytes()]).as_bytes()
}

pub(super) fn validator_value(record: &ValidatorRecord) -> MapValue {
    MapValue::new(record.to_bytes().to_vec(), 1)
}

pub(super) fn position_value(record: StakePositionRecord) -> MapValue {
    MapValue::new(record.to_bytes().to_vec(), record.principal_atoms())
}

pub(super) fn position_count_value(count: u32) -> MapValue {
    MapValue::new(count.to_be_bytes().to_vec(), 0)
}

pub(super) fn decode_validator(
    expected_id: Hash384,
    expected_key: Key,
    value: &MapValue,
) -> Result<ValidatorRecord, PosStateError> {
    let record = decode_validator_at_key(expected_key, value)?;
    if record.validator_id() != expected_id {
        return Err(PosStateError::ValidatorKeyMismatch);
    }
    Ok(record)
}

pub(super) fn decode_validator_at_key(
    expected_key: Key,
    value: &MapValue,
) -> Result<ValidatorRecord, PosStateError> {
    let record = ValidatorRecord::from_bytes(value.bytes())?;
    if validator_key(record.validator_id()) != expected_key {
        return Err(PosStateError::ValidatorKeyMismatch);
    }
    if record.to_bytes().as_slice() != value.bytes() || value.subtotal() != 1 {
        return Err(PosStateError::ValidatorValue);
    }
    Ok(record)
}

pub(super) fn decode_position(
    expected_id: Hash384,
    expected_key: Key,
    value: &MapValue,
) -> Result<StakePositionRecord, PosStateError> {
    let record = decode_position_at_key(expected_key, value)?;
    if record.position_id() != expected_id {
        return Err(PosStateError::PositionKeyMismatch);
    }
    Ok(record)
}

fn decode_position_at_key(
    expected_key: Key,
    value: &MapValue,
) -> Result<StakePositionRecord, PosStateError> {
    let record = StakePositionRecord::from_bytes(value.bytes())?;
    if position_key(record.position_id()) != expected_key {
        return Err(PosStateError::PositionKeyMismatch);
    }
    if record.to_bytes().as_slice() != value.bytes() || value.subtotal() != record.principal_atoms()
    {
        return Err(PosStateError::PositionValue);
    }
    Ok(record)
}

fn decode_position_count(value: &MapValue) -> Result<u32, PosStateError> {
    let bytes: [u8; STAKE_POSITION_COUNT_VALUE_BYTES] = value
        .bytes()
        .try_into()
        .map_err(|_| PosStateError::PositionCountValue)?;
    if value.subtotal() != 0 {
        return Err(PosStateError::PositionCountValue);
    }
    Ok(u32::from_be_bytes(bytes))
}

pub(super) fn position_count_from_map<R: NodeReader>(
    positions: &StateMap,
    reader: &R,
) -> Result<u32, PosStateError> {
    match positions.get(reader, position_count_key())? {
        Some(value) => decode_position_count(&value),
        None if positions.is_empty() => Ok(0),
        None => Err(PosStateError::PositionCountMissing),
    }
}

pub(super) fn position_count_from_overlay<R: NodeReader>(
    positions: &PatriciaOverlay<'_, R>,
) -> Result<u32, PosStateError> {
    match positions.get(position_count_key())? {
        Some(value) => decode_position_count(&value),
        None if positions.root() == STAKE_MAP_CONFIG.empty_root() => Ok(0),
        None => Err(PosStateError::PositionCountMissing),
    }
}

pub(super) fn collect_records<R: NodeReader, T>(
    map: &StateMap,
    reader: &R,
    limits: WalkLimits,
    decode: fn(Key, &MapValue) -> Result<T, PosStateError>,
) -> Result<Vec<T>, PosStateError> {
    let mut records = Vec::new();
    match map.visit_leaves(reader, limits, |key, value| {
        records.push(decode(key, value)?);
        Ok::<(), PosStateError>(())
    }) {
        Ok(_) => Ok(records),
        Err(WalkError::Map(error)) => Err(error.into()),
        Err(WalkError::Visitor(error)) => Err(error),
    }
}

pub(super) fn collect_position_records<R: NodeReader>(
    map: &StateMap,
    reader: &R,
    limits: WalkLimits,
) -> Result<Vec<StakePositionRecord>, PosStateError> {
    let limits = position_walk_limits(limits)?;
    let mut records = Vec::new();
    let mut count = None;
    match map.visit_leaves(reader, limits, |key, value| {
        if key == position_count_key() {
            if count.replace(decode_position_count(value)?).is_some() {
                return Err(PosStateError::PositionCountValue);
            }
        } else {
            records.push(decode_position_at_key(key, value)?);
        }
        Ok::<(), PosStateError>(())
    }) {
        Ok(_) => {}
        Err(WalkError::Map(error)) => return Err(error.into()),
        Err(WalkError::Visitor(error)) => return Err(error),
    }
    if records.is_empty() && map.is_empty() {
        return Ok(records);
    }
    let actual = u32::try_from(records.len()).map_err(|_| PosStateError::PositionCountOverflow)?;
    if count != Some(actual) {
        return Err(PosStateError::PositionCountMismatch);
    }
    Ok(records)
}

pub(super) fn unbonding_after_changes<R: NodeReader>(
    map: &StateMap,
    reader: &R,
    limits: WalkLimits,
    previous_root: Hash384,
    mut principal: u128,
) -> Result<u128, PosStateError> {
    use crate::patricia::{LeafChange, diff_leaves};

    let count_key = position_count_key();
    for change in diff_leaves(
        STAKE_MAP_CONFIG,
        reader,
        previous_root,
        map.root(),
        limits.max_nodes,
    )? {
        let (key, value, removed) = match &change {
            LeafChange::Removed(key, value) => (*key, value, true),
            LeafChange::Inserted(key, value) => (*key, value, false),
        };
        if key == count_key {
            decode_position_count(value)?;
            continue;
        }
        let record = decode_position_at_key(key, value)?;
        if record.principal_is_bonded() {
            continue;
        }
        principal = if removed {
            principal
                .checked_sub(record.principal_atoms())
                .ok_or(MapError::SubtotalMismatch)?
        } else {
            principal
                .checked_add(record.principal_atoms())
                .ok_or(MapError::SubtotalOverflow)?
        };
    }
    Ok(principal)
}

fn position_walk_limits(limits: WalkLimits) -> Result<WalkLimits, PosStateError> {
    if limits.max_leaves == 0 {
        return Ok(limits);
    }
    Ok(WalkLimits::new(
        limits.max_nodes,
        limits
            .max_leaves
            .checked_add(STAKE_POSITION_COUNT_LEAF_ALLOWANCE)
            .ok_or(PosStateError::PositionCountOverflow)?,
    ))
}
