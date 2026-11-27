use super::{AnchorSettlementRecord, SettlementError, SettlementNodeReader, SlashForfeitureRecord};
use crate::economics::WorkBudgetClosure;
use crate::ordered_index::{OrderedIndex, OrderedIndexConfig};
use crate::patricia::{Key, MapValue, OverlayLimits, StateMap, StateUpdate};
use tenrai_primitives::{Hash384, sha384_domain_hash};

pub const SETTLEMENT_ANCHOR_MAP_DOMAIN: &[u8] = b"TRAI_SETTLEMENT_ANCHORS_V1";
pub const SETTLEMENT_ANCHOR_KEY_DOMAIN: &[u8] = b"TRAI_SETTLEMENT_ANCHOR_KEY_V1";
pub const SETTLEMENT_MEMBER_INDEX_DOMAIN: &[u8] = b"TRAI_SETTLEMENT_MEMBERS_V1";
pub const SETTLEMENT_READY_INDEX_DOMAIN: &[u8] = b"TRAI_SETTLEMENT_READY_V1";
pub const SETTLEMENT_WORK_BUDGET_DOMAIN: &[u8] = b"TRAI_SETTLEMENT_WORK_BUDGET_V1";
pub const SETTLEMENT_STAKE_POOL_MAP_DOMAIN: &[u8] = b"TRAI_SETTLEMENT_STAKE_POOLS_V1";
pub const SETTLEMENT_STAKE_POOL_KEY_DOMAIN: &[u8] = b"TRAI_SETTLEMENT_STAKE_POOL_KEY_V1";
pub const SETTLEMENT_STAKE_REWARD_DOMAIN: &[u8] = b"TRAI_STAKE_REWARD_V1";
pub const SETTLEMENT_SLASH_FORFEITURE_MAP_DOMAIN: &[u8] = b"TRAI_SETTLEMENT_SLASH_FORFEITURES_V1";
pub const SETTLEMENT_SLASH_FORFEITURE_KEY_DOMAIN: &[u8] =
    b"TRAI_SETTLEMENT_SLASH_FORFEITURE_KEY_V1";
pub const SETTLEMENT_SLASH_FORFEITURE_EXPIRY_INDEX_DOMAIN: &[u8] =
    b"TRAI_SETTLEMENT_SLASH_FORFEITURE_EXPIRY_V1";

pub const READY_PAYMENT_KEY_BYTES: usize = 8 + 48;
pub const SLASH_FORFEITURE_EXPIRY_KEY_BYTES: usize = 8 + 48;

pub(crate) use crate::patricia::maps::SETTLEMENT_ANCHOR_MAP as ANCHOR_MAP_CONFIG;
pub(crate) use crate::patricia::maps::SETTLEMENT_SLASH_FORFEITURE_MAP as FORFEITURE_MAP_CONFIG;
pub(crate) use crate::patricia::maps::SETTLEMENT_STAKE_POOL_MAP as STAKE_POOL_MAP_CONFIG;
pub(crate) const MEMBER_INDEX_CONFIG: OrderedIndexConfig =
    OrderedIndexConfig::new(SETTLEMENT_MEMBER_INDEX_DOMAIN, 48, 0);
pub(crate) const READY_INDEX_CONFIG: OrderedIndexConfig = OrderedIndexConfig::new(
    SETTLEMENT_READY_INDEX_DOMAIN,
    READY_PAYMENT_KEY_BYTES as u8,
    0,
);
pub(crate) const FORFEITURE_EXPIRY_INDEX_CONFIG: OrderedIndexConfig = OrderedIndexConfig::new(
    SETTLEMENT_SLASH_FORFEITURE_EXPIRY_INDEX_DOMAIN,
    SLASH_FORFEITURE_EXPIRY_KEY_BYTES as u8,
    0,
);
pub(crate) const SINGLE_ANCHOR_UPDATE_LIMITS: OverlayLimits = OverlayLimits {
    max_nodes: 2_048,
    max_changes: 1,
};

pub fn anchor_map_key(anchor_height: u64) -> Key {
    *sha384_domain_hash(
        SETTLEMENT_ANCHOR_KEY_DOMAIN,
        &[&anchor_height.to_be_bytes()],
    )
    .as_bytes()
}

pub fn ready_payment_key(
    readiness_height: u64,
    block_id: Hash384,
) -> [u8; READY_PAYMENT_KEY_BYTES] {
    let mut key = [0; READY_PAYMENT_KEY_BYTES];
    key[..8].copy_from_slice(&readiness_height.to_be_bytes());
    key[8..].copy_from_slice(block_id.as_bytes());
    key
}

pub fn slash_forfeiture_key(validator_id: Hash384) -> Key {
    *sha384_domain_hash(
        SETTLEMENT_SLASH_FORFEITURE_KEY_DOMAIN,
        &[validator_id.as_bytes()],
    )
    .as_bytes()
}

pub fn slash_forfeiture_expiry_key(
    retire_height: u64,
    validator_id: Hash384,
) -> [u8; SLASH_FORFEITURE_EXPIRY_KEY_BYTES] {
    let mut key = [0; SLASH_FORFEITURE_EXPIRY_KEY_BYTES];
    key[..8].copy_from_slice(&retire_height.to_be_bytes());
    key[8..].copy_from_slice(validator_id.as_bytes());
    key
}

pub(crate) fn member_index_config() -> OrderedIndexConfig {
    MEMBER_INDEX_CONFIG
}

pub(crate) fn ready_index_config() -> OrderedIndexConfig {
    READY_INDEX_CONFIG
}

pub(crate) fn forfeiture_expiry_index_config() -> OrderedIndexConfig {
    FORFEITURE_EXPIRY_INDEX_CONFIG
}

pub(crate) fn work_budget_id(anchor_id: Hash384) -> Hash384 {
    sha384_domain_hash(SETTLEMENT_WORK_BUDGET_DOMAIN, &[anchor_id.as_bytes()])
}

pub(crate) fn decode_anchor_record(
    anchor_height: u64,
    value: &MapValue,
) -> Result<AnchorSettlementRecord, SettlementError> {
    let record = decode_anchor_record_at_key(anchor_map_key(anchor_height), value)?;
    if record.anchor_height() == anchor_height {
        Ok(record)
    } else {
        Err(SettlementError::AnchorMapKey)
    }
}

pub(crate) fn decode_anchor_record_at_key(
    key: Key,
    value: &MapValue,
) -> Result<AnchorSettlementRecord, SettlementError> {
    let record = AnchorSettlementRecord::from_bytes(value.bytes())?;
    if anchor_map_key(record.anchor_height()) != key {
        return Err(SettlementError::AnchorMapKey);
    }
    if record.to_bytes().as_slice() != value.bytes() || value.subtotal() != 1 {
        return Err(SettlementError::AnchorMapValue);
    }
    Ok(record)
}

pub(crate) fn decode_ready_entry(
    key: &[u8],
    value: &[u8],
) -> Result<super::ReadyPayment, SettlementError> {
    if key.len() != READY_PAYMENT_KEY_BYTES {
        return Err(SettlementError::ReadyKey);
    }
    if !value.is_empty() {
        return Err(SettlementError::ReadyValue);
    }
    let readiness_height = u64::from_be_bytes(key[..8].try_into().expect("fixed ready key"));
    let block_id = Hash384(key[8..].try_into().expect("fixed ready key"));
    if readiness_height == 0 || block_id == Hash384::ZERO {
        return Err(SettlementError::ReadyKey);
    }
    Ok(super::ReadyPayment {
        readiness_height,
        block_id,
    })
}

pub(crate) fn decode_slash_forfeiture(
    validator_id: Hash384,
    value: &MapValue,
) -> Result<SlashForfeitureRecord, SettlementError> {
    let record = SlashForfeitureRecord::from_bytes(value.bytes())?;
    if record.validator_id() != validator_id {
        return Err(SettlementError::SlashForfeitureValue);
    }
    if record.to_bytes().as_slice() != value.bytes() || value.subtotal() != 0 {
        return Err(SettlementError::SlashForfeitureValue);
    }
    Ok(record)
}

pub(crate) fn decode_slash_forfeiture_at_key(
    key: Key,
    value: &MapValue,
) -> Result<SlashForfeitureRecord, SettlementError> {
    let record = SlashForfeitureRecord::from_bytes(value.bytes())?;
    if slash_forfeiture_key(record.validator_id()) != key
        || record.to_bytes().as_slice() != value.bytes()
        || value.subtotal() != 0
    {
        return Err(SettlementError::SlashForfeitureValue);
    }
    Ok(record)
}

pub(crate) fn decode_slash_forfeiture_expiry(
    key: &[u8],
    value: &[u8],
) -> Result<(u64, Hash384), SettlementError> {
    if key.len() != SLASH_FORFEITURE_EXPIRY_KEY_BYTES || !value.is_empty() {
        return Err(SettlementError::SlashForfeitureExpiry);
    }
    let retire_height = u64::from_be_bytes(key[..8].try_into().expect("fixed forfeiture key"));
    let validator_id = Hash384(key[8..].try_into().expect("fixed forfeiture key"));
    if retire_height == 0 || validator_id == Hash384::ZERO {
        return Err(SettlementError::SlashForfeitureExpiry);
    }
    Ok((retire_height, validator_id))
}

pub(crate) fn decode_stake_pool_at_key(
    key: Key,
    value: &MapValue,
) -> Result<super::StakeAccountingPool, SettlementError> {
    let pool = super::StakeAccountingPool::from_bytes(value.bytes())?;
    if stake_pool_map_key(pool.interval()) != key {
        return Err(SettlementError::StakePoolKey);
    }
    if pool.to_bytes().as_slice() != value.bytes() || value.subtotal() != 0 {
        return Err(SettlementError::StakePoolValue);
    }
    Ok(pool)
}

pub(crate) fn anchor_map_value(record: AnchorSettlementRecord) -> MapValue {
    MapValue::new(record.to_bytes().to_vec(), 1)
}

pub(crate) fn slash_forfeiture_map_value(record: SlashForfeitureRecord) -> MapValue {
    MapValue::new(record.to_bytes().to_vec(), 0)
}

pub(crate) fn replace_anchor_record<R: SettlementNodeReader>(
    anchors: &StateMap,
    reader: &R,
    record: AnchorSettlementRecord,
) -> Result<StateUpdate, SettlementError> {
    let key = anchor_map_key(record.anchor_height());
    let mut overlay = anchors.overlay_with_limits(reader, SINGLE_ANCHOR_UPDATE_LIMITS)?;
    let previous = overlay.put(key, anchor_map_value(record))?;
    if previous.is_none() {
        return Err(SettlementError::MissingAnchor);
    }
    Ok(overlay.finish()?)
}

/// Writes one accounting pool, whether or not its interval already had one.
pub(crate) fn put_stake_pool<R: SettlementNodeReader>(
    pools: &StateMap,
    reader: &R,
    pool: super::StakeAccountingPool,
) -> Result<StateUpdate, SettlementError> {
    let mut overlay = pools.overlay_with_limits(reader, SINGLE_ANCHOR_UPDATE_LIMITS)?;
    overlay.put(
        stake_pool_map_key(pool.interval()),
        stake_pool_map_value(pool),
    )?;
    Ok(overlay.finish()?)
}

pub(crate) fn member_index_empty_root() -> Result<Hash384, SettlementError> {
    Ok(OrderedIndex::new(MEMBER_INDEX_CONFIG)?.empty_root())
}

pub(crate) fn member_entries<R: SettlementNodeReader>(
    reader: &R,
    record: AnchorSettlementRecord,
    max_members: u32,
) -> Result<Vec<Hash384>, SettlementError> {
    let index = OrderedIndex::from_root(MEMBER_INDEX_CONFIG, record.member_root())?;
    let page = index.prefix_page(reader, &[], max_members as usize)?;
    if page.has_more() || page.entries().len() != record.member_count() as usize {
        return Err(SettlementError::MemberIndex);
    }
    page.entries()
        .iter()
        .map(|entry| {
            if entry.key().len() != 48 || !entry.value().is_empty() {
                return Err(SettlementError::MemberIndex);
            }
            let block_id = Hash384(entry.key().try_into().expect("fixed member key"));
            if block_id == Hash384::ZERO {
                return Err(SettlementError::MemberIndex);
            }
            Ok(block_id)
        })
        .collect()
}

pub(crate) fn validate_work_budget_closure(
    record: AnchorSettlementRecord,
    closure: WorkBudgetClosure,
) -> Result<(), SettlementError> {
    if closure.budget_id() != work_budget_id(record.anchor_id()) {
        return Err(SettlementError::WorkBudgetBinding);
    }
    if closure.scheduled_atoms() != record.scheduled_work_atoms() {
        return Err(SettlementError::WorkBudgetSchedule);
    }
    Ok(())
}

/// The map key one accounting interval's pool is stored under.
pub fn stake_pool_map_key(interval: u64) -> Key {
    *sha384_domain_hash(SETTLEMENT_STAKE_POOL_KEY_DOMAIN, &[&interval.to_be_bytes()]).as_bytes()
}

pub fn stake_pool_map_value(pool: super::StakeAccountingPool) -> MapValue {
    MapValue::new(pool.to_bytes().to_vec(), 0)
}
