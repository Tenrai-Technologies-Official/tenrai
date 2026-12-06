use super::{
    local_mask::{LOCAL_MASK_FRAME_OVERHEAD, LocalMask, LocalMaskError},
    schema::{
        CF_COMPACT_WORK, CF_STATE_NODE, CF_STATE_VALUE, CF_TSP2_ARENA_CELL, CF_TSP2_CAPSULE,
        CF_TSP2_ENVELOPE, CF_WORK_AVAILABILITY, CF_WORK_AVAILABILITY_HISTORY, CF_WORK_BODY,
        CF_WORK_HEADER, CF_WORK_LOCAL,
    },
};
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    UtxoRecord,
    patricia::{
        Node,
        maps::{CONSENSUS_MAPS, UTXO_MAP},
        max_node_bytes,
    },
};
use thiserror::Error;

const MODE_MAGIC: &[u8; 4] = b"TMV2";
const MODE_VERSION: u8 = 1;
const MODE_RECORD_BYTES: usize = MODE_MAGIC.len() + 1;
const OWNER_BYTES: usize = 32;
const CONTEXT_DOMAIN: &[u8] = b"tenrai/rocks/masked-value/v1";

/// Identifies the on-disk value-mask format for one store.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct LocalValueMaskMode {
    version: u8,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub(crate) enum LocalValueMaskModeError {
    #[error("local value-mask mode record has an invalid length")]
    Length,
    #[error("local value-mask mode record has an unsupported format")]
    Format,
}

impl LocalValueMaskMode {
    pub(crate) const fn current() -> Self {
        Self {
            version: MODE_VERSION,
        }
    }

    pub(crate) const fn encode(self) -> [u8; MODE_RECORD_BYTES] {
        [
            MODE_MAGIC[0],
            MODE_MAGIC[1],
            MODE_MAGIC[2],
            MODE_MAGIC[3],
            self.version,
        ]
    }

    pub(crate) fn decode(record: &[u8]) -> Result<Self, LocalValueMaskModeError> {
        if record.len() != MODE_RECORD_BYTES {
            return Err(LocalValueMaskModeError::Length);
        }
        if record[..MODE_MAGIC.len()] != *MODE_MAGIC || record[MODE_MAGIC.len()] != MODE_VERSION {
            return Err(LocalValueMaskModeError::Format);
        }
        Ok(Self::current())
    }
}

/// Binds masked values to one local store.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct LocalValueMaskOwner([u8; OWNER_BYTES]);

#[derive(Debug, Error, Eq, PartialEq)]
pub(crate) enum LocalValueMaskOwnerError {
    #[error("local value-mask owner has an invalid length")]
    Length,
}

impl LocalValueMaskOwner {
    pub(crate) const fn new(bytes: [u8; OWNER_BYTES]) -> Self {
        Self(bytes)
    }

    pub(crate) const fn bytes(self) -> [u8; OWNER_BYTES] {
        self.0
    }

    pub(crate) fn decode(record: &[u8]) -> Result<Self, LocalValueMaskOwnerError> {
        let bytes: [u8; OWNER_BYTES] = record
            .try_into()
            .map_err(|_| LocalValueMaskOwnerError::Length)?;
        Ok(Self(bytes))
    }

    pub(crate) fn is_zero(self) -> bool {
        self.0.iter().all(|byte| *byte == 0)
    }
}

/// Holds a local masking key until a store consumes it.
pub(crate) struct LocalValueMaskKey([u8; OWNER_BYTES]);

impl Drop for LocalValueMaskKey {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

impl LocalValueMaskKey {
    pub(crate) const fn new(bytes: [u8; OWNER_BYTES]) -> Self {
        Self(bytes)
    }

    fn into_bytes(mut self) -> [u8; OWNER_BYTES] {
        std::mem::take(&mut self.0)
    }
}

#[derive(Debug, Error, Eq, PartialEq)]
pub(crate) enum LocalMaskedValueError {
    #[error("local value-mask context is too large")]
    ContextLength,
    #[error(transparent)]
    Mask(#[from] LocalMaskError),
}

/// Frames only local RocksDB values; keys stay readable for scans.
pub(crate) struct LocalMaskedValues {
    mode: LocalValueMaskMode,
    owner: LocalValueMaskOwner,
    mask: LocalMask,
}

impl LocalMaskedValues {
    pub(crate) fn new(key: LocalValueMaskKey, owner: LocalValueMaskOwner) -> Self {
        Self {
            mode: LocalValueMaskMode::current(),
            owner,
            mask: LocalMask::new(key.into_bytes()),
        }
    }

    pub(crate) const fn mode(&self) -> LocalValueMaskMode {
        self.mode
    }

    pub(crate) const fn owner(&self) -> LocalValueMaskOwner {
        self.owner
    }

    pub(crate) fn frame_value(
        &self,
        column_family: &str,
        key: &[u8],
        value: &[u8],
    ) -> Result<Vec<u8>, LocalMaskedValueError> {
        let context = self.context(column_family, key)?;
        Ok(self.mask.frame(&context, value)?)
    }

    /// Consensus nodes are verified against their keys. Other values use the tagged frame.
    pub(crate) fn frame_state_node(
        &self,
        key: &[u8],
        value: &[u8],
    ) -> Result<Vec<u8>, LocalMaskedValueError> {
        let context = self.context(CF_STATE_NODE, key)?;
        if compact_utxo_leaves()
            && let Some(record) = compact_utxo_leaf(key, value)
        {
            return Ok(self.mask.frame_utxo_leaf(&context, &record.encode())?);
        }
        if is_consensus_state_node(key, value) {
            Ok(self.mask.frame_content(&context, value)?)
        } else {
            Ok(self.mask.frame(&context, value)?)
        }
    }

    /// The value of either frame. An untagged frame is accepted only as a trie node whose
    /// canonical encoding hashes to its key under a consensus map.
    pub(crate) fn unframe_value(
        &self,
        column_family: &str,
        key: &[u8],
        frame: &[u8],
    ) -> Result<Vec<u8>, LocalMaskedValueError> {
        let context = self.context(column_family, key)?;
        if LocalMask::is_utxo_leaf_frame(frame) {
            if column_family != CF_STATE_NODE {
                return Err(LocalMaskError::Authentication.into());
            }
            let bytes = self.mask.unframe_utxo_leaf(&context, frame)?;
            let record = UtxoRecord::decode(&bytes).map_err(|_| LocalMaskError::Authentication)?;
            let leaf = Node::Leaf {
                key: record.map_key().0,
                value: bytes,
                subtotal: record.amount(),
            };
            if !leaf.id(UTXO_MAP).is_ok_and(|hash| hash.as_bytes() == key) {
                return Err(LocalMaskError::Authentication.into());
            }
            return Ok(leaf.encode());
        }
        if !LocalMask::is_content_frame(frame) {
            return Ok(self.mask.unframe(&context, frame)?);
        }
        let value = self.mask.unframe_content(&context, frame)?;
        if column_family != CF_STATE_NODE || !is_consensus_state_node(key, &value) {
            return Err(LocalMaskedValueError::Mask(LocalMaskError::Authentication));
        }
        Ok(value)
    }

    pub(crate) fn framed_len(&self, value_len: usize) -> Result<usize, LocalMaskedValueError> {
        u32::try_from(value_len).map_err(|_| LocalMaskedValueError::ContextLength)?;
        value_len
            .checked_add(LOCAL_MASK_FRAME_OVERHEAD)
            .ok_or(LocalMaskedValueError::ContextLength)
    }

    fn context(&self, column_family: &str, key: &[u8]) -> Result<Vec<u8>, LocalMaskedValueError> {
        let column_family = column_family.as_bytes();
        let column_family_length =
            u32::try_from(column_family.len()).map_err(|_| LocalMaskedValueError::ContextLength)?;
        let key_length =
            u32::try_from(key.len()).map_err(|_| LocalMaskedValueError::ContextLength)?;
        let capacity = CONTEXT_DOMAIN
            .len()
            .checked_add(1)
            .and_then(|value| value.checked_add(OWNER_BYTES))
            .and_then(|value| value.checked_add(std::mem::size_of::<u32>()))
            .and_then(|value| value.checked_add(column_family.len()))
            .and_then(|value| value.checked_add(std::mem::size_of::<u32>()))
            .and_then(|value| value.checked_add(key.len()))
            .ok_or(LocalMaskedValueError::ContextLength)?;
        let mut context = Vec::with_capacity(capacity);
        context.extend_from_slice(CONTEXT_DOMAIN);
        context.push(self.mode.version);
        context.extend_from_slice(&self.owner.0);
        context.extend_from_slice(&column_family_length.to_be_bytes());
        context.extend_from_slice(column_family);
        context.extend_from_slice(&key_length.to_be_bytes());
        context.extend_from_slice(key);
        Ok(context)
    }
}

fn compact_utxo_leaf(key: &[u8], value: &[u8]) -> Option<UtxoRecord> {
    if value.len() != max_node_bytes(UTXO_MAP) {
        return None;
    }
    let id = Hash384(key.try_into().ok()?);
    let Node::Leaf {
        key,
        value,
        subtotal,
    } = Node::decode(UTXO_MAP, id, value).ok()?
    else {
        return None;
    };
    let record = UtxoRecord::decode(&value).ok()?;
    (key == record.map_key().0 && subtotal == record.amount()).then_some(record)
}

fn compact_utxo_leaves() -> bool {
    if cfg!(feature = "compact-state-leaves") {
        return true;
    }
    if cfg!(any(test, feature = "measurement", feature = "test-support")) {
        static MEASURED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        return *MEASURED.get_or_init(|| crate::measurement("TENRAI_STATE_LEAF_COMPACT").is_some());
    }
    false
}

/// Whether `value` is the canonical encoding of a trie node of a consensus map and hashes to
/// `key`, so the key alone proves it.
fn is_consensus_state_node(key: &[u8], value: &[u8]) -> bool {
    let Ok(id) = <[u8; 48]>::try_from(key) else {
        return false;
    };
    CONSENSUS_MAPS
        .iter()
        .any(|config| Node::decode(*config, Hash384(id), value).is_ok())
}

/// Values in these families can contain miner- or user-chosen bytes. Keys remain clear so
/// RocksDB prefix scans, iterators, and retention range deletes keep their existing behavior.
pub(crate) fn masks_column(column_family: &str) -> bool {
    matches!(
        column_family,
        CF_WORK_HEADER
            | CF_WORK_BODY
            | CF_COMPACT_WORK
            | CF_WORK_LOCAL
            | CF_WORK_AVAILABILITY
            | CF_WORK_AVAILABILITY_HISTORY
            | CF_STATE_NODE
            | CF_STATE_VALUE
            | CF_TSP2_ARENA_CELL
            | CF_TSP2_ENVELOPE
            | CF_TSP2_CAPSULE
    )
}

#[cfg(test)]
#[path = "tests/state/masked_values.rs"]
mod tests;
