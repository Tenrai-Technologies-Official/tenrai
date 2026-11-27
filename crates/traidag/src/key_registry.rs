#[cfg(test)]
use crate::patricia::WalkStats;
use crate::patricia::{
    Key, MapError, MapValue, OverlayLimits, PatriciaOverlay, StateMap, StateUpdate,
    ValidationLimits, WalkError, WalkLimits,
};
use crate::state::StateNodeClosureSink;
use tenrai_primitives::{Hash384, MLDSA65_PUBLIC_KEY_BYTES, SpendLock, sha384_domain_hash};
use thiserror::Error;

pub const KEY_REGISTRY_MAP_DOMAIN: &[u8] = b"TRAI_KEY_REGISTRY_MAP_V1";
pub const KEY_REGISTRY_KEY_DOMAIN: &[u8] = b"TRAI_KEY_REGISTRY_KEY_V1";
pub const KEY_REGISTRY_RECORD_BYTES: usize = MLDSA65_PUBLIC_KEY_BYTES;
pub const KEY_REGISTRY_SINGLE_INSERT_LIMITS: KeyRegistryOverlayLimits = KeyRegistryOverlayLimits {
    max_nodes: 1_024,
    max_changes: 1,
};

use crate::patricia::maps::KEY_REGISTRY_MAP as KEY_REGISTRY_MAP_CONFIG;

/// Maximum encoded size of one authenticated key-registry proof.
pub const MAX_KEY_REGISTRY_PROOF_BYTES: usize = KEY_REGISTRY_MAP_CONFIG.max_proof_bytes();

pub use crate::patricia::{
    MemoryNodeStore as KeyRegistryMemoryNodeStore, NodeReader as KeyRegistryNodeReader,
    Proof as KeyRegistryProof,
};

pub type KeyRegistryOverlayLimits = OverlayLimits;

/// A fixed ML-DSA public key bound to its Lock41 commitment.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyRegistryRecord {
    lock: SpendLock,
    public_key: [u8; MLDSA65_PUBLIC_KEY_BYTES],
}

impl KeyRegistryRecord {
    pub fn new(public_key: [u8; MLDSA65_PUBLIC_KEY_BYTES]) -> Self {
        let lock = SpendLock::for_mldsa65(&public_key);
        Self { lock, public_key }
    }

    pub const fn lock(&self) -> SpendLock {
        self.lock
    }

    pub const fn public_key(&self) -> &[u8; MLDSA65_PUBLIC_KEY_BYTES] {
        &self.public_key
    }

    pub fn encode(&self) -> [u8; KEY_REGISTRY_RECORD_BYTES] {
        self.public_key
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, KeyRegistryError> {
        let public_key: [u8; MLDSA65_PUBLIC_KEY_BYTES] = bytes
            .try_into()
            .map_err(|_| KeyRegistryError::RecordLength)?;
        Ok(Self::new(public_key))
    }

    fn validate(&self) -> Result<(), KeyRegistryError> {
        (SpendLock::for_mldsa65(&self.public_key) == self.lock)
            .then_some(())
            .ok_or(KeyRegistryError::KeyMismatch)
    }
}

/// Authenticated public-key records for compact ML-DSA witnesses.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyRegistry {
    map: StateMap,
}

impl KeyRegistry {
    pub fn empty() -> Self {
        Self {
            map: StateMap::new(KEY_REGISTRY_MAP_CONFIG),
        }
    }

    pub fn from_root(root: Hash384) -> Self {
        Self {
            map: StateMap::from_root(KEY_REGISTRY_MAP_CONFIG, root),
        }
    }

    pub const fn root(&self) -> Hash384 {
        self.map.root()
    }

    pub fn get<R: KeyRegistryNodeReader>(
        &self,
        reader: &R,
        lock: SpendLock,
    ) -> Result<Option<KeyRegistryRecord>, KeyRegistryError> {
        let key = map_key(lock);
        self.map
            .get(reader, key)?
            .map(|value| decode_record_for_lock(lock, key, &value))
            .transpose()
    }

    /// A one-record insert uses a fixed staging budget.
    pub fn insert<R: KeyRegistryNodeReader>(
        &self,
        reader: &R,
        record: KeyRegistryRecord,
    ) -> Result<KeyRegistryUpdate, KeyRegistryError> {
        let mut overlay = self.overlay(reader, KEY_REGISTRY_SINGLE_INSERT_LIMITS)?;
        overlay.insert(record)?;
        overlay.finish()
    }

    pub fn overlay<'a, R: KeyRegistryNodeReader>(
        &'a self,
        reader: &'a R,
        limits: KeyRegistryOverlayLimits,
    ) -> Result<KeyRegistryOverlay<'a, R>, KeyRegistryError> {
        Ok(KeyRegistryOverlay {
            inner: self.map.overlay_with_limits(reader, limits)?,
        })
    }

    pub fn apply(&self, update: &KeyRegistryUpdate) -> Result<Self, KeyRegistryError> {
        Ok(Self {
            map: self.map.apply(&update.inner)?,
        })
    }

    pub fn apply_to_memory_store(
        &self,
        store: &mut KeyRegistryMemoryNodeStore,
        update: &KeyRegistryUpdate,
    ) -> Result<Self, KeyRegistryError> {
        let next = self.apply(update)?;
        store.apply(&self.map, update.inner.clone())?;
        Ok(next)
    }

    pub fn validate_structure<R: KeyRegistryNodeReader>(
        &self,
        reader: &R,
        limits: ValidationLimits,
    ) -> Result<(), KeyRegistryError> {
        self.map.validate(reader, limits)?;
        Ok(())
    }

    pub(crate) fn collect_closure_nodes<S: StateNodeClosureSink + ?Sized>(
        &self,
        sink: &mut S,
    ) -> Result<(), KeyRegistryError> {
        sink.retain_state_map_nodes(&self.map)?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn visit_reachable_nodes<R, E, F>(
        &self,
        reader: &R,
        limits: WalkLimits,
        visit: F,
    ) -> Result<WalkStats, KeyRegistryWalkError<E>>
    where
        R: KeyRegistryNodeReader,
        F: FnMut(Hash384, Vec<u8>) -> Result<(), E>,
    {
        self.map
            .visit_reachable_nodes(reader, limits, visit)
            .map_err(|error| match error {
                WalkError::Map(error) => KeyRegistryWalkError::Registry(error.into()),
                WalkError::Visitor(error) => KeyRegistryWalkError::Visitor(error),
            })
    }

    /// Validates every leaf's fixed record and its derived Lock41 map key.
    /// What every leaf of this map must hold.
    pub(crate) fn check_leaf(key: Key, value: &MapValue) -> Result<(), KeyRegistryError> {
        decode_record_at_key(key, value).map(|_| ())
    }

    pub fn validate_records<R: KeyRegistryNodeReader>(
        &self,
        reader: &R,
        limits: ValidationLimits,
    ) -> Result<(), KeyRegistryError> {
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

    pub fn prove<R: KeyRegistryNodeReader>(
        &self,
        reader: &R,
        lock: SpendLock,
    ) -> Result<KeyRegistryProof, KeyRegistryError> {
        Ok(self.map.prove(reader, map_key(lock))?)
    }

    /// Encodes a proof with the fixed key-registry Patricia configuration.
    pub fn encode_proof(proof: &KeyRegistryProof) -> Vec<u8> {
        proof.encode()
    }

    /// Decodes a proof without accepting sender-provided limits.
    pub fn decode_proof(bytes: &[u8]) -> Result<KeyRegistryProof, KeyRegistryError> {
        Ok(KeyRegistryProof::decode(bytes, KEY_REGISTRY_MAP_CONFIG)?)
    }

    /// Verifies that `record_bytes` is the registered key for `lock` at this root.
    pub fn verify_membership(
        &self,
        lock: SpendLock,
        record_bytes: &[u8],
        proof: &KeyRegistryProof,
    ) -> Result<KeyRegistryRecord, KeyRegistryError> {
        let key = map_key(lock);
        let record = KeyRegistryRecord::from_bytes(record_bytes)?;
        if record.lock() != lock {
            return Err(KeyRegistryError::KeyMismatch);
        }
        let subtotal = self.map.verify(key, Some(record_bytes), proof)?;
        if subtotal != 0 {
            return Err(KeyRegistryError::RecordValue);
        }
        Ok(record)
    }

    /// Verifies that `lock` is absent from this root.
    pub fn verify_absence(
        &self,
        lock: SpendLock,
        proof: &KeyRegistryProof,
    ) -> Result<(), KeyRegistryError> {
        let subtotal = self.map.verify(map_key(lock), None, proof)?;
        if subtotal != 0 {
            return Err(KeyRegistryError::RecordValue);
        }
        Ok(())
    }

    /// Decodes and verifies one wire-format key-registry membership proof.
    pub fn verify_membership_bytes(
        &self,
        lock: SpendLock,
        record_bytes: &[u8],
        proof_bytes: &[u8],
    ) -> Result<KeyRegistryRecord, KeyRegistryError> {
        let proof = Self::decode_proof(proof_bytes)?;
        self.verify_membership(lock, record_bytes, &proof)
    }

    /// Decodes and verifies one wire-format key-registry absence proof.
    pub fn verify_absence_bytes(
        &self,
        lock: SpendLock,
        proof_bytes: &[u8],
    ) -> Result<(), KeyRegistryError> {
        let proof = Self::decode_proof(proof_bytes)?;
        self.verify_absence(lock, &proof)
    }
}

pub struct KeyRegistryOverlay<'a, R: KeyRegistryNodeReader> {
    inner: PatriciaOverlay<'a, R>,
}

impl<R: KeyRegistryNodeReader> KeyRegistryOverlay<'_, R> {
    pub const fn base_root(&self) -> Hash384 {
        self.inner.base_root()
    }

    pub const fn root(&self) -> Hash384 {
        self.inner.root()
    }

    pub fn get(&self, lock: SpendLock) -> Result<Option<KeyRegistryRecord>, KeyRegistryError> {
        let key = map_key(lock);
        self.inner
            .get(key)?
            .map(|value| decode_record_for_lock(lock, key, &value))
            .transpose()
    }

    /// Re-registering the same key is a no-op; a conflicting key is rejected.
    pub fn insert(&mut self, record: KeyRegistryRecord) -> Result<(), KeyRegistryError> {
        record.validate()?;
        let lock = record.lock();
        let key = map_key(lock);
        match self
            .inner
            .get(key)?
            .map(|value| decode_record_at_key(key, &value))
            .transpose()?
        {
            None => self.inner.insert(key, record_value(&record))?,
            Some(existing) if existing == record => {}
            Some(_) => return Err(KeyRegistryError::KeyConflict),
        }
        Ok(())
    }

    pub fn finish(self) -> Result<KeyRegistryUpdate, KeyRegistryError> {
        Ok(KeyRegistryUpdate {
            inner: self.inner.finish()?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyRegistryUpdate {
    inner: StateUpdate,
}

impl KeyRegistryUpdate {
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

#[derive(Debug, Error, Eq, PartialEq)]
pub enum KeyRegistryError {
    #[error("key registry record has an invalid length")]
    RecordLength,
    #[error("key registry leaf does not match its derived spend lock")]
    KeyMismatch,
    #[error("key registry record is not canonical")]
    RecordValue,
    #[error("a different public key is already registered for this spend lock")]
    KeyConflict,
    #[error(transparent)]
    StateMap(#[from] MapError),
}

#[cfg(test)]
#[derive(Debug)]
pub(crate) enum KeyRegistryWalkError<E> {
    Registry(KeyRegistryError),
    Visitor(E),
}

pub fn key_registry_map_key(lock: SpendLock) -> Hash384 {
    sha384_domain_hash(KEY_REGISTRY_KEY_DOMAIN, &[lock.as_bytes()])
}

fn map_key(lock: SpendLock) -> Key {
    *key_registry_map_key(lock).as_bytes()
}

fn record_value(record: &KeyRegistryRecord) -> MapValue {
    MapValue::new(record.encode().to_vec(), 0)
}

fn decode_record_for_lock(
    expected_lock: SpendLock,
    expected_key: Key,
    value: &MapValue,
) -> Result<KeyRegistryRecord, KeyRegistryError> {
    let record = decode_record_at_key(expected_key, value)?;
    if record.lock() != expected_lock {
        return Err(KeyRegistryError::KeyMismatch);
    }
    Ok(record)
}

fn decode_record_at_key(
    expected_key: Key,
    value: &MapValue,
) -> Result<KeyRegistryRecord, KeyRegistryError> {
    let record = KeyRegistryRecord::from_bytes(value.bytes())?;
    if map_key(record.lock()) != expected_key {
        return Err(KeyRegistryError::KeyMismatch);
    }
    if record.public_key().as_slice() != value.bytes() || value.subtotal() != 0 {
        return Err(KeyRegistryError::RecordValue);
    }
    Ok(record)
}

#[cfg(test)]
#[path = "tests/key_registry.rs"]
mod tests;
