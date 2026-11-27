//! The keyed registry of recipient records: one immutable record per owner, separate from the
//! transparent payment key registry.

use super::{Tsp2OwnerAuthorizationCommitment, Tsp2OwnerAuthorizationError};
use crate::patricia::{
    Key, MapError, MapValue, OverlayLimits, PatriciaConfig, PatriciaOverlay, StateMap, StateUpdate,
    ValidationLimits, WalkError, WalkLimits,
};
use tenrai_auth::{ML_KEM768_PUBLIC_KEY_BYTES, MlKem768PublicKey, MlKem768PublicKeyError};
use tenrai_primitives::{AuthProfile, Hash384, SpendLock, sha384_domain_hash};
use tenrai_wire::{CanonicalDecodeError, Decoder};
use thiserror::Error;

/// Domain for the recipient-key Patricia map.
pub const TSP2_RECIPIENT_REGISTRY_MAP_DOMAIN: &[u8] = b"TRAI_TSP2_RECIPIENT_MAP_V1";
/// Domain for the map key derived from a single-key owner lock.
pub const TSP2_RECIPIENT_REGISTRY_KEY_DOMAIN: &[u8] = b"TRAI_TSP2_RECIPIENT_KEY_V1";
/// Domain for a record digest bound to an owner and map key.
pub const TSP2_RECIPIENT_REGISTRY_RECORD_DIGEST_DOMAIN: &[u8] = b"TRAI_TSP2_RECIPIENT_RECORD_V1";
/// Local record format version.
pub const TSP2_RECIPIENT_RECORD_VERSION: u16 = 1;
/// Fixed byte width of a local recipient record.
pub const TSP2_RECIPIENT_RECORD_BYTES: usize = 2 + ML_KEM768_PUBLIC_KEY_BYTES + 48;
/// Fixed staging budget for a one-owner publication.
pub(crate) const TSP2_RECIPIENT_REGISTRY_SINGLE_INSERT_LIMITS: Tsp2RecipientRegistryOverlayLimits =
    Tsp2RecipientRegistryOverlayLimits {
        max_nodes: 1_024,
        max_changes: 1,
    };

/// The independent map configuration.
pub const TSP2_RECIPIENT_REGISTRY_MAP_CONFIG: PatriciaConfig = PatriciaConfig::new(
    TSP2_RECIPIENT_REGISTRY_MAP_DOMAIN,
    TSP2_RECIPIENT_RECORD_BYTES as u32,
);
/// Maximum encoded size of one bounded Patricia membership witness.
pub const MAX_TSP2_RECIPIENT_REGISTRY_PROOF_BYTES: usize =
    TSP2_RECIPIENT_REGISTRY_MAP_CONFIG.max_proof_bytes();

pub use crate::patricia::{
    MemoryNodeStore as Tsp2RecipientRegistryMemoryNodeStore,
    NodeReader as Tsp2RecipientRegistryNodeReader, Proof as Tsp2RecipientRegistryProof,
};

pub(crate) type Tsp2RecipientRegistryOverlayLimits = OverlayLimits;

/// One immutable recipient record.
///
/// `owner_auth_commitment` is a recipient-only ownership commitment.
/// It is not an ML-DSA publication signature and this type must never be
/// treated as publication authorization.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Tsp2RecipientRecord {
    ml_kem_public_key: MlKem768PublicKey,
    owner_auth_commitment: Tsp2OwnerAuthorizationCommitment,
}

impl Tsp2RecipientRecord {
    /// Validates the FIPS-203 key encoding and one nonzero opaque commitment.
    pub fn new(
        ml_kem_public_key: [u8; ML_KEM768_PUBLIC_KEY_BYTES],
        owner_auth_commitment: Tsp2OwnerAuthorizationCommitment,
    ) -> Result<Self, Tsp2RecipientRegistryError> {
        Ok(Self {
            ml_kem_public_key: MlKem768PublicKey::try_from_bytes(ml_kem_public_key)?,
            owner_auth_commitment,
        })
    }

    /// Decodes exactly one fixed-width local record.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Tsp2RecipientRegistryError> {
        if bytes.len() != TSP2_RECIPIENT_RECORD_BYTES {
            return Err(Tsp2RecipientRegistryError::RecordLength);
        }
        let mut decoder = Decoder::new(bytes);
        let version = decoder.u16()?;
        if version != TSP2_RECIPIENT_RECORD_VERSION {
            return Err(Tsp2RecipientRegistryError::UnsupportedRecordVersion(
                version,
            ));
        }
        let record = Self::new(
            decoder.fixed()?,
            Tsp2OwnerAuthorizationCommitment::from_hash384(decoder.hash384()?)?,
        )?;
        decoder.ensure_finished()?;
        if record.encode().as_slice() != bytes {
            return Err(Tsp2RecipientRegistryError::RecordValue);
        }
        Ok(record)
    }

    /// Canonically encoded ML-KEM-768 public key.
    pub const fn ml_kem_public_key(&self) -> &[u8; ML_KEM768_PUBLIC_KEY_BYTES] {
        self.ml_kem_public_key.as_bytes()
    }

    /// Commitment to the recipient-only authorization secret.
    pub const fn owner_auth_commitment(&self) -> Tsp2OwnerAuthorizationCommitment {
        self.owner_auth_commitment
    }

    /// Fixed-width local record encoding.
    pub fn encode(&self) -> [u8; TSP2_RECIPIENT_RECORD_BYTES] {
        let mut bytes = [0; TSP2_RECIPIENT_RECORD_BYTES];
        bytes[..2].copy_from_slice(&TSP2_RECIPIENT_RECORD_VERSION.to_be_bytes());
        let key_end = 2 + ML_KEM768_PUBLIC_KEY_BYTES;
        bytes[2..key_end].copy_from_slice(self.ml_kem_public_key());
        bytes[key_end..].copy_from_slice(self.owner_auth_commitment.as_hash384().as_bytes());
        bytes
    }

    /// Deterministic digest bound to the owner and map key.
    pub fn digest_for_owner(
        &self,
        owner: SpendLock,
    ) -> Result<Hash384, Tsp2RecipientRegistryError> {
        let map_key = tsp2_recipient_registry_map_key(owner)?;
        let record = self.encode();
        Ok(sha384_domain_hash(
            TSP2_RECIPIENT_REGISTRY_RECORD_DIGEST_DOMAIN,
            &[owner.as_bytes(), map_key.as_bytes(), &record],
        ))
    }
}

/// A Patricia wrapper for immutable owner-to-recipient records.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Tsp2RecipientRegistry {
    map: StateMap,
}

impl Tsp2RecipientRegistry {
    pub fn empty() -> Self {
        Self {
            map: StateMap::new(TSP2_RECIPIENT_REGISTRY_MAP_CONFIG),
        }
    }

    pub fn from_root(root: Hash384) -> Self {
        Self {
            map: StateMap::from_root(TSP2_RECIPIENT_REGISTRY_MAP_CONFIG, root),
        }
    }

    pub const fn root(&self) -> Hash384 {
        self.map.root()
    }

    pub fn get<R: Tsp2RecipientRegistryNodeReader>(
        &self,
        reader: &R,
        owner: SpendLock,
    ) -> Result<Option<Tsp2RecipientRecord>, Tsp2RecipientRegistryError> {
        let key = map_key(owner)?;
        self.map
            .get(reader, key)?
            .map(|value| decode_record_value(&value))
            .transpose()
    }

    /// Stages one immutable owner-to-record for an internal,
    /// already-authorized caller. Active code must derive owner and record
    /// from a verified authorization rather than accepting them independently.
    #[cfg(test)]
    pub(crate) fn insert<R: Tsp2RecipientRegistryNodeReader>(
        &self,
        reader: &R,
        owner: SpendLock,
        record: Tsp2RecipientRecord,
    ) -> Result<Tsp2RecipientRegistryUpdate, Tsp2RecipientRegistryError> {
        let mut overlay = self.overlay(reader, TSP2_RECIPIENT_REGISTRY_SINGLE_INSERT_LIMITS)?;
        overlay.insert(owner, record)?;
        overlay.finish()
    }

    pub(crate) fn overlay<'a, R: Tsp2RecipientRegistryNodeReader>(
        &'a self,
        reader: &'a R,
        limits: Tsp2RecipientRegistryOverlayLimits,
    ) -> Result<Tsp2RecipientRegistryOverlay<'a, R>, Tsp2RecipientRegistryError> {
        Ok(Tsp2RecipientRegistryOverlay {
            inner: self.map.overlay_with_limits(reader, limits)?,
        })
    }

    pub(crate) fn apply(
        &self,
        update: &Tsp2RecipientRegistryUpdate,
    ) -> Result<Self, Tsp2RecipientRegistryError> {
        Ok(Self {
            map: self.map.apply(&update.inner)?,
        })
    }

    #[cfg(test)]
    pub(crate) fn apply_to_memory_store(
        &self,
        store: &mut Tsp2RecipientRegistryMemoryNodeStore,
        update: &Tsp2RecipientRegistryUpdate,
    ) -> Result<Self, Tsp2RecipientRegistryError> {
        let next = self.apply(update)?;
        store.apply(&self.map, update.inner.clone())?;
        Ok(next)
    }

    pub fn validate_structure<R: Tsp2RecipientRegistryNodeReader>(
        &self,
        reader: &R,
        limits: ValidationLimits,
    ) -> Result<(), Tsp2RecipientRegistryError> {
        self.map.validate(reader, limits)?;
        Ok(())
    }

    /// What every leaf of this map must hold.
    pub(crate) fn check_leaf(value: &MapValue) -> Result<(), Tsp2RecipientRegistryError> {
        decode_record_value(value).map(|_| ())
    }

    /// Validates the bounded record stored in every reachable leaf.
    pub fn validate_records<R: Tsp2RecipientRegistryNodeReader>(
        &self,
        reader: &R,
        limits: ValidationLimits,
    ) -> Result<(), Tsp2RecipientRegistryError> {
        let result = self.map.visit_leaves(
            reader,
            WalkLimits::new(limits.max_nodes, limits.max_nodes),
            |_, value| decode_record_value(value).map(|_| ()),
        );
        match result {
            Ok(_) => Ok(()),
            Err(WalkError::Map(error)) => Err(error.into()),
            Err(WalkError::Visitor(error)) => Err(error),
        }
    }

    pub fn prove<R: Tsp2RecipientRegistryNodeReader>(
        &self,
        reader: &R,
        owner: SpendLock,
    ) -> Result<Tsp2RecipientRegistryProof, Tsp2RecipientRegistryError> {
        Ok(self.map.prove(reader, map_key(owner)?)?)
    }

    /// Encodes a witness with this registry's fixed Patricia configuration.
    pub fn encode_proof(proof: &Tsp2RecipientRegistryProof) -> Vec<u8> {
        proof.encode()
    }

    /// Decodes a witness without accepting sender-supplied bounds.
    pub fn decode_proof(
        bytes: &[u8],
    ) -> Result<Tsp2RecipientRegistryProof, Tsp2RecipientRegistryError> {
        Ok(Tsp2RecipientRegistryProof::decode(
            bytes,
            TSP2_RECIPIENT_REGISTRY_MAP_CONFIG,
        )?)
    }

    /// Verifies one owner-bound membership proof at this registry root.
    pub fn verify_membership(
        &self,
        owner: SpendLock,
        record_bytes: &[u8],
        proof: &Tsp2RecipientRegistryProof,
    ) -> Result<Tsp2RecipientRecord, Tsp2RecipientRegistryError> {
        let key = map_key(owner)?;
        let record = Tsp2RecipientRecord::from_bytes(record_bytes)?;
        if record.encode().as_slice() != record_bytes {
            return Err(Tsp2RecipientRegistryError::RecordValue);
        }
        let subtotal = self.map.verify(key, Some(record_bytes), proof)?;
        if subtotal != 0 {
            return Err(Tsp2RecipientRegistryError::RecordValue);
        }
        Ok(record)
    }

    /// Verifies that an owner has no record at this registry root.
    pub fn verify_absence(
        &self,
        owner: SpendLock,
        proof: &Tsp2RecipientRegistryProof,
    ) -> Result<(), Tsp2RecipientRegistryError> {
        let subtotal = self.map.verify(map_key(owner)?, None, proof)?;
        if subtotal != 0 {
            return Err(Tsp2RecipientRegistryError::RecordValue);
        }
        Ok(())
    }

    /// Decodes and verifies one local membership proof.
    pub fn verify_membership_bytes(
        &self,
        owner: SpendLock,
        record_bytes: &[u8],
        proof_bytes: &[u8],
    ) -> Result<Tsp2RecipientRecord, Tsp2RecipientRegistryError> {
        let proof = Self::decode_proof(proof_bytes)?;
        self.verify_membership(owner, record_bytes, &proof)
    }

    /// Decodes and verifies one local absence proof.
    pub fn verify_absence_bytes(
        &self,
        owner: SpendLock,
        proof_bytes: &[u8],
    ) -> Result<(), Tsp2RecipientRegistryError> {
        let proof = Self::decode_proof(proof_bytes)?;
        self.verify_absence(owner, &proof)
    }
}

/// One bounded overlay over the recipient registry.
pub(crate) struct Tsp2RecipientRegistryOverlay<'a, R: Tsp2RecipientRegistryNodeReader> {
    inner: PatriciaOverlay<'a, R>,
}

impl<R: Tsp2RecipientRegistryNodeReader> Tsp2RecipientRegistryOverlay<'_, R> {
    /// Rejects duplicate and overwrite attempts, including byte-identical ones.
    pub(crate) fn insert(
        &mut self,
        owner: SpendLock,
        record: Tsp2RecipientRecord,
    ) -> Result<(), Tsp2RecipientRegistryError> {
        let key = map_key(owner)?;
        if let Some(existing) = self.inner.get(key)? {
            decode_record_value(&existing)?;
            return Err(Tsp2RecipientRegistryError::OwnerAlreadyRegistered);
        }
        self.inner.insert(key, record_value(&record))?;
        Ok(())
    }

    pub(crate) fn finish(self) -> Result<Tsp2RecipientRegistryUpdate, Tsp2RecipientRegistryError> {
        Ok(Tsp2RecipientRegistryUpdate {
            inner: self.inner.finish()?,
        })
    }
}

/// One root-bound recipient-map update.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Tsp2RecipientRegistryUpdate {
    inner: StateUpdate,
}

impl Tsp2RecipientRegistryUpdate {
    #[cfg(test)]
    pub(crate) const fn base_root(&self) -> Hash384 {
        self.inner.base_root()
    }

    /// The content-addressed index nodes the install stores.
    pub(crate) fn storage_nodes(&self) -> impl Iterator<Item = (Hash384, &[u8])> {
        self.inner.nodes()
    }
}

/// Returns the domain-separated Patricia key for one permitted owner lock.
pub fn tsp2_recipient_registry_map_key(
    owner: SpendLock,
) -> Result<Hash384, Tsp2RecipientRegistryError> {
    validate_owner(owner)?;
    Ok(sha384_domain_hash(
        TSP2_RECIPIENT_REGISTRY_KEY_DOMAIN,
        &[owner.as_bytes()],
    ))
}

fn map_key(owner: SpendLock) -> Result<Key, Tsp2RecipientRegistryError> {
    Ok(*tsp2_recipient_registry_map_key(owner)?.as_bytes())
}

fn validate_owner(owner: SpendLock) -> Result<(), Tsp2RecipientRegistryError> {
    if owner.auth_profile() != AuthProfile::MlDsa65 {
        return Err(Tsp2RecipientRegistryError::OwnerMustUseSingleKeyLock);
    }
    if owner == SpendLock::BURN {
        return Err(Tsp2RecipientRegistryError::BurnOwner);
    }
    Ok(())
}

fn record_value(record: &Tsp2RecipientRecord) -> MapValue {
    MapValue::new(record.encode().to_vec(), 0)
}

fn decode_record_value(
    value: &MapValue,
) -> Result<Tsp2RecipientRecord, Tsp2RecipientRegistryError> {
    let record = Tsp2RecipientRecord::from_bytes(value.bytes())?;
    if record.encode().as_slice() != value.bytes() || value.subtotal() != 0 {
        return Err(Tsp2RecipientRegistryError::RecordValue);
    }
    Ok(record)
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum Tsp2RecipientRegistryError {
    #[error("TSP-2 recipient owners must use a single-key ML-DSA SpendLock")]
    OwnerMustUseSingleKeyLock,
    #[error("the burn lock cannot own a TSP-2 recipient record")]
    BurnOwner,
    #[error("TSP-2 recipient record has an invalid length")]
    RecordLength,
    #[error("unsupported TSP-2 recipient record version {0}")]
    UnsupportedRecordVersion(u16),
    #[error("TSP-2 recipient record value is not canonical")]
    RecordValue,
    #[error("TSP-2 recipient owner already has an immutable record")]
    OwnerAlreadyRegistered,
    #[error(transparent)]
    MlKem(#[from] MlKem768PublicKeyError),
    #[error(transparent)]
    OwnerAuthorization(#[from] Tsp2OwnerAuthorizationError),
    #[error(transparent)]
    Decode(#[from] CanonicalDecodeError),
    #[error(transparent)]
    StateMap(#[from] MapError),
}

#[cfg(test)]
mod tests;
