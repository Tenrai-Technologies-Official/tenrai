use crate::{
    ApiVersion, CanonicalHex, FinalizedCut, FinalizedStateCommitmentHex, Hash384Hex, Network,
    SpendLockCommitmentHex,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};
use std::fmt;
use thiserror::Error;

/// A proof response never contains more than one supported threshold descriptor's members.
pub const MAX_KEY_REGISTRY_PROOFS: usize = 5;

/// The fixed wire width of a key-registry record.
pub const KEY_REGISTRY_RECORD_BYTES: usize = tenrai_primitives::MLDSA65_PUBLIC_KEY_BYTES;

/// The consensus maximum for one encoded key-registry Patricia proof.
pub const MAX_KEY_REGISTRY_PROOF_BYTES: usize = 52_460;

pub type KeyRegistryRecordHex = CanonicalHex<KEY_REGISTRY_RECORD_BYTES>;

/// Canonical hexadecimal bytes for a bounded key-registry Patricia proof.
#[derive(Clone, Eq, PartialEq)]
pub struct KeyRegistryProofHex(Box<str>);

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum KeyRegistryProofHexError {
    #[error("key-registry proof is empty")]
    Empty,
    #[error("key-registry proof exceeds its transport bound")]
    TooLarge,
    #[error("key-registry proof has an odd hexadecimal length")]
    OddLength,
    #[error("key-registry proof contains invalid hexadecimal characters")]
    InvalidHex,
    #[error("key-registry proof must use canonical lowercase hexadecimal")]
    NonCanonical,
}

impl KeyRegistryProofHex {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, KeyRegistryProofHexError> {
        if bytes.is_empty() {
            return Err(KeyRegistryProofHexError::Empty);
        }
        if bytes.len() > MAX_KEY_REGISTRY_PROOF_BYTES {
            return Err(KeyRegistryProofHexError::TooLarge);
        }
        Ok(Self(hex::encode(bytes).into_boxed_str()))
    }

    pub fn parse(value: &str) -> Result<Self, KeyRegistryProofHexError> {
        if value.is_empty() {
            return Err(KeyRegistryProofHexError::Empty);
        }
        if !value.len().is_multiple_of(2) {
            return Err(KeyRegistryProofHexError::OddLength);
        }
        if value.len() / 2 > MAX_KEY_REGISTRY_PROOF_BYTES {
            return Err(KeyRegistryProofHexError::TooLarge);
        }
        if !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(KeyRegistryProofHexError::InvalidHex);
        }
        if value.bytes().any(|byte| byte.is_ascii_uppercase()) {
            return Err(KeyRegistryProofHexError::NonCanonical);
        }
        Ok(Self(value.into()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn decode(&self) -> Vec<u8> {
        hex::decode(self.as_str()).expect("validated proof hexadecimal")
    }
}

impl fmt::Debug for KeyRegistryProofHex {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KeyRegistryProofHex")
            .field("bytes", &(self.0.len() / 2))
            .finish()
    }
}

impl Serialize for KeyRegistryProofHex {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for KeyRegistryProofHex {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Self::parse(&String::deserialize(deserializer)?).map_err(D::Error::custom)
    }
}

/// The finalized state used when a node admits referenced keys.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdmissionAnchor {
    pub height: u64,
    pub cut_id: Hash384Hex,
    pub work_ref: Hash384Hex,
    pub state_root: Hash384Hex,
}

/// One direct address and its key availability at the admission anchor.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyReference {
    pub address: String,
    pub usable_at_admission_anchor: bool,
}

/// Referenced-key availability for a bounded address batch.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyReferenceBatch {
    pub api_version: ApiVersion,
    pub admission_anchor: AdmissionAnchor,
    pub registrations: Vec<KeyReference>,
}

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum FinalizedKeyRegistryProofRequestError {
    #[error("key-registry proof request must include at least one key lock")]
    Empty,
    #[error("key-registry proof request exceeds the item limit")]
    TooManyLocks,
    #[error("key-registry proof request locks are not strictly ordered")]
    LocksNotStrictlyOrdered,
}

/// A fixed finalized state and a small ordered set of key-registry proofs.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FinalizedKeyRegistryProofRequest {
    pub api_version: ApiVersion,
    pub anchor: FinalizedCut,
    pub lock_commitments: Vec<SpendLockCommitmentHex>,
}

impl FinalizedKeyRegistryProofRequest {
    pub fn validate(&self) -> Result<(), FinalizedKeyRegistryProofRequestError> {
        if self.lock_commitments.is_empty() {
            return Err(FinalizedKeyRegistryProofRequestError::Empty);
        }
        if self.lock_commitments.len() > MAX_KEY_REGISTRY_PROOFS {
            return Err(FinalizedKeyRegistryProofRequestError::TooManyLocks);
        }
        if self
            .lock_commitments
            .windows(2)
            .any(|pair| pair[0].as_bytes() >= pair[1].as_bytes())
        {
            return Err(FinalizedKeyRegistryProofRequestError::LocksNotStrictlyOrdered);
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FinalizedKeyRegistryProofRequestDocument {
    api_version: ApiVersion,
    anchor: FinalizedCut,
    lock_commitments: Vec<SpendLockCommitmentHex>,
}

impl<'de> Deserialize<'de> for FinalizedKeyRegistryProofRequest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let document = FinalizedKeyRegistryProofRequestDocument::deserialize(deserializer)?;
        let request = Self {
            api_version: document.api_version,
            anchor: document.anchor,
            lock_commitments: document.lock_commitments,
        };
        request.validate().map_err(D::Error::custom)?;
        Ok(request)
    }
}

/// One direct ML-DSA key's positive or negative registry proof.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyRegistryProofEntry {
    pub lock_commitment: SpendLockCommitmentHex,
    /// Present for a membership proof and absent for a non-membership proof.
    pub record: Option<KeyRegistryRecordHex>,
    pub proof: KeyRegistryProofHex,
}

#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum FinalizedKeyRegistryProofResponseError {
    #[error("invalid key-registry proof request: {0}")]
    Request(#[from] FinalizedKeyRegistryProofRequestError),
    #[error("key-registry proof response must include at least one proof")]
    Empty,
    #[error("key-registry proof response exceeds the item limit")]
    TooManyProofs,
    #[error("key-registry proof response locks are not strictly ordered")]
    LocksNotStrictlyOrdered,
    #[error("key-registry proof response belongs to another finalized anchor")]
    AnchorChanged,
    #[error("key-registry proof response count does not match its request")]
    ProofCountMismatch,
    #[error("key-registry proof response does not match its requested locks")]
    LockMismatch,
}

/// Proof data for a caller-selected finalized cut, including membership or absence for each key.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FinalizedKeyRegistryProofResponse {
    pub api_version: ApiVersion,
    pub network: Network,
    pub chain_id: Hash384Hex,
    pub anchor: FinalizedCut,
    pub state_commitment: FinalizedStateCommitmentHex,
    pub proofs: Vec<KeyRegistryProofEntry>,
}

impl FinalizedKeyRegistryProofResponse {
    pub fn validate(&self) -> Result<(), FinalizedKeyRegistryProofResponseError> {
        if self.proofs.is_empty() {
            return Err(FinalizedKeyRegistryProofResponseError::Empty);
        }
        if self.proofs.len() > MAX_KEY_REGISTRY_PROOFS {
            return Err(FinalizedKeyRegistryProofResponseError::TooManyProofs);
        }
        if self
            .proofs
            .windows(2)
            .any(|pair| pair[0].lock_commitment.as_bytes() >= pair[1].lock_commitment.as_bytes())
        {
            return Err(FinalizedKeyRegistryProofResponseError::LocksNotStrictlyOrdered);
        }
        Ok(())
    }

    pub fn validate_for(
        &self,
        request: &FinalizedKeyRegistryProofRequest,
    ) -> Result<(), FinalizedKeyRegistryProofResponseError> {
        self.validate()?;
        request.validate()?;
        if self.anchor != request.anchor {
            return Err(FinalizedKeyRegistryProofResponseError::AnchorChanged);
        }
        if self.proofs.len() != request.lock_commitments.len() {
            return Err(FinalizedKeyRegistryProofResponseError::ProofCountMismatch);
        }
        if self
            .proofs
            .iter()
            .zip(&request.lock_commitments)
            .any(|(proof, lock)| proof.lock_commitment.as_bytes() != lock.as_bytes())
        {
            return Err(FinalizedKeyRegistryProofResponseError::LockMismatch);
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FinalizedKeyRegistryProofResponseDocument {
    api_version: ApiVersion,
    network: Network,
    chain_id: Hash384Hex,
    anchor: FinalizedCut,
    state_commitment: FinalizedStateCommitmentHex,
    proofs: Vec<KeyRegistryProofEntry>,
}

impl<'de> Deserialize<'de> for FinalizedKeyRegistryProofResponse {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let document = FinalizedKeyRegistryProofResponseDocument::deserialize(deserializer)?;
        let response = Self {
            api_version: document.api_version,
            network: document.network,
            chain_id: document.chain_id,
            anchor: document.anchor,
            state_commitment: document.state_commitment,
            proofs: document.proofs,
        };
        response.validate().map_err(D::Error::custom)?;
        Ok(response)
    }
}

#[cfg(test)]
mod tests;
