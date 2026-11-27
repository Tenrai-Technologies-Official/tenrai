use crate::{ApiVersion, CanonicalHex, FinalizedCut, Hash384Hex, Network, OutPointDto};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};
use std::fmt;
use thiserror::Error;

/// A proof response never contains more than eight UTXO memberships.
pub const MAX_UTXO_MEMBERSHIP_PROOFS: usize = 8;

/// The fixed wire width of a finalized state commitment.
pub const FINALIZED_STATE_COMMITMENT_BYTES: usize =
    tenrai_primitives::params::consensus::FINALIZED_STATE_COMMITMENT_BYTES;

/// The fixed wire width of one authenticated UTXO record.
pub const UTXO_MEMBERSHIP_RECORD_BYTES: usize = 118;

/// The consensus maximum for one encoded UTXO Patricia proof.
pub const MAX_UTXO_MEMBERSHIP_PROOF_BYTES: usize = 50_626;

pub type FinalizedStateCommitmentHex = CanonicalHex<FINALIZED_STATE_COMMITMENT_BYTES>;
pub type UtxoMembershipRecordHex = CanonicalHex<UTXO_MEMBERSHIP_RECORD_BYTES>;

/// Canonical hexadecimal bytes for a bounded UTXO Patricia proof.
#[derive(Clone, Eq, PartialEq)]
pub struct UtxoMembershipProofHex(Box<str>);

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum UtxoMembershipProofHexError {
    #[error("UTXO membership proof is empty")]
    Empty,
    #[error("UTXO membership proof exceeds its transport bound")]
    TooLarge,
    #[error("UTXO membership proof has an odd hexadecimal length")]
    OddLength,
    #[error("UTXO membership proof contains invalid hexadecimal characters")]
    InvalidHex,
    #[error("UTXO membership proof must use canonical lowercase hexadecimal")]
    NonCanonical,
}

impl UtxoMembershipProofHex {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, UtxoMembershipProofHexError> {
        if bytes.is_empty() {
            return Err(UtxoMembershipProofHexError::Empty);
        }
        if bytes.len() > MAX_UTXO_MEMBERSHIP_PROOF_BYTES {
            return Err(UtxoMembershipProofHexError::TooLarge);
        }
        Ok(Self(hex::encode(bytes).into_boxed_str()))
    }

    pub fn parse(value: &str) -> Result<Self, UtxoMembershipProofHexError> {
        if value.is_empty() {
            return Err(UtxoMembershipProofHexError::Empty);
        }
        if !value.len().is_multiple_of(2) {
            return Err(UtxoMembershipProofHexError::OddLength);
        }
        if value.len() / 2 > MAX_UTXO_MEMBERSHIP_PROOF_BYTES {
            return Err(UtxoMembershipProofHexError::TooLarge);
        }
        if !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(UtxoMembershipProofHexError::InvalidHex);
        }
        if value.bytes().any(|byte| byte.is_ascii_uppercase()) {
            return Err(UtxoMembershipProofHexError::NonCanonical);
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

impl fmt::Debug for UtxoMembershipProofHex {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("UtxoMembershipProofHex")
            .field("bytes", &(self.0.len() / 2))
            .finish()
    }
}

impl Serialize for UtxoMembershipProofHex {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for UtxoMembershipProofHex {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Self::parse(&String::deserialize(deserializer)?).map_err(D::Error::custom)
    }
}

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum FinalizedUtxoProofRequestError {
    #[error("UTXO proof request must include at least one outpoint")]
    Empty,
    #[error("UTXO proof request exceeds the item limit")]
    TooManyOutpoints,
    #[error("UTXO proof request outpoints are not strictly ordered")]
    OutpointsNotStrictlyOrdered,
}

/// A fixed finalized state and a small ordered set of live-output proofs.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FinalizedUtxoProofRequest {
    pub api_version: ApiVersion,
    pub anchor: FinalizedCut,
    pub outpoints: Vec<OutPointDto>,
}

impl FinalizedUtxoProofRequest {
    pub fn validate(&self) -> Result<(), FinalizedUtxoProofRequestError> {
        if self.outpoints.is_empty() {
            return Err(FinalizedUtxoProofRequestError::Empty);
        }
        if self.outpoints.len() > MAX_UTXO_MEMBERSHIP_PROOFS {
            return Err(FinalizedUtxoProofRequestError::TooManyOutpoints);
        }
        if self.outpoints.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(FinalizedUtxoProofRequestError::OutpointsNotStrictlyOrdered);
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FinalizedUtxoProofRequestDocument {
    api_version: ApiVersion,
    anchor: FinalizedCut,
    outpoints: Vec<OutPointDto>,
}

impl<'de> Deserialize<'de> for FinalizedUtxoProofRequest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let document = FinalizedUtxoProofRequestDocument::deserialize(deserializer)?;
        let request = Self {
            api_version: document.api_version,
            anchor: document.anchor,
            outpoints: document.outpoints,
        };
        request.validate().map_err(D::Error::custom)?;
        Ok(request)
    }
}

/// A positive membership proof for one live finalized output.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UtxoMembershipProof {
    pub outpoint: OutPointDto,
    pub record: UtxoMembershipRecordHex,
    pub proof: UtxoMembershipProofHex,
}

#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum FinalizedUtxoProofResponseError {
    #[error("invalid UTXO proof request: {0}")]
    Request(#[from] FinalizedUtxoProofRequestError),
    #[error("UTXO proof response must include at least one proof")]
    Empty,
    #[error("UTXO proof response exceeds the item limit")]
    TooManyProofs,
    #[error("UTXO proof response outpoints are not strictly ordered")]
    OutpointsNotStrictlyOrdered,
    #[error("UTXO proof response belongs to another finalized anchor")]
    AnchorChanged,
    #[error("UTXO proof response count does not match its request")]
    ProofCountMismatch,
    #[error("UTXO proof response does not match its requested outpoints")]
    OutpointMismatch,
}

/// Proof data for a caller-selected finalized cut; it covers individual live outputs only.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FinalizedUtxoProofResponse {
    pub api_version: ApiVersion,
    pub network: Network,
    pub chain_id: Hash384Hex,
    pub anchor: FinalizedCut,
    pub state_commitment: FinalizedStateCommitmentHex,
    pub proofs: Vec<UtxoMembershipProof>,
}

impl FinalizedUtxoProofResponse {
    pub fn validate(&self) -> Result<(), FinalizedUtxoProofResponseError> {
        if self.proofs.is_empty() {
            return Err(FinalizedUtxoProofResponseError::Empty);
        }
        if self.proofs.len() > MAX_UTXO_MEMBERSHIP_PROOFS {
            return Err(FinalizedUtxoProofResponseError::TooManyProofs);
        }
        if self
            .proofs
            .windows(2)
            .any(|pair| pair[0].outpoint >= pair[1].outpoint)
        {
            return Err(FinalizedUtxoProofResponseError::OutpointsNotStrictlyOrdered);
        }
        Ok(())
    }

    pub fn validate_for(
        &self,
        request: &FinalizedUtxoProofRequest,
    ) -> Result<(), FinalizedUtxoProofResponseError> {
        self.validate()?;
        request.validate()?;
        if self.anchor != request.anchor {
            return Err(FinalizedUtxoProofResponseError::AnchorChanged);
        }
        if self.proofs.len() != request.outpoints.len() {
            return Err(FinalizedUtxoProofResponseError::ProofCountMismatch);
        }
        if self
            .proofs
            .iter()
            .zip(&request.outpoints)
            .any(|(proof, outpoint)| proof.outpoint != *outpoint)
        {
            return Err(FinalizedUtxoProofResponseError::OutpointMismatch);
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FinalizedUtxoProofResponseDocument {
    api_version: ApiVersion,
    network: Network,
    chain_id: Hash384Hex,
    anchor: FinalizedCut,
    state_commitment: FinalizedStateCommitmentHex,
    proofs: Vec<UtxoMembershipProof>,
}

impl<'de> Deserialize<'de> for FinalizedUtxoProofResponse {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let document = FinalizedUtxoProofResponseDocument::deserialize(deserializer)?;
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
#[path = "tests/utxo_proof.rs"]
mod tests;
