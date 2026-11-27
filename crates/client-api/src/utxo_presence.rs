//! Bounded positive-or-negative UTXO facts at a caller-authenticated finalized cut.
use crate::{
    ApiVersion, FinalizedCut, FinalizedStateCommitmentHex, FinalizedUtxoProofRequest,
    FinalizedUtxoProofResponseError, Hash384Hex, MAX_UTXO_MEMBERSHIP_PROOFS, Network, OutPointDto,
    UtxoMembershipProofHex, UtxoMembershipRecordHex,
};
use serde::{Deserialize, Deserializer, Serialize, de::Error as _};

/// A null record is an explicit authenticated absence claim, never an omitted or unreadable row.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UtxoPresenceProof {
    pub outpoint: OutPointDto,
    #[serde(deserialize_with = "required_record")]
    pub record: Option<UtxoMembershipRecordHex>,
    pub proof: UtxoMembershipProofHex,
}
fn required_record<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<UtxoMembershipRecordHex>, D::Error> {
    Option::deserialize(deserializer)
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FinalizedUtxoPresenceResponse {
    pub api_version: ApiVersion,
    pub network: Network,
    pub chain_id: Hash384Hex,
    pub anchor: FinalizedCut,
    pub state_commitment: FinalizedStateCommitmentHex,
    pub proofs: Vec<UtxoPresenceProof>,
}
impl FinalizedUtxoPresenceResponse {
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
            .any(|(proof, point)| proof.outpoint != *point)
        {
            return Err(FinalizedUtxoProofResponseError::OutpointMismatch);
        }
        Ok(())
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    api_version: ApiVersion,
    network: Network,
    chain_id: Hash384Hex,
    anchor: FinalizedCut,
    state_commitment: FinalizedStateCommitmentHex,
    proofs: Vec<UtxoPresenceProof>,
}
impl<'de> Deserialize<'de> for FinalizedUtxoPresenceResponse {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let document = Document::deserialize(deserializer)?;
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
#[path = "tests/utxo_presence.rs"]
mod tests;
