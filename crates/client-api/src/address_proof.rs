use serde::{Deserialize, Serialize};
use tenrai_auth::{
    ADDRESS_PROOF_CHALLENGE_BYTES, AddressProof, ML_DSA65_PUBLIC_KEY_BYTES,
    ML_DSA65_SIGNATURE_BYTES,
};
use tenrai_primitives::{Address, AddressParseError, NetworkAddress};
use thiserror::Error;

pub const ADDRESS_PROOF_REQUEST_TYPE: &str = "tenrai-address-proof-request";
pub const ADDRESS_PROOF_TYPE: &str = "tenrai-address-proof";
pub const ADDRESS_PROOF_VERSION: u8 = 1;
/// Expiry times stay below 2^53 so that JavaScript reads them exactly.
pub const MAX_ADDRESS_PROOF_EXPIRES_AT: u64 = (1 << 53) - 1;

/// A verifier asks the owner of `address` to sign `challenge` (32 bytes, hex) before `expires_at`
/// (Unix seconds).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressProofRequest {
    #[serde(rename = "type")]
    pub kind: String,
    pub version: u8,
    pub address: String,
    pub challenge: String,
    pub expires_at: u64,
}

/// The owner's answer: the request's fields plus the ML-DSA-65 public key and signature, both hex.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressProofDocument {
    #[serde(rename = "type")]
    pub kind: String,
    pub version: u8,
    pub address: String,
    pub challenge: String,
    pub expires_at: u64,
    pub public_key: String,
    pub signature: String,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AddressProofFormatError {
    #[error("this is not a {0}")]
    WrongType(&'static str),
    #[error("version {0} is not supported")]
    WrongVersion(u8),
    #[error("{0}")]
    Address(#[from] AddressParseError),
    #[error("the challenge must be {ADDRESS_PROOF_CHALLENGE_BYTES} bytes of lower-case hex")]
    Challenge,
    #[error("expires_at must be at most {MAX_ADDRESS_PROOF_EXPIRES_AT}")]
    ExpiresAt,
    #[error("the public key must be {ML_DSA65_PUBLIC_KEY_BYTES} bytes of lower-case hex")]
    PublicKey,
    #[error("the signature must be {ML_DSA65_SIGNATURE_BYTES} bytes of lower-case hex")]
    Signature,
}

impl AddressProofRequest {
    pub fn new(
        address: &Address,
        network: tenrai_primitives::AddressNetwork,
        challenge: [u8; ADDRESS_PROOF_CHALLENGE_BYTES],
        expires_at: u64,
    ) -> Self {
        Self {
            kind: ADDRESS_PROOF_REQUEST_TYPE.to_owned(),
            version: ADDRESS_PROOF_VERSION,
            address: address.to_text(network),
            challenge: hex::encode(challenge),
            expires_at,
        }
    }

    /// The address and challenge, once type and version are the ones this code speaks.
    pub fn parts(
        &self,
    ) -> Result<(NetworkAddress, [u8; ADDRESS_PROOF_CHALLENGE_BYTES]), AddressProofFormatError>
    {
        check(
            &self.kind,
            ADDRESS_PROOF_REQUEST_TYPE,
            self.version,
            self.expires_at,
        )?;
        Ok((
            Address::parse(&self.address)?,
            fixed(&self.challenge).ok_or(AddressProofFormatError::Challenge)?,
        ))
    }
}

impl AddressProofDocument {
    pub fn from_proof(proof: &AddressProof) -> Self {
        Self {
            kind: ADDRESS_PROOF_TYPE.to_owned(),
            version: ADDRESS_PROOF_VERSION,
            address: proof.address.to_text(proof.network),
            challenge: hex::encode(proof.challenge),
            expires_at: proof.expires_at,
            public_key: hex::encode(proof.public_key),
            signature: hex::encode(proof.signature),
        }
    }

    pub fn to_proof(&self) -> Result<AddressProof, AddressProofFormatError> {
        check(
            &self.kind,
            ADDRESS_PROOF_TYPE,
            self.version,
            self.expires_at,
        )?;
        let NetworkAddress { address, network } = Address::parse(&self.address)?;
        Ok(AddressProof {
            network,
            address,
            challenge: fixed(&self.challenge).ok_or(AddressProofFormatError::Challenge)?,
            expires_at: self.expires_at,
            public_key: fixed(&self.public_key).ok_or(AddressProofFormatError::PublicKey)?,
            signature: fixed(&self.signature).ok_or(AddressProofFormatError::Signature)?,
        })
    }

    /// Whether this proof answers `request`: the same address, challenge and expiry.
    pub fn answers(&self, request: &AddressProofRequest) -> bool {
        self.address == request.address
            && self.challenge == request.challenge
            && self.expires_at == request.expires_at
    }
}

fn check(
    kind: &str,
    expected: &'static str,
    version: u8,
    expires_at: u64,
) -> Result<(), AddressProofFormatError> {
    if kind != expected {
        return Err(AddressProofFormatError::WrongType(expected));
    }
    if version != ADDRESS_PROOF_VERSION {
        return Err(AddressProofFormatError::WrongVersion(version));
    }
    if expires_at > MAX_ADDRESS_PROOF_EXPIRES_AT {
        return Err(AddressProofFormatError::ExpiresAt);
    }
    Ok(())
}

fn fixed<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != N * 2 || text.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return None;
    }
    hex::decode(text).ok()?.try_into().ok()
}

#[cfg(test)]
#[path = "tests/address_proof.rs"]
mod tests;
