use tenrai_auth::{ML_KEM768_PUBLIC_KEY_BYTES, MlKem768PublicKey, MlKem768PublicKeyError};
use tenrai_primitives::{AuthProfile, Hash384, SpendLock, sha384_domain_hash};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Domain for the recipient-only owner-authorization commitment.
pub const TSP2_OWNER_AUTHORIZATION_COMMITMENT_DOMAIN: &[u8] =
    b"TRAI_TSP2_OWNER_AUTHORIZATION_COMMITMENT_V1";
/// Encoding version for the commitment preimage.
pub const TSP2_OWNER_AUTHORIZATION_COMMITMENT_VERSION: u16 = 1;
/// Fixed size of one recipient-only authorization secret.
pub const TSP2_OWNER_AUTHORIZATION_SECRET_BYTES: usize = 32;

/// A recipient-selected secret used only to prove confidential-note ownership.
///
/// It must be generated or derived inside the recipient wallet and must never
/// be supplied by a sender, placed in a capsule, or reused as a KEM secret,
/// note randomizer, or transparent spending key.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Tsp2OwnerAuthorizationSecret([u8; TSP2_OWNER_AUTHORIZATION_SECRET_BYTES]);

impl Tsp2OwnerAuthorizationSecret {
    /// Wraps exactly one caller-held recipient authorization secret.
    ///
    /// This core primitive cannot assess its entropy or provenance. The
    /// active wallet path must derive it exclusively from recipient-controlled
    /// secret material and never accept it from the sender-facing API.
    pub fn from_bytes(
        bytes: [u8; TSP2_OWNER_AUTHORIZATION_SECRET_BYTES],
    ) -> Result<Self, Tsp2OwnerAuthorizationError> {
        if bytes == [0; TSP2_OWNER_AUTHORIZATION_SECRET_BYTES] {
            return Err(Tsp2OwnerAuthorizationError::ZeroSecret);
        }
        Ok(Self(bytes))
    }

    /// Returns the secret only for a local prover or wallet derivation path.
    pub const fn as_bytes(&self) -> &[u8; TSP2_OWNER_AUTHORIZATION_SECRET_BYTES] {
        &self.0
    }

    /// Commits this secret to one immutable recipient-registry identity.
    pub fn commitment(
        &self,
        owner: SpendLock,
        ml_kem_public_key: &[u8; ML_KEM768_PUBLIC_KEY_BYTES],
    ) -> Result<Tsp2OwnerAuthorizationCommitment, Tsp2OwnerAuthorizationError> {
        tsp2_owner_authorization_commitment(self, owner, ml_kem_public_key)
    }
}

/// A public commitment to a recipient-only authorization secret.
///
/// This is not an ML-DSA publication signature and cannot authorize a record
/// update by itself. The ZK relation proves knowledge of the secret
/// against this value without exposing the secret.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[repr(transparent)]
pub struct Tsp2OwnerAuthorizationCommitment(Hash384);

impl Tsp2OwnerAuthorizationCommitment {
    /// Rejects the all-zero value, which is never a valid registry commitment.
    pub fn from_hash384(value: Hash384) -> Result<Self, Tsp2OwnerAuthorizationError> {
        if value == Hash384::ZERO {
            return Err(Tsp2OwnerAuthorizationError::ZeroCommitment);
        }
        Ok(Self(value))
    }

    /// Returns the canonical registry-record representation.
    pub const fn as_hash384(self) -> Hash384 {
        self.0
    }
}

/// Computes the owner-authorization commitment.
///
/// The record digest is absent. A recipient-record digest already includes this commitment, so
/// adding it here would create a circular dependency. The active profile must bind this primitive,
/// record format, note opening, and proof constraints together through its suite descriptor before
/// it may affect consensus.
pub fn tsp2_owner_authorization_commitment(
    secret: &Tsp2OwnerAuthorizationSecret,
    owner: SpendLock,
    ml_kem_public_key: &[u8; ML_KEM768_PUBLIC_KEY_BYTES],
) -> Result<Tsp2OwnerAuthorizationCommitment, Tsp2OwnerAuthorizationError> {
    validate_owner(owner)?;
    MlKem768PublicKey::try_from_bytes(*ml_kem_public_key)?;

    Tsp2OwnerAuthorizationCommitment::from_hash384(sha384_domain_hash(
        TSP2_OWNER_AUTHORIZATION_COMMITMENT_DOMAIN,
        &[
            &TSP2_OWNER_AUTHORIZATION_COMMITMENT_VERSION.to_be_bytes(),
            secret.as_bytes(),
            owner.as_bytes(),
            ml_kem_public_key,
        ],
    ))
}

fn validate_owner(owner: SpendLock) -> Result<(), Tsp2OwnerAuthorizationError> {
    if owner.auth_profile() != AuthProfile::MlDsa65 {
        return Err(Tsp2OwnerAuthorizationError::OwnerMustUseSingleKeyLock);
    }
    if owner == SpendLock::BURN {
        return Err(Tsp2OwnerAuthorizationError::BurnOwner);
    }
    Ok(())
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum Tsp2OwnerAuthorizationError {
    #[error("the TSP-2 owner-authorization secret cannot be all zero")]
    ZeroSecret,
    #[error("the TSP-2 owner-authorization commitment cannot be zero")]
    ZeroCommitment,
    #[error("TSP-2 recipient owners must use a single-key ML-DSA SpendLock")]
    OwnerMustUseSingleKeyLock,
    #[error("the burn lock cannot own a TSP-2 recipient authorization secret")]
    BurnOwner,
    #[error(transparent)]
    MlKem(#[from] MlKem768PublicKeyError),
}

#[cfg(test)]
mod tests;
