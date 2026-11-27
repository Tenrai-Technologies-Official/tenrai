//! The owner's authorization of one recipient registration.

use super::{
    Tsp2RecipientRecord, Tsp2RecipientRegistryBundleError, Tsp2RecipientRegistryError,
    tsp2_recipient_registry_map_key,
};
use tenrai_auth::{
    ML_DSA65_PUBLIC_KEY_BYTES, ML_DSA65_SIGNATURE_BYTES, ML_DSA65_SIGNING_RANDOMNESS_BYTES,
    MlDsa65KeygenSeed, MlDsa65PublicKey, MlDsa65Signature, SigningError,
};
use tenrai_primitives::{
    Hash384, MLDSA65_PUBLIC_KEY_BYTES, SPEND_LOCK_BYTES, SpendLock, sha384_domain_hash,
};
use tenrai_wire::Decoder;
use thiserror::Error;

/// Domain of the identifier a proposal names one signed registration by.
pub const TSP2_REGISTRATION_ID_DOMAIN: &[u8] = b"TRAI_TSP2_REGISTRATION_ID_V1";
/// Fixed format version of a recipient-registry authorization.
pub const TSP2_RECIPIENT_REGISTRY_AUTHORIZATION_VERSION: u16 = 1;
/// Domain of the canonical authorization statement hash.
pub const TSP2_RECIPIENT_REGISTRY_AUTHORIZATION_DOMAIN: &[u8] =
    b"TRAI_TSP2_RECIPIENT_REGISTRY_AUTH_V1";
/// Fixed operation context committed inside every publication statement.
pub const TSP2_RECIPIENT_REGISTRY_PUBLICATION_CONTEXT: &[u8] =
    b"TRAI/TSP2/RECIPIENT-REGISTRY/PUBLISH/1";
/// ML-DSA-65 context used only for recipient-registry authorization.
pub const TSP2_RECIPIENT_REGISTRY_AUTHORIZATION_CONTEXT: &[u8] = b"TRAI/TSP2/RECIPIENT-REGISTRY/1";
/// Fixed width of one encoded authorization.
pub const TSP2_RECIPIENT_REGISTRY_AUTHORIZATION_BYTES: usize = 2
    + 48
    + 48
    + SPEND_LOCK_BYTES
    + super::TSP2_RECIPIENT_RECORD_BYTES
    + ML_DSA65_PUBLIC_KEY_BYTES
    + ML_DSA65_SIGNATURE_BYTES;

const _: [(); MLDSA65_PUBLIC_KEY_BYTES] = [(); ML_DSA65_PUBLIC_KEY_BYTES];

/// An owner-authorized, immutable recipient-registry record.
///
/// The public key must derive `owner`; verification fails before accepting a
/// signature when it does not.  The signed statement commits every encoded
/// field and the independently derived map key and record digest.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Tsp2RecipientRegistryAuthorization {
    chain_id: Hash384,
    rules_hash: Hash384,
    owner: SpendLock,
    record: Tsp2RecipientRecord,
    public_key: [u8; ML_DSA65_PUBLIC_KEY_BYTES],
    signature: [u8; ML_DSA65_SIGNATURE_BYTES],
}

impl Tsp2RecipientRegistryAuthorization {
    /// Creates an authorization with the owner lock derived from `key`.
    pub fn sign(
        chain_id: Hash384,
        rules_hash: Hash384,
        record: Tsp2RecipientRecord,
        key: &MlDsa65KeygenSeed,
        signing_randomness: [u8; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    ) -> Result<Self, Tsp2RecipientRegistryAuthorizationError> {
        let public_key = key.public_key().to_bytes();
        let owner = SpendLock::for_mldsa65(&public_key);
        let statement = tsp2_recipient_registry_authorization_statement(
            chain_id,
            rules_hash,
            owner,
            &record,
            &public_key,
        )?;
        let signature = key.sign(
            statement.as_bytes(),
            TSP2_RECIPIENT_REGISTRY_AUTHORIZATION_CONTEXT,
            signing_randomness,
        )?;
        Ok(Self {
            chain_id,
            rules_hash,
            owner,
            record,
            public_key,
            signature: signature.to_bytes(),
        })
    }

    /// Decodes exactly one fixed-width authorization without activating it.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Tsp2RecipientRegistryAuthorizationError> {
        if bytes.len() != TSP2_RECIPIENT_REGISTRY_AUTHORIZATION_BYTES {
            return Err(Tsp2RecipientRegistryAuthorizationError::Encoding);
        }
        let mut decoder = Decoder::new(bytes);
        let version = decoder
            .u16()
            .map_err(|_| Tsp2RecipientRegistryAuthorizationError::Encoding)?;
        if version != TSP2_RECIPIENT_REGISTRY_AUTHORIZATION_VERSION {
            return Err(Tsp2RecipientRegistryAuthorizationError::UnsupportedVersion(
                version,
            ));
        }
        let chain_id = decoder
            .hash384()
            .map_err(|_| Tsp2RecipientRegistryAuthorizationError::Encoding)?;
        let rules_hash = decoder
            .hash384()
            .map_err(|_| Tsp2RecipientRegistryAuthorizationError::Encoding)?;
        let owner_bytes: [u8; SPEND_LOCK_BYTES] = decoder
            .fixed()
            .map_err(|_| Tsp2RecipientRegistryAuthorizationError::Encoding)?;
        let owner = SpendLock::from_bytes(owner_bytes)
            .map_err(|_| Tsp2RecipientRegistryAuthorizationError::Encoding)?;
        let record_bytes = decoder
            .bytes(super::TSP2_RECIPIENT_RECORD_BYTES)
            .map_err(|_| Tsp2RecipientRegistryAuthorizationError::Encoding)?;
        let record = Tsp2RecipientRecord::from_bytes(record_bytes)?;
        let public_key = decoder
            .fixed()
            .map_err(|_| Tsp2RecipientRegistryAuthorizationError::Encoding)?;
        let signature = decoder
            .fixed()
            .map_err(|_| Tsp2RecipientRegistryAuthorizationError::Encoding)?;
        decoder
            .ensure_finished()
            .map_err(|_| Tsp2RecipientRegistryAuthorizationError::Encoding)?;

        let authorization = Self {
            chain_id,
            rules_hash,
            owner,
            record,
            public_key,
            signature,
        };
        if authorization.encode().as_slice() != bytes {
            return Err(Tsp2RecipientRegistryAuthorizationError::Encoding);
        }
        let _ = authorization.statement()?;
        Ok(authorization)
    }

    /// Encodes the fixed, canonical authorization format.
    pub fn encode(&self) -> [u8; TSP2_RECIPIENT_REGISTRY_AUTHORIZATION_BYTES] {
        let mut bytes = [0; TSP2_RECIPIENT_REGISTRY_AUTHORIZATION_BYTES];
        let mut cursor = 0;
        bytes[cursor..cursor + 2]
            .copy_from_slice(&TSP2_RECIPIENT_REGISTRY_AUTHORIZATION_VERSION.to_be_bytes());
        cursor += 2;
        bytes[cursor..cursor + 48].copy_from_slice(self.chain_id.as_bytes());
        cursor += 48;
        bytes[cursor..cursor + 48].copy_from_slice(self.rules_hash.as_bytes());
        cursor += 48;
        bytes[cursor..cursor + SPEND_LOCK_BYTES].copy_from_slice(self.owner.as_bytes());
        cursor += SPEND_LOCK_BYTES;
        let record = self.record.encode();
        bytes[cursor..cursor + record.len()].copy_from_slice(&record);
        cursor += record.len();
        bytes[cursor..cursor + ML_DSA65_PUBLIC_KEY_BYTES].copy_from_slice(&self.public_key);
        cursor += ML_DSA65_PUBLIC_KEY_BYTES;
        bytes[cursor..].copy_from_slice(&self.signature);
        bytes
    }

    /// The identifier of these signed bytes.
    pub fn id(&self) -> Hash384 {
        sha384_domain_hash(TSP2_REGISTRATION_ID_DOMAIN, &[&self.encode()])
    }

    /// Verifies only the owner/key relation and domain-separated signature.
    ///
    /// This establishes cryptographic self-consistency of the encoded
    /// authorization, but does not select a network or scheduled ruleset. An
    /// active admission path must use [`Self::verify_for`] with its locally
    /// authenticated context.
    pub fn verify(&self) -> Result<(), Tsp2RecipientRegistryAuthorizationError> {
        let statement = self.statement()?;
        MlDsa65PublicKey::from_bytes(self.public_key)
            .verify(
                statement.as_bytes(),
                TSP2_RECIPIENT_REGISTRY_AUTHORIZATION_CONTEXT,
                &MlDsa65Signature::from_bytes(self.signature),
            )
            .map_err(|_| Tsp2RecipientRegistryAuthorizationError::Signature)
    }

    /// Verifies this authorization for one chain and scheduled ruleset.
    ///
    /// Context mismatches are rejected before signature work, so a valid authorization from another
    /// chain or ruleset cannot be mistaken for a locally admissible publication.
    pub fn verify_for(
        &self,
        expected_chain_id: Hash384,
        expected_rules_hash: Hash384,
    ) -> Result<(), Tsp2RecipientRegistryAuthorizationError> {
        if self.chain_id != expected_chain_id {
            return Err(Tsp2RecipientRegistryAuthorizationError::ChainIdMismatch);
        }
        if self.rules_hash != expected_rules_hash {
            return Err(Tsp2RecipientRegistryAuthorizationError::RulesHashMismatch);
        }
        self.verify()
    }

    pub const fn chain_id(&self) -> Hash384 {
        self.chain_id
    }

    pub const fn rules_hash(&self) -> Hash384 {
        self.rules_hash
    }

    pub const fn owner(&self) -> SpendLock {
        self.owner
    }

    pub const fn record(&self) -> &Tsp2RecipientRecord {
        &self.record
    }

    pub const fn public_key(&self) -> &[u8; ML_DSA65_PUBLIC_KEY_BYTES] {
        &self.public_key
    }

    pub const fn signature(&self) -> &[u8; ML_DSA65_SIGNATURE_BYTES] {
        &self.signature
    }

    fn statement(&self) -> Result<Hash384, Tsp2RecipientRegistryAuthorizationError> {
        tsp2_recipient_registry_authorization_statement(
            self.chain_id,
            self.rules_hash,
            self.owner,
            &self.record,
            &self.public_key,
        )
    }
}

/// Computes the statement signed for one recipient-registry record.
///
/// Every field is fixed-width and `sha384_domain_hash` length-frames the canonical sequence again,
/// so the authorization cannot be reused as a signature in another protocol context.
pub fn tsp2_recipient_registry_authorization_statement(
    chain_id: Hash384,
    rules_hash: Hash384,
    owner: SpendLock,
    record: &Tsp2RecipientRecord,
    public_key: &[u8; ML_DSA65_PUBLIC_KEY_BYTES],
) -> Result<Hash384, Tsp2RecipientRegistryAuthorizationError> {
    if chain_id == Hash384::ZERO {
        return Err(Tsp2RecipientRegistryAuthorizationError::ZeroChainId);
    }
    if rules_hash == Hash384::ZERO {
        return Err(Tsp2RecipientRegistryAuthorizationError::ZeroRulesHash);
    }
    let map_key = tsp2_recipient_registry_map_key(owner)?;
    if SpendLock::for_mldsa65(public_key) != owner {
        return Err(Tsp2RecipientRegistryAuthorizationError::OwnerKeyMismatch);
    }
    let record_bytes = record.encode();
    let record_digest = record.digest_for_owner(owner)?;
    Ok(sha384_domain_hash(
        TSP2_RECIPIENT_REGISTRY_AUTHORIZATION_DOMAIN,
        &[
            &TSP2_RECIPIENT_REGISTRY_AUTHORIZATION_VERSION.to_be_bytes(),
            chain_id.as_bytes(),
            rules_hash.as_bytes(),
            TSP2_RECIPIENT_REGISTRY_PUBLICATION_CONTEXT,
            owner.as_bytes(),
            public_key,
            map_key.as_bytes(),
            &record_bytes,
            record_digest.as_bytes(),
        ],
    ))
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum Tsp2RecipientRegistryAuthorizationError {
    #[error("TSP-2 recipient-registry authorization requires a nonzero chain ID")]
    ZeroChainId,
    #[error("TSP-2 recipient-registry authorization requires a nonzero rules hash")]
    ZeroRulesHash,
    #[error("TSP-2 recipient-registry authorization chain ID does not match the active chain")]
    ChainIdMismatch,
    #[error("TSP-2 recipient-registry authorization rules hash does not match the active rules")]
    RulesHashMismatch,
    #[error("TSP-2 recipient-registry authorization has an invalid encoding")]
    Encoding,
    #[error("unsupported TSP-2 recipient-registry authorization version {0}")]
    UnsupportedVersion(u16),
    #[error("TSP-2 recipient-registry authorization public key does not match its owner lock")]
    OwnerKeyMismatch,
    #[error("TSP-2 recipient-registry authorization signature verification failed")]
    Signature,
    #[error("TSP-2 recipient-registry authorization signing failed: {0}")]
    Signing(#[from] SigningError),
    #[error(transparent)]
    Registry(#[from] Tsp2RecipientRegistryError),
    #[error(transparent)]
    RegistryBundle(#[from] Tsp2RecipientRegistryBundleError),
}

#[cfg(test)]
mod tests;
