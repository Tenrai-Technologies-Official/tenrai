//! Local identities of a transfer. The intent identifier stays the same across a re-anchor or
//! re-proof; the transaction identifier is the statement digest and lives in the statement grammar.

#[cfg(test)]
use rand_core::OsRng;
use rand_core::{CryptoRng, RngCore};
use tenrai_primitives::{
    Hash384, params::consensus::MAX_TRANSACTION_VALIDITY_CUTS, sha384_domain_hash,
};
use thiserror::Error;

/// Fixed format version for a TSP-2 transfer intent identity.
pub(crate) const TSP2_TRANSFER_INTENT_VERSION: u16 = 1;
/// Domain for a TSP-2 transfer intent identity.
pub(crate) const TSP2_TRANSFER_INTENT_DOMAIN: &[u8] = b"TRAI_TSP2_V4_TRANSFER_INTENT_V1";
/// Fixed format version for one TSP-2 output note identity.
pub(crate) const TSP2_NOTE_ID_VERSION: u16 = 1;
/// Domain for a TSP-2 output note identity.
pub(crate) const TSP2_NOTE_ID_DOMAIN: &[u8] = b"TRAI_TSP2_V4_NOTE_ID_V1";
/// Domain for the immutable TSP-2 transfer-identity grammar descriptor.
pub(crate) const TSP2_TRANSFER_IDENTITY_DESCRIPTOR_DOMAIN: &[u8] =
    b"TRAI_TSP2_V4_TRANSFER_IDENTITY_DESCRIPTOR_V1";

/// Immutable grammar for local intent and note identities.
///
/// The output note ID is derived before the private opening, commitment, and capsule. That order
/// prevents the recipient capsule and commitment from creating an identity cycle.
pub(crate) const TSP2_TRANSFER_IDENTITY_DESCRIPTOR: &[u8] = b"TSP2-V4-TRANSFER-IDENTITY-DESCRIPTOR\x00\
descriptor_version:u16be=1\x00\
intent_version:u16be=1\x00\
intent_domain:TRAI_TSP2_V4_TRANSFER_INTENT_V1\x00\
intent_id:sha384(TRAI_TSP2_V4_TRANSFER_INTENT_V1,intent_version:u16be,statement_version:u16be,protocol_version:u16be,chain_id:hash384,rules_hash:hash384,v4_suite_binding_digest:hash384,valid_from_height:u64be,valid_until_height:u64be,public_fee_atoms:u128be,intent_nonce:bytes32,ordered_nullifier_0:hash384,ordered_nullifier_1:hash384)\x00\
note_id_version:u16be=1\x00\
note_id_domain:TRAI_TSP2_V4_NOTE_ID_V1\x00\
note_id:sha384(TRAI_TSP2_V4_NOTE_ID_V1,note_id_version:u16be,intent_id:hash384,output_index:u8)\x00\
output_index:exactly_0_or_1\x00\
transaction_id:exactly_the_complete_v4_public_statement_digest;not_serialized_or_rehashed_here\x00\
excludes:anchor+outputs+proof_bytes+capsules+arena_references+source_coordinates+leaf_indices+openings+records+keys+secrets\x00\
derivation_order:intent_id_then_note_id_then_private_opening_then_note_commitment_then_capsule_digest_then_public_statement_digest\x00\
activation:rules_with_private_transfers\x00";

/// Returns the stable fingerprint of the TSP-2 transfer-identity grammar.
pub(crate) fn tsp2_transfer_identity_descriptor_digest() -> Hash384 {
    sha384_domain_hash(
        TSP2_TRANSFER_IDENTITY_DESCRIPTOR_DOMAIN,
        &[TSP2_TRANSFER_IDENTITY_DESCRIPTOR],
    )
}

/// A nonzero public nonce that separates otherwise identical transfer intents.
///
/// Wallet construction should use [`Self::random`] or [`Self::from_rng`].
/// [`Self::from_bytes`] exists solely so a canonical statement decoder can
/// reconstruct and validate the public nonce it received.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[repr(transparent)]
pub(crate) struct Tsp2TransferIntentNonce([u8; 32]);

impl Tsp2TransferIntentNonce {
    /// Reconstructs a nonzero public nonce from canonical statement bytes.
    pub(crate) fn from_bytes(bytes: [u8; 32]) -> Result<Self, Tsp2TransferIdentityError> {
        if bytes == [0; 32] {
            return Err(Tsp2TransferIdentityError::ZeroIntentNonce);
        }
        Ok(Self(bytes))
    }

    /// Draws a fresh nonzero nonce from the operating-system CSPRNG.
    #[cfg(test)]
    pub(crate) fn random() -> Self {
        let mut rng = OsRng;
        Self::from_rng(&mut rng)
    }

    /// Draws a fresh nonzero nonce from a caller-provided CSPRNG.
    pub(crate) fn from_rng(rng: &mut (impl CryptoRng + RngCore)) -> Self {
        let mut bytes = [0; 32];
        loop {
            rng.fill_bytes(&mut bytes);
            if let Ok(nonce) = Self::from_bytes(bytes) {
                return nonce;
            }
        }
    }

    /// Returns the canonical public nonce bytes.
    pub(crate) const fn as_bytes(self) -> [u8; 32] {
        self.0
    }
}

/// A nonzero typed TSP-2 transfer-intent identifier.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[repr(transparent)]
pub(crate) struct Tsp2TransferIntentId(Hash384);

impl Tsp2TransferIntentId {
    /// An intent identifier derived elsewhere: the intent of an ENTER, whose notes take their IDs
    /// from it as a transfer's do.
    pub(crate) fn from_hash384(value: Hash384) -> Result<Self, Tsp2TransferIdentityError> {
        if value == Hash384::ZERO {
            return Err(Tsp2TransferIdentityError::ZeroIntentId);
        }
        Ok(Self(value))
    }

    /// Returns the canonical fixed-width intent identifier.
    pub(crate) const fn as_hash384(self) -> Hash384 {
        self.0
    }
}

/// A nonzero typed identity for one fixed TSP-2 output position.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[repr(transparent)]
pub(crate) struct Tsp2NoteId(Hash384);

impl Tsp2NoteId {
    fn from_hash384(value: Hash384) -> Result<Self, Tsp2TransferIdentityError> {
        if value == Hash384::ZERO {
            return Err(Tsp2TransferIdentityError::ZeroNoteId);
        }
        Ok(Self(value))
    }

    /// Returns the canonical fixed-width note identifier.
    pub(crate) const fn as_hash384(self) -> Hash384 {
        self.0
    }
}

/// The public fields from which a TSP-2 transfer intent is derived.
///
/// This structure has no anchor or output data. Consequently, a wallet may re-anchor a still-valid
/// transfer or rebuild its proof without changing its recipient note identities.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) struct Tsp2TransferIntent {
    statement_version: u16,
    protocol_version: u16,
    chain_id: Hash384,
    rules_hash: Hash384,
    suite_binding_digest: Hash384,
    valid_from_height: u64,
    valid_until_height: u64,
    public_fee_atoms: u128,
    nonce: Tsp2TransferIntentNonce,
    nullifiers: [Hash384; 2],
}

#[cfg_attr(
    test,
    expect(
        dead_code,
        reason = "the TSP-2 intent accessors are consumed by the future storage-bound execution path, not by every unit-test target"
    )
)]
impl Tsp2TransferIntent {
    /// Builds one structurally valid fixed-shape TSP-2 transfer intent.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        statement_version: u16,
        protocol_version: u16,
        chain_id: Hash384,
        rules_hash: Hash384,
        suite_binding_digest: Hash384,
        valid_from_height: u64,
        valid_until_height: u64,
        public_fee_atoms: u128,
        nonce: Tsp2TransferIntentNonce,
        nullifiers: [Hash384; 2],
    ) -> Result<Self, Tsp2TransferIdentityError> {
        let intent = Self {
            statement_version,
            protocol_version,
            chain_id,
            rules_hash,
            suite_binding_digest,
            valid_from_height,
            valid_until_height,
            public_fee_atoms,
            nonce,
            nullifiers,
        };
        intent.validate()?;
        Ok(intent)
    }

    /// Rechecks the fixed transfer-intent invariants before deriving an ID.
    pub(crate) fn validate(self) -> Result<(), Tsp2TransferIdentityError> {
        if self.statement_version == 0 {
            return Err(Tsp2TransferIdentityError::ZeroStatementVersion);
        }
        if self.protocol_version == 0 {
            return Err(Tsp2TransferIdentityError::ZeroProtocolVersion);
        }
        if self.chain_id == Hash384::ZERO {
            return Err(Tsp2TransferIdentityError::ZeroChainId);
        }
        if self.rules_hash == Hash384::ZERO {
            return Err(Tsp2TransferIdentityError::ZeroRulesHash);
        }
        if self.suite_binding_digest == Hash384::ZERO {
            return Err(Tsp2TransferIdentityError::ZeroSuiteBindingDigest);
        }
        if self.valid_until_height < self.valid_from_height {
            return Err(Tsp2TransferIdentityError::EmptyValidityInterval);
        }
        if self.valid_until_height - self.valid_from_height > MAX_TRANSACTION_VALIDITY_CUTS {
            return Err(Tsp2TransferIdentityError::ValidityWindowTooLong);
        }
        if self.public_fee_atoms == 0 {
            return Err(Tsp2TransferIdentityError::ZeroPublicFee);
        }
        if self.nullifiers[0] == Hash384::ZERO {
            return Err(Tsp2TransferIdentityError::ZeroFirstNullifier);
        }
        if self.nullifiers[1] == Hash384::ZERO {
            return Err(Tsp2TransferIdentityError::ZeroSecondNullifier);
        }
        if self.nullifiers[0] >= self.nullifiers[1] {
            return Err(Tsp2TransferIdentityError::NullifiersNotStrictlyAscending);
        }
        Ok(())
    }

    /// Derives the stable TSP-2 intent identity from the canonical fields.
    pub(crate) fn id(self) -> Result<Tsp2TransferIntentId, Tsp2TransferIdentityError> {
        tsp2_transfer_intent_id(self)
    }

    #[cfg(test)]
    pub(crate) const fn statement_version(self) -> u16 {
        self.statement_version
    }

    #[cfg(test)]
    pub(crate) const fn protocol_version(self) -> u16 {
        self.protocol_version
    }

    #[cfg(test)]
    pub(crate) const fn chain_id(self) -> Hash384 {
        self.chain_id
    }

    #[cfg(test)]
    pub(crate) const fn rules_hash(self) -> Hash384 {
        self.rules_hash
    }

    #[cfg(test)]
    pub(crate) const fn suite_binding_digest(self) -> Hash384 {
        self.suite_binding_digest
    }

    #[cfg(test)]
    pub(crate) const fn valid_from_height(self) -> u64 {
        self.valid_from_height
    }

    #[cfg(test)]
    pub(crate) const fn valid_until_height(self) -> u64 {
        self.valid_until_height
    }

    #[cfg(test)]
    pub(crate) const fn public_fee_atoms(self) -> u128 {
        self.public_fee_atoms
    }

    #[cfg(test)]
    pub(crate) const fn nonce(self) -> Tsp2TransferIntentNonce {
        self.nonce
    }

    #[cfg(test)]
    pub(crate) const fn nullifiers(self) -> [Hash384; 2] {
        self.nullifiers
    }
}

/// Derives the stable TSP-2 intent identity from its validated canonical fields.
pub(crate) fn tsp2_transfer_intent_id(
    intent: Tsp2TransferIntent,
) -> Result<Tsp2TransferIntentId, Tsp2TransferIdentityError> {
    intent.validate()?;
    Tsp2TransferIntentId::from_hash384(sha384_domain_hash(
        TSP2_TRANSFER_INTENT_DOMAIN,
        &[
            &TSP2_TRANSFER_INTENT_VERSION.to_be_bytes(),
            &intent.statement_version.to_be_bytes(),
            &intent.protocol_version.to_be_bytes(),
            intent.chain_id.as_bytes(),
            intent.rules_hash.as_bytes(),
            intent.suite_binding_digest.as_bytes(),
            &intent.valid_from_height.to_be_bytes(),
            &intent.valid_until_height.to_be_bytes(),
            &intent.public_fee_atoms.to_be_bytes(),
            &intent.nonce.as_bytes(),
            intent.nullifiers[0].as_bytes(),
            intent.nullifiers[1].as_bytes(),
        ],
    ))
}

/// Derives one output note ID from a TSP-2 intent and its fixed public position.
///
/// Only positions zero and one exist in the TSP-2 two-output transfer shape.
pub(crate) fn tsp2_note_id(
    intent_id: Tsp2TransferIntentId,
    output_index: u8,
) -> Result<Tsp2NoteId, Tsp2TransferIdentityError> {
    if output_index > 1 {
        return Err(Tsp2TransferIdentityError::InvalidOutputIndex(output_index));
    }
    Tsp2NoteId::from_hash384(sha384_domain_hash(
        TSP2_NOTE_ID_DOMAIN,
        &[
            &TSP2_NOTE_ID_VERSION.to_be_bytes(),
            intent_id.as_hash384().as_bytes(),
            &[output_index],
        ],
    ))
}

/// Failures while deriving local transfer identities.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum Tsp2TransferIdentityError {
    #[error("TSP-2 transfer identity requires a nonzero statement version")]
    ZeroStatementVersion,
    #[error("TSP-2 transfer identity requires a nonzero protocol version")]
    ZeroProtocolVersion,
    #[error("TSP-2 transfer identity requires a nonzero chain ID")]
    ZeroChainId,
    #[error("TSP-2 transfer identity requires a nonzero rules hash")]
    ZeroRulesHash,
    #[error("TSP-2 transfer identity requires a nonzero suite-binding digest")]
    ZeroSuiteBindingDigest,
    #[error("TSP-2 transfer identity requires a nonzero intent nonce")]
    ZeroIntentNonce,
    #[error("TSP-2 transfer identity has an empty validity interval")]
    EmptyValidityInterval,
    #[error("TSP-2 transfer identity validity interval is too long")]
    ValidityWindowTooLong,
    #[error("TSP-2 transfer identity requires a nonzero public fee")]
    ZeroPublicFee,
    #[error("TSP-2 transfer identity requires a nonzero first nullifier")]
    ZeroFirstNullifier,
    #[error("TSP-2 transfer identity requires a nonzero second nullifier")]
    ZeroSecondNullifier,
    #[error("TSP-2 transfer identity nullifiers must be strictly ascending")]
    NullifiersNotStrictlyAscending,
    #[error("TSP-2 transfer identity output index must be zero or one, got {0}")]
    InvalidOutputIndex(u8),
    #[error("the all-zero TSP-2 transfer intent ID is reserved")]
    ZeroIntentId,
    #[error("the all-zero TSP-2 note ID is reserved")]
    ZeroNoteId,
}

#[cfg(test)]
mod tests;
