use crate::{CanonicalDecodeError, Decoder, Encoder};
use tenrai_primitives::Hash384;
use thiserror::Error;

pub const SLASH_FORFEITURE_RECORD_VERSION: u16 = 2;
pub const SLASH_FORFEITURE_RECORD_BYTES: usize = 2 + 48 + 48 + 48 + 8 + 8 + 8 + 48 + 4 + 16;

/// Settlement-owned evidence needed after a validator leaves live PoS state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SlashForfeitureRecord {
    validator_id: Hash384,
    self_bond_position_id: Hash384,
    evidence_id: Hash384,
    evidence_height: u64,
    applied_height: u64,
    retire_height: u64,
    position_index_root: Hash384,
    position_count: u32,
    burned_principal_atoms: u128,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum SlashForfeitureRecordError {
    #[error("slash-forfeiture record has the wrong length")]
    WrongLength,
    #[error("slash-forfeiture record has an unsupported version")]
    UnsupportedVersion,
    #[error("slash-forfeiture validator identifier must not be zero")]
    ZeroValidatorId,
    #[error("slash-forfeiture self-bond position identifier must not be zero")]
    ZeroSelfBondPositionId,
    #[error("slash-forfeiture evidence identifier must not be zero")]
    ZeroEvidenceId,
    #[error("slash-forfeiture evidence height must not be zero")]
    ZeroEvidenceHeight,
    #[error("slash-forfeiture application height must not be zero")]
    ZeroAppliedHeight,
    #[error("slash-forfeiture retirement must follow its application")]
    RetirementOrder,
    #[error("slash-forfeiture position-index root must not be zero")]
    ZeroPositionIndexRoot,
    #[error("slash-forfeiture must retain at least one position reference")]
    ZeroPositionCount,
    #[error("slash-forfeiture burned principal must not be zero")]
    ZeroBurnedPrincipal,
    #[error(transparent)]
    Decode(#[from] CanonicalDecodeError),
}

impl SlashForfeitureRecord {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        validator_id: Hash384,
        self_bond_position_id: Hash384,
        evidence_id: Hash384,
        evidence_height: u64,
        applied_height: u64,
        retire_height: u64,
        position_index_root: Hash384,
        position_count: u32,
        burned_principal_atoms: u128,
    ) -> Result<Self, SlashForfeitureRecordError> {
        let record = Self {
            validator_id,
            self_bond_position_id,
            evidence_id,
            evidence_height,
            applied_height,
            retire_height,
            position_index_root,
            position_count,
            burned_principal_atoms,
        };
        record.validate()?;
        Ok(record)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SlashForfeitureRecordError> {
        let bytes: [u8; SLASH_FORFEITURE_RECORD_BYTES] = bytes
            .try_into()
            .map_err(|_| SlashForfeitureRecordError::WrongLength)?;
        let mut decoder = Decoder::new(&bytes);
        if decoder.u16()? != SLASH_FORFEITURE_RECORD_VERSION {
            return Err(SlashForfeitureRecordError::UnsupportedVersion);
        }
        let record = Self {
            validator_id: decoder.hash384()?,
            self_bond_position_id: decoder.hash384()?,
            evidence_id: decoder.hash384()?,
            evidence_height: decoder.u64()?,
            applied_height: decoder.u64()?,
            retire_height: decoder.u64()?,
            position_index_root: decoder.hash384()?,
            position_count: decoder.u32()?,
            burned_principal_atoms: decoder.u128()?,
        };
        decoder.ensure_finished()?;
        record.validate()?;
        Ok(record)
    }

    pub fn to_bytes(self) -> [u8; SLASH_FORFEITURE_RECORD_BYTES] {
        let mut encoder = Encoder::default();
        encoder.u16(SLASH_FORFEITURE_RECORD_VERSION);
        encoder.hash384(self.validator_id);
        encoder.hash384(self.self_bond_position_id);
        encoder.hash384(self.evidence_id);
        encoder.u64(self.evidence_height);
        encoder.u64(self.applied_height);
        encoder.u64(self.retire_height);
        encoder.hash384(self.position_index_root);
        encoder.u32(self.position_count);
        encoder.u128(self.burned_principal_atoms);
        encoder
            .finish()
            .try_into()
            .expect("fixed slash-forfeiture record length")
    }

    pub const fn validator_id(self) -> Hash384 {
        self.validator_id
    }

    pub const fn self_bond_position_id(self) -> Hash384 {
        self.self_bond_position_id
    }

    pub const fn evidence_id(self) -> Hash384 {
        self.evidence_id
    }

    pub const fn evidence_height(self) -> u64 {
        self.evidence_height
    }

    pub const fn applied_height(self) -> u64 {
        self.applied_height
    }

    pub const fn retire_height(self) -> u64 {
        self.retire_height
    }

    pub const fn position_index_root(self) -> Hash384 {
        self.position_index_root
    }

    pub const fn position_count(self) -> u32 {
        self.position_count
    }

    pub const fn burned_principal_atoms(self) -> u128 {
        self.burned_principal_atoms
    }

    pub fn validate(self) -> Result<(), SlashForfeitureRecordError> {
        if self.validator_id == Hash384::ZERO {
            return Err(SlashForfeitureRecordError::ZeroValidatorId);
        }
        if self.self_bond_position_id == Hash384::ZERO {
            return Err(SlashForfeitureRecordError::ZeroSelfBondPositionId);
        }
        if self.evidence_id == Hash384::ZERO {
            return Err(SlashForfeitureRecordError::ZeroEvidenceId);
        }
        if self.evidence_height == 0 {
            return Err(SlashForfeitureRecordError::ZeroEvidenceHeight);
        }
        if self.applied_height == 0 {
            return Err(SlashForfeitureRecordError::ZeroAppliedHeight);
        }
        if self.evidence_height > self.applied_height || self.retire_height <= self.applied_height {
            return Err(SlashForfeitureRecordError::RetirementOrder);
        }
        if self.position_index_root == Hash384::ZERO {
            return Err(SlashForfeitureRecordError::ZeroPositionIndexRoot);
        }
        if self.position_count == 0 {
            return Err(SlashForfeitureRecordError::ZeroPositionCount);
        }
        if self.burned_principal_atoms == 0 {
            return Err(SlashForfeitureRecordError::ZeroBurnedPrincipal);
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "tests/forfeiture.rs"]
mod tests;
