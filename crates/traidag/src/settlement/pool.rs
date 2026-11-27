use crate::{CanonicalDecodeError, Decoder, Encoder};
use tenrai_primitives::Hash384;
use thiserror::Error;

pub const STAKE_POOL_RECORD_VERSION: u16 = 1;
pub const STAKE_POOL_RECORD_BYTES: usize = 2 + 8 + 48 + 8 + 16 + 16 + 16 + 4 + 4 + 1;

pub const MAX_STAKE_PAYOUT_RECORDS: u32 = 512;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StakePoolLifecycle {
    Open,
    Frozen,
}

impl StakePoolLifecycle {
    const fn as_byte(self) -> u8 {
        match self {
            Self::Open => 0,
            Self::Frozen => 1,
        }
    }

    const fn from_byte(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Open),
            1 => Some(Self::Frozen),
            _ => None,
        }
    }
}

/// One interval's stake income, bound to its finalized source state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StakeAccountingPool {
    interval: u64,
    source_state_root: Hash384,
    source_height: u64,
    accrued_atoms: u128,
    distributed_atoms: u128,
    total_weight: u128,
    cursor: u32,
    position_count: u32,
    lifecycle: StakePoolLifecycle,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum StakePoolError {
    #[error("stake pool record has the wrong length")]
    WrongLength,
    #[error("stake pool record has an unsupported version")]
    UnsupportedVersion,
    #[error("stake pool record has an unknown lifecycle")]
    UnknownLifecycle,
    #[error("stake pool source state root must not be zero")]
    ZeroSourceState,
    #[error("stake pool has distributed more than it accrued")]
    DistributedTooMuch,
    #[error("an open stake pool cannot have distributed anything")]
    OpenPoolDistribution,
    #[error("a frozen stake pool has positions without stake weight")]
    FrozenWithoutWeight,
    #[error("a frozen stake pool has stake weight without positions")]
    FrozenWithoutPositions,
    #[error("an empty stake pool cannot materialise a payout")]
    EmptyPoolPayment,
    #[error("a stake payout cursor exceeds the pool position count")]
    CursorOutOfRange,
    #[error("stake pool arithmetic overflowed")]
    Overflow,
    #[error(transparent)]
    Decode(#[from] CanonicalDecodeError),
}

impl StakeAccountingPool {
    pub fn open(
        interval: u64,
        source_state_root: Hash384,
        source_height: u64,
    ) -> Result<Self, StakePoolError> {
        let pool = Self {
            interval,
            source_state_root,
            source_height,
            accrued_atoms: 0,
            distributed_atoms: 0,
            total_weight: 0,
            cursor: 0,
            position_count: 0,
            lifecycle: StakePoolLifecycle::Open,
        };
        pool.validate()?;
        Ok(pool)
    }

    pub const fn interval(self) -> u64 {
        self.interval
    }

    pub const fn source_state_root(self) -> Hash384 {
        self.source_state_root
    }

    pub const fn source_height(self) -> u64 {
        self.source_height
    }

    pub const fn accrued_atoms(self) -> u128 {
        self.accrued_atoms
    }

    pub const fn distributed_atoms(self) -> u128 {
        self.distributed_atoms
    }

    pub const fn total_weight(self) -> u128 {
        self.total_weight
    }

    pub const fn cursor(self) -> u32 {
        self.cursor
    }

    pub const fn position_count(self) -> u32 {
        self.position_count
    }

    pub const fn is_open(self) -> bool {
        matches!(self.lifecycle, StakePoolLifecycle::Open)
    }

    pub const fn is_settled(self) -> bool {
        !self.is_open() && self.cursor == self.position_count
    }

    pub const fn outstanding_atoms(self) -> u128 {
        self.accrued_atoms - self.distributed_atoms
    }

    pub fn credit(self, atoms: u128) -> Result<Self, StakePoolError> {
        if !self.is_open() {
            return Err(StakePoolError::OpenPoolDistribution);
        }
        let next = Self {
            accrued_atoms: self
                .accrued_atoms
                .checked_add(atoms)
                .ok_or(StakePoolError::Overflow)?,
            ..self
        };
        next.validate()?;
        Ok(next)
    }

    pub fn freeze(self, total_weight: u128, position_count: u32) -> Result<Self, StakePoolError> {
        if !self.is_open() {
            return Err(StakePoolError::OpenPoolDistribution);
        }
        match (total_weight == 0, position_count == 0) {
            (true, true) | (false, false) => {}
            (true, false) => return Err(StakePoolError::FrozenWithoutWeight),
            (false, true) => return Err(StakePoolError::FrozenWithoutPositions),
        }
        let next = Self {
            lifecycle: StakePoolLifecycle::Frozen,
            total_weight,
            position_count,
            ..self
        };
        next.validate()?;
        Ok(next)
    }

    pub fn advance(self, paid_atoms: u128, positions: u32) -> Result<Self, StakePoolError> {
        if self.is_open() {
            return Err(StakePoolError::OpenPoolDistribution);
        }
        if self.position_count == 0 && paid_atoms != 0 {
            return Err(StakePoolError::EmptyPoolPayment);
        }
        let cursor = self
            .cursor
            .checked_add(positions)
            .ok_or(StakePoolError::Overflow)?;
        if cursor > self.position_count {
            return Err(StakePoolError::CursorOutOfRange);
        }
        let next = Self {
            distributed_atoms: self
                .distributed_atoms
                .checked_add(paid_atoms)
                .ok_or(StakePoolError::Overflow)?,
            cursor,
            ..self
        };
        next.validate()?;
        Ok(next)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, StakePoolError> {
        let bytes: [u8; STAKE_POOL_RECORD_BYTES] =
            bytes.try_into().map_err(|_| StakePoolError::WrongLength)?;
        let mut decoder = Decoder::new(&bytes);
        if decoder.u16()? != STAKE_POOL_RECORD_VERSION {
            return Err(StakePoolError::UnsupportedVersion);
        }
        let pool = Self {
            interval: decoder.u64()?,
            source_state_root: Hash384(decoder.fixed()?),
            source_height: decoder.u64()?,
            accrued_atoms: decoder.u128()?,
            distributed_atoms: decoder.u128()?,
            total_weight: decoder.u128()?,
            cursor: decoder.u32()?,
            position_count: decoder.u32()?,
            lifecycle: StakePoolLifecycle::from_byte(decoder.u8()?)
                .ok_or(StakePoolError::UnknownLifecycle)?,
        };
        pool.validate()?;
        Ok(pool)
    }

    pub fn to_bytes(self) -> [u8; STAKE_POOL_RECORD_BYTES] {
        let mut encoder = Encoder::default();
        encoder.u16(STAKE_POOL_RECORD_VERSION);
        encoder.u64(self.interval);
        encoder.bytes(self.source_state_root.as_bytes());
        encoder.u64(self.source_height);
        encoder.u128(self.accrued_atoms);
        encoder.u128(self.distributed_atoms);
        encoder.u128(self.total_weight);
        encoder.u32(self.cursor);
        encoder.u32(self.position_count);
        encoder.u8(self.lifecycle.as_byte());
        encoder
            .finish()
            .try_into()
            .expect("a fixed stake pool record length")
    }

    pub fn validate(&self) -> Result<(), StakePoolError> {
        if self.source_state_root == Hash384::ZERO {
            return Err(StakePoolError::ZeroSourceState);
        }
        if self.distributed_atoms > self.accrued_atoms {
            return Err(StakePoolError::DistributedTooMuch);
        }
        match self.lifecycle {
            StakePoolLifecycle::Open => {
                if self.distributed_atoms != 0
                    || self.cursor != 0
                    || self.total_weight != 0
                    || self.position_count != 0
                {
                    return Err(StakePoolError::OpenPoolDistribution);
                }
            }
            StakePoolLifecycle::Frozen => {
                match (self.total_weight == 0, self.position_count == 0) {
                    (true, true) | (false, false) => {}
                    (true, false) => return Err(StakePoolError::FrozenWithoutWeight),
                    (false, true) => return Err(StakePoolError::FrozenWithoutPositions),
                }
                if self.cursor > self.position_count {
                    return Err(StakePoolError::CursorOutOfRange);
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "tests/pool.rs"]
mod tests;
