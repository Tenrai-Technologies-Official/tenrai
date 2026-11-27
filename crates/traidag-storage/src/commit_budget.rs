use thiserror::Error;

/// Local accounting class for writes planned into one atomic RocksDB batch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommitClass {
    CriticalFinality,
    Historical,
    Index,
}

impl CommitClass {
    const fn is_ordinary(self) -> bool {
        matches!(self, Self::Historical | Self::Index)
    }
}

/// Exact serialized key/value footprint, excluding RocksDB's internal overhead.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CommitFootprint {
    records: u64,
    bytes: u64,
}

impl CommitFootprint {
    pub const fn new(records: u64, bytes: u64) -> Self {
        Self { records, bytes }
    }

    pub const fn records(self) -> u64 {
        self.records
    }

    pub const fn bytes(self) -> u64 {
        self.bytes
    }

    fn checked_add(self, other: Self) -> Option<Self> {
        Some(Self {
            records: self.records.checked_add(other.records)?,
            bytes: self.bytes.checked_add(other.bytes)?,
        })
    }

    fn checked_sub(self, other: Self) -> Option<Self> {
        Some(Self {
            records: self.records.checked_sub(other.records)?,
            bytes: self.bytes.checked_sub(other.bytes)?,
        })
    }
}

/// Limits for one validated install batch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CommitBudgetLimits {
    maximum: CommitFootprint,
    finality_reserve: CommitFootprint,
}

impl CommitBudgetLimits {
    pub fn new(
        maximum: CommitFootprint,
        finality_reserve: CommitFootprint,
    ) -> Result<Self, CommitBudgetLimitsError> {
        if maximum.records == 0 {
            return Err(CommitBudgetLimitsError::ZeroMaximumRecords);
        }
        if maximum.bytes == 0 {
            return Err(CommitBudgetLimitsError::ZeroMaximumBytes);
        }
        if finality_reserve.records == 0 || finality_reserve.bytes == 0 {
            return Err(CommitBudgetLimitsError::ZeroFinalityReserve);
        }
        if finality_reserve.records > maximum.records {
            return Err(CommitBudgetLimitsError::FinalityReserveRecordsExceeded);
        }
        if finality_reserve.bytes > maximum.bytes {
            return Err(CommitBudgetLimitsError::FinalityReserveBytesExceeded);
        }
        Ok(Self {
            maximum,
            finality_reserve,
        })
    }

    pub const fn maximum(self) -> CommitFootprint {
        self.maximum
    }

    pub const fn finality_reserve(self) -> CommitFootprint {
        self.finality_reserve
    }
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum CommitBudgetLimitsError {
    #[error("maximum batch record count must be non-zero")]
    ZeroMaximumRecords,
    #[error("maximum batch byte count must be non-zero")]
    ZeroMaximumBytes,
    #[error("finality reserve must retain records and bytes")]
    ZeroFinalityReserve,
    #[error("finality record reserve exceeds the batch maximum")]
    FinalityReserveRecordsExceeded,
    #[error("finality byte reserve exceeds the batch maximum")]
    FinalityReserveBytesExceeded,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum CommitBudgetError {
    #[error("batch footprint arithmetic overflowed")]
    ArithmeticOverflow,
    #[error("atomic batch record limit reached: {needed} of {limit}")]
    RecordLimit { needed: u64, limit: u64 },
    #[error("atomic batch byte limit reached: {needed} of {limit}")]
    ByteLimit { needed: u64, limit: u64 },
    #[error("ordinary work would consume the finality record reserve")]
    FinalityRecordReserve,
    #[error("ordinary work would consume the finality byte reserve")]
    FinalityByteReserve,
    #[error("platform length cannot be represented by the budget")]
    LengthOverflow,
}

/// Current usage. The finality portion is `total - ordinary`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CommitBudgetUsage {
    total: CommitFootprint,
    ordinary: CommitFootprint,
}

impl CommitBudgetUsage {
    pub const fn total(self) -> CommitFootprint {
        self.total
    }

    pub const fn ordinary(self) -> CommitFootprint {
        self.ordinary
    }

    pub fn finality(self) -> CommitFootprint {
        self.total
            .checked_sub(self.ordinary)
            .expect("ordinary usage is bounded by total usage")
    }
}

/// A preflight counter for a single atomic batch. It does not write to RocksDB.
pub struct CommitBudget {
    limits: CommitBudgetLimits,
    ordinary_ceiling: CommitFootprint,
    total: CommitFootprint,
    ordinary: CommitFootprint,
}

impl CommitBudget {
    pub fn new(limits: CommitBudgetLimits) -> Self {
        let ordinary_ceiling = limits
            .maximum
            .checked_sub(limits.finality_reserve)
            .expect("validated finality reserve fits the batch maximum");
        Self {
            limits,
            ordinary_ceiling,
            total: CommitFootprint::default(),
            ordinary: CommitFootprint::default(),
        }
    }

    pub const fn limits(&self) -> CommitBudgetLimits {
        self.limits
    }

    pub const fn usage(&self) -> CommitBudgetUsage {
        CommitBudgetUsage {
            total: self.total,
            ordinary: self.ordinary,
        }
    }

    /// Reserves one planned write before it is appended to the WriteBatch.
    pub fn reserve_record(
        &mut self,
        class: CommitClass,
        key_bytes: usize,
        value_bytes: usize,
    ) -> Result<(), CommitBudgetError> {
        let key_bytes = u64::try_from(key_bytes).map_err(|_| CommitBudgetError::LengthOverflow)?;
        let value_bytes =
            u64::try_from(value_bytes).map_err(|_| CommitBudgetError::LengthOverflow)?;
        let bytes = key_bytes
            .checked_add(value_bytes)
            .ok_or(CommitBudgetError::ArithmeticOverflow)?;
        self.reserve(class, CommitFootprint::new(1, bytes))
    }

    /// Reserves an already-measured group of planned writes atomically.
    pub fn reserve(
        &mut self,
        class: CommitClass,
        footprint: CommitFootprint,
    ) -> Result<(), CommitBudgetError> {
        let total = self
            .total
            .checked_add(footprint)
            .ok_or(CommitBudgetError::ArithmeticOverflow)?;
        if total.records > self.limits.maximum.records {
            return Err(CommitBudgetError::RecordLimit {
                needed: total.records,
                limit: self.limits.maximum.records,
            });
        }
        if total.bytes > self.limits.maximum.bytes {
            return Err(CommitBudgetError::ByteLimit {
                needed: total.bytes,
                limit: self.limits.maximum.bytes,
            });
        }

        let ordinary = if class.is_ordinary() {
            let ordinary = self
                .ordinary
                .checked_add(footprint)
                .ok_or(CommitBudgetError::ArithmeticOverflow)?;
            if ordinary.records > self.ordinary_ceiling.records {
                return Err(CommitBudgetError::FinalityRecordReserve);
            }
            if ordinary.bytes > self.ordinary_ceiling.bytes {
                return Err(CommitBudgetError::FinalityByteReserve);
            }
            ordinary
        } else {
            self.ordinary
        };

        self.total = total;
        self.ordinary = ordinary;
        Ok(())
    }
}

#[cfg(test)]
#[path = "tests/commit_budget.rs"]
mod tests;
