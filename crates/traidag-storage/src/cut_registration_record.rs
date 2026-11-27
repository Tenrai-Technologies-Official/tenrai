use tenrai_primitives::Hash384;
use tenrai_traidag::{
    CutCommitment, DecodedFinalizedHeadRecord, QUEUE_ENTRY_BYTES, QueueEntry, QueueError,
    RegisteredWork, RegistrationBatch, RegistrationBatchError, RegistrationBatchLimits,
};
use thiserror::Error;

pub const CUT_REGISTRATION_RECORD_VERSION: u16 = 1;
pub const CUT_REGISTRATION_RECORD_ENTRY_BYTES: usize = QUEUE_ENTRY_BYTES;
pub const CUT_REGISTRATION_RECORD_PREFIX_BYTES: usize = 158;
pub const MAX_CUT_REGISTRATION_ENTRIES: u32 = 1_024;

/// The work one cut registered, stored whole in committed order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CutRegistrationRecord {
    finalized_height: u64,
    finalized_cut_id: Hash384,
    previous_cut_id: Hash384,
    registration_root: Hash384,
    entries: Vec<QueueEntry>,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum CutRegistrationRecordError {
    #[error("cut registration record has an unsupported version {0}")]
    UnsupportedVersion(u16),
    #[error("cut registration record has the wrong length")]
    WrongLength,
    #[error("registration entry limit is outside the supported range")]
    InvalidEntryLimit,
    #[error("registration entry count cannot be represented")]
    EntryCountOverflow,
    #[error("registration entry count {count} exceeds configured limit {maximum}")]
    EntryLimit { count: u32, maximum: u32 },
    #[error("cut registration record does not match the finalized cut")]
    FinalizedCutMismatch,
    #[error("registration entries do not rebuild the committed registration root")]
    RegistrationRootMismatch,
    #[error(transparent)]
    Queue(#[from] QueueError),
    #[error(transparent)]
    Batch(#[from] RegistrationBatchError),
}

impl CutRegistrationRecord {
    pub fn from_finalized_cut(
        finalized: DecodedFinalizedHeadRecord,
        cut: CutCommitment,
        registrations: Vec<RegisteredWork>,
        limits: RegistrationBatchLimits,
        maximum_entries: u32,
    ) -> Result<Self, CutRegistrationRecordError> {
        validate_entry_limit(maximum_entries)?;
        require_count(registrations.len(), maximum_entries)?;
        // Write path only; `decode` never sorts.
        let batch =
            RegistrationBatch::build(cut.height(), cut.previous_cut_id(), registrations, limits)?;
        batch.verify_root(cut.registration_root())?;
        let record = Self {
            finalized_height: finalized.height(),
            finalized_cut_id: finalized.cut_id(),
            previous_cut_id: cut.previous_cut_id(),
            registration_root: cut.registration_root(),
            entries: entries_of(&batch),
        };
        record.require_finalized_cut(finalized, cut)?;
        Ok(record)
    }

    pub fn decode(
        bytes: &[u8],
        limits: RegistrationBatchLimits,
        maximum_entries: u32,
    ) -> Result<Self, CutRegistrationRecordError> {
        validate_entry_limit(maximum_entries)?;
        if bytes.len() < CUT_REGISTRATION_RECORD_PREFIX_BYTES {
            return Err(CutRegistrationRecordError::WrongLength);
        }
        let version = u16::from_be_bytes(bytes[0..2].try_into().expect("fixed record field"));
        if version != CUT_REGISTRATION_RECORD_VERSION {
            return Err(CutRegistrationRecordError::UnsupportedVersion(version));
        }
        let finalized_height =
            u64::from_be_bytes(bytes[2..10].try_into().expect("fixed record field"));
        let finalized_cut_id = Hash384(bytes[10..58].try_into().expect("fixed record field"));
        let previous_cut_id = Hash384(bytes[58..106].try_into().expect("fixed record field"));
        let registration_root = Hash384(bytes[106..154].try_into().expect("fixed record field"));
        let count = u32::from_be_bytes(bytes[154..158].try_into().expect("fixed record field"));
        require_count_u32(count, maximum_entries)?;

        let count =
            usize::try_from(count).map_err(|_| CutRegistrationRecordError::EntryCountOverflow)?;
        let expected = CUT_REGISTRATION_RECORD_PREFIX_BYTES
            .checked_add(
                count
                    .checked_mul(CUT_REGISTRATION_RECORD_ENTRY_BYTES)
                    .ok_or(CutRegistrationRecordError::EntryCountOverflow)?,
            )
            .ok_or(CutRegistrationRecordError::EntryCountOverflow)?;
        if bytes.len() != expected {
            return Err(CutRegistrationRecordError::WrongLength);
        }

        let mut entries = Vec::with_capacity(count);
        for index in 0..count {
            let offset =
                CUT_REGISTRATION_RECORD_PREFIX_BYTES + index * CUT_REGISTRATION_RECORD_ENTRY_BYTES;
            entries.push(QueueEntry::from_bytes(
                &bytes[offset..offset + CUT_REGISTRATION_RECORD_ENTRY_BYTES],
            )?);
        }

        // A non-canonical order is rejected, never repaired.
        let batch = RegistrationBatch::validate(
            finalized_height,
            previous_cut_id,
            entries.iter().map(|entry| entry.registered()).collect(),
            limits,
            registration_root,
        )?;
        Ok(Self {
            finalized_height,
            finalized_cut_id,
            previous_cut_id,
            registration_root,
            entries: entries_of(&batch),
        })
    }

    pub fn decode_for_finalized_cut(
        bytes: &[u8],
        finalized: DecodedFinalizedHeadRecord,
        cut: CutCommitment,
        limits: RegistrationBatchLimits,
        maximum_entries: u32,
    ) -> Result<Self, CutRegistrationRecordError> {
        let record = Self::decode(bytes, limits, maximum_entries)?;
        record.require_finalized_cut(finalized, cut)?;
        Ok(record)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(self.encoded_len());
        bytes.extend_from_slice(&CUT_REGISTRATION_RECORD_VERSION.to_be_bytes());
        bytes.extend_from_slice(&self.finalized_height.to_be_bytes());
        bytes.extend_from_slice(self.finalized_cut_id.as_bytes());
        bytes.extend_from_slice(self.previous_cut_id.as_bytes());
        bytes.extend_from_slice(self.registration_root.as_bytes());
        bytes.extend_from_slice(
            &u32::try_from(self.entries.len())
                .expect("validated registration entry count")
                .to_be_bytes(),
        );
        for entry in &self.entries {
            bytes.extend_from_slice(&entry.encode());
        }
        bytes
    }

    pub fn encoded_len(&self) -> usize {
        CUT_REGISTRATION_RECORD_PREFIX_BYTES
            + self.entries.len() * CUT_REGISTRATION_RECORD_ENTRY_BYTES
    }

    pub const fn finalized_height(&self) -> u64 {
        self.finalized_height
    }

    pub const fn finalized_cut_id(&self) -> Hash384 {
        self.finalized_cut_id
    }

    pub const fn previous_cut_id(&self) -> Hash384 {
        self.previous_cut_id
    }

    pub const fn registration_root(&self) -> Hash384 {
        self.registration_root
    }

    pub fn entries(&self) -> &[QueueEntry] {
        &self.entries
    }

    /// The identifiers and heights an announcement needs, in committed order.
    pub fn registrations(&self) -> Vec<(Hash384, u64)> {
        self.entries
            .iter()
            .map(|entry| {
                (
                    entry.registered().block_id(),
                    entry.registered().registration_height(),
                )
            })
            .collect()
    }

    /// Verifies this record against the finalized cut the store retained.
    pub fn require_finalized_cut(
        &self,
        finalized: DecodedFinalizedHeadRecord,
        cut: CutCommitment,
    ) -> Result<(), CutRegistrationRecordError> {
        if self.finalized_height != finalized.height()
            || self.finalized_cut_id != finalized.cut_id()
            || finalized.height() != cut.height()
            || self.previous_cut_id != cut.previous_cut_id()
        {
            return Err(CutRegistrationRecordError::FinalizedCutMismatch);
        }
        if self.registration_root != cut.registration_root() {
            return Err(CutRegistrationRecordError::RegistrationRootMismatch);
        }
        Ok(())
    }
}

fn entries_of(batch: &RegistrationBatch) -> Vec<QueueEntry> {
    batch
        .registrations()
        .iter()
        .map(|registered| QueueEntry::new(*registered, registered.registration_height()))
        .collect()
}

fn validate_entry_limit(maximum_entries: u32) -> Result<(), CutRegistrationRecordError> {
    if maximum_entries == 0 || maximum_entries > MAX_CUT_REGISTRATION_ENTRIES {
        return Err(CutRegistrationRecordError::InvalidEntryLimit);
    }
    Ok(())
}

fn require_count(count: usize, maximum: u32) -> Result<(), CutRegistrationRecordError> {
    let count = u32::try_from(count).map_err(|_| CutRegistrationRecordError::EntryCountOverflow)?;
    require_count_u32(count, maximum)
}

fn require_count_u32(count: u32, maximum: u32) -> Result<(), CutRegistrationRecordError> {
    if count > maximum {
        return Err(CutRegistrationRecordError::EntryLimit { count, maximum });
    }
    Ok(())
}

#[cfg(test)]
#[path = "tests/cut_registration_record.rs"]
mod tests;
