use tenrai_primitives::{Hash384, params::consensus::MAX_EXECUTION_BLOCK_CAP, sha384_domain_hash};
use tenrai_traidag::{CutCommitment, DecodedFinalizedHeadRecord, ExecutionError, ExecutionSet};
use thiserror::Error;

pub const CUT_EXECUTION_RECORD_VERSION: u16 = 1;
/// The version of a record whose cut also executed private transfers.
pub const CUT_EXECUTION_RECORD_PRIVATE_VERSION: u16 = 2;
pub const CUT_EXECUTION_RECORD_DOMAIN: &[u8] = b"TRAI_CUT_EXECUTION_RECORD_V1";
pub const CUT_EXECUTION_RECORD_WORK_ID_BYTES: usize = 48;
pub const CUT_EXECUTION_RECORD_PREFIX_BYTES: usize = 158;
pub const MAX_CUT_EXECUTION_WORK_IDS: u32 = MAX_EXECUTION_BLOCK_CAP;

/// Canonical execution set retained for one finalized cut.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CutExecutionRecord {
    finalized_height: u64,
    finalized_cut_id: Hash384,
    execution_id: Hash384,
    execution_root: Hash384,
    work_ids: Vec<Hash384>,
    /// The statement digests of the private batch, in execution order, after the work IDs.
    private_batch: Vec<Hash384>,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum CutExecutionRecordError {
    #[error("cut execution record has an unsupported version {0}")]
    UnsupportedVersion(u16),
    #[error("cut execution record has the wrong length")]
    WrongLength,
    #[error("execution work-ID limit is outside the supported range")]
    InvalidWorkIdLimit,
    #[error("execution work-ID count cannot be represented")]
    WorkIdCountOverflow,
    #[error("execution work-ID count {count} exceeds configured limit {maximum}")]
    WorkIdLimit { count: u32, maximum: u32 },
    #[error("execution work IDs are not lexicographically sorted")]
    NotSorted,
    #[error("execution work IDs contain a duplicate")]
    Duplicate,
    #[error("execution work-ID list does not match its execution root")]
    ExecutionRootMismatch,
    #[error("execution ID does not match the finalized cut commitment")]
    ExecutionIdMismatch,
    #[error("cut execution record does not match the finalized cut")]
    FinalizedCutMismatch,
}

impl CutExecutionRecord {
    pub fn from_finalized_cut(
        finalized: DecodedFinalizedHeadRecord,
        cut: CutCommitment,
        work_ids: Vec<Hash384>,
        maximum_work_ids: u32,
    ) -> Result<Self, CutExecutionRecordError> {
        Self::from_finalized_private_cut(finalized, cut, work_ids, Vec::new(), maximum_work_ids)
    }

    /// The record of a cut that executed the private batch `private_batch` as well.
    pub fn from_finalized_private_cut(
        finalized: DecodedFinalizedHeadRecord,
        cut: CutCommitment,
        work_ids: Vec<Hash384>,
        private_batch: Vec<Hash384>,
        maximum_work_ids: u32,
    ) -> Result<Self, CutExecutionRecordError> {
        let set = execution_set(&work_ids, maximum_work_ids)?;
        let record = Self {
            finalized_height: finalized.height(),
            finalized_cut_id: finalized.cut_id(),
            execution_id: cut.execution_id(),
            execution_root: set.root(),
            work_ids,
            private_batch,
        };
        record.require_finalized_cut(finalized, cut, maximum_work_ids)?;
        Ok(record)
    }

    pub fn decode(bytes: &[u8], maximum_work_ids: u32) -> Result<Self, CutExecutionRecordError> {
        validate_work_id_limit(maximum_work_ids)?;
        if bytes.len() < CUT_EXECUTION_RECORD_PREFIX_BYTES {
            return Err(CutExecutionRecordError::WrongLength);
        }

        let version = u16::from_be_bytes(
            bytes[0..2]
                .try_into()
                .expect("fixed cut execution record field"),
        );
        if version != CUT_EXECUTION_RECORD_VERSION
            && version != CUT_EXECUTION_RECORD_PRIVATE_VERSION
        {
            return Err(CutExecutionRecordError::UnsupportedVersion(version));
        }
        let finalized_height = u64::from_be_bytes(
            bytes[2..10]
                .try_into()
                .expect("fixed cut execution record field"),
        );
        let finalized_cut_id = Hash384(
            bytes[10..58]
                .try_into()
                .expect("fixed cut execution record field"),
        );
        let execution_id = Hash384(
            bytes[58..106]
                .try_into()
                .expect("fixed cut execution record field"),
        );
        let execution_root = Hash384(
            bytes[106..154]
                .try_into()
                .expect("fixed cut execution record field"),
        );
        let count = u32::from_be_bytes(
            bytes[154..158]
                .try_into()
                .expect("fixed cut execution record field"),
        );
        if count > maximum_work_ids {
            return Err(CutExecutionRecordError::WorkIdLimit {
                count,
                maximum: maximum_work_ids,
            });
        }
        let count =
            usize::try_from(count).map_err(|_| CutExecutionRecordError::WorkIdCountOverflow)?;
        let expected = CUT_EXECUTION_RECORD_PREFIX_BYTES
            .checked_add(
                count
                    .checked_mul(CUT_EXECUTION_RECORD_WORK_ID_BYTES)
                    .ok_or(CutExecutionRecordError::WorkIdCountOverflow)?,
            )
            .ok_or(CutExecutionRecordError::WorkIdCountOverflow)?;
        let (bytes, private_batch) = split_private_batch(bytes, expected, version)?;
        if bytes.len() != expected {
            return Err(CutExecutionRecordError::WrongLength);
        }

        let mut work_ids = Vec::with_capacity(count);
        for index in 0..count {
            let offset =
                CUT_EXECUTION_RECORD_PREFIX_BYTES + index * CUT_EXECUTION_RECORD_WORK_ID_BYTES;
            work_ids.push(Hash384(
                bytes[offset..offset + CUT_EXECUTION_RECORD_WORK_ID_BYTES]
                    .try_into()
                    .expect("bounded cut execution work ID"),
            ));
        }

        let set = execution_set(&work_ids, maximum_work_ids)?;
        if set.root() != execution_root {
            return Err(CutExecutionRecordError::ExecutionRootMismatch);
        }
        Ok(Self {
            finalized_height,
            finalized_cut_id,
            execution_id,
            execution_root,
            work_ids,
            private_batch,
        })
    }

    pub fn decode_for_finalized_cut(
        bytes: &[u8],
        finalized: DecodedFinalizedHeadRecord,
        cut: CutCommitment,
        maximum_work_ids: u32,
    ) -> Result<Self, CutExecutionRecordError> {
        let record = Self::decode(bytes, maximum_work_ids)?;
        record.require_finalized_cut(finalized, cut, maximum_work_ids)?;
        Ok(record)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(self.encoded_len());
        let version = if self.private_batch.is_empty() {
            CUT_EXECUTION_RECORD_VERSION
        } else {
            CUT_EXECUTION_RECORD_PRIVATE_VERSION
        };
        bytes.extend_from_slice(&version.to_be_bytes());
        bytes.extend_from_slice(&self.finalized_height.to_be_bytes());
        bytes.extend_from_slice(self.finalized_cut_id.as_bytes());
        bytes.extend_from_slice(self.execution_id.as_bytes());
        bytes.extend_from_slice(self.execution_root.as_bytes());
        bytes.extend_from_slice(
            &u32::try_from(self.work_ids.len())
                .expect("validated cut execution work-ID count")
                .to_be_bytes(),
        );
        for work_id in &self.work_ids {
            bytes.extend_from_slice(work_id.as_bytes());
        }
        if !self.private_batch.is_empty() {
            bytes.push(u8::try_from(self.private_batch.len()).expect("a private batch is small"));
            for digest in &self.private_batch {
                bytes.extend_from_slice(digest.as_bytes());
            }
        }
        bytes
    }

    pub fn commitment(&self) -> Hash384 {
        let encoded = self.encode();
        sha384_domain_hash(CUT_EXECUTION_RECORD_DOMAIN, &[&encoded])
    }

    /// Verifies this record against the finalized cut retained by the store.
    pub fn require_finalized_cut(
        &self,
        finalized: DecodedFinalizedHeadRecord,
        cut: CutCommitment,
        maximum_work_ids: u32,
    ) -> Result<(), CutExecutionRecordError> {
        if self.finalized_height != finalized.height()
            || self.finalized_cut_id != finalized.cut_id()
            || finalized.chain_id() != cut.chain_id()
            || finalized.protocol_version() != cut.protocol_version()
            || finalized.height() != cut.height()
            || finalized.cut_id() != cut.id()
            || finalized.state_root() != cut.post_state_root()
            || finalized.validator_set_id() != cut.validator_set_id()
            || finalized.params_hash() != cut.params_hash()
        {
            return Err(CutExecutionRecordError::FinalizedCutMismatch);
        }

        let set = execution_set(&self.work_ids, maximum_work_ids)?;
        if set.root() != self.execution_root {
            return Err(CutExecutionRecordError::ExecutionRootMismatch);
        }
        let execution_id = tenrai_traidag::tsp2::chain::private_execution_id(
            set.execution_id(
                cut.chain_id(),
                cut.protocol_version(),
                cut.height(),
                cut.previous_cut_id(),
            ),
            &self.private_batch,
        );
        if self.execution_id != cut.execution_id() || self.execution_id != execution_id {
            return Err(CutExecutionRecordError::ExecutionIdMismatch);
        }
        Ok(())
    }

    pub const fn finalized_height(&self) -> u64 {
        self.finalized_height
    }

    pub const fn finalized_cut_id(&self) -> Hash384 {
        self.finalized_cut_id
    }

    pub const fn execution_id(&self) -> Hash384 {
        self.execution_id
    }

    pub const fn execution_root(&self) -> Hash384 {
        self.execution_root
    }

    pub fn work_ids(&self) -> &[Hash384] {
        &self.work_ids
    }

    /// The statement digests of the private batch, in execution order.
    pub fn private_batch(&self) -> &[Hash384] {
        &self.private_batch
    }

    pub fn encoded_len(&self) -> usize {
        let private = if self.private_batch.is_empty() {
            0
        } else {
            1 + self.private_batch.len() * CUT_EXECUTION_RECORD_WORK_ID_BYTES
        };
        CUT_EXECUTION_RECORD_PREFIX_BYTES
            + self.work_ids.len() * CUT_EXECUTION_RECORD_WORK_ID_BYTES
            + private
    }
}

/// Splits the bytes of the record proper from the private batch behind them: one count byte and
/// the digests, present exactly in the private version.
fn split_private_batch(
    bytes: &[u8],
    work_end: usize,
    version: u16,
) -> Result<(&[u8], Vec<Hash384>), CutExecutionRecordError> {
    if version == CUT_EXECUTION_RECORD_VERSION {
        return Ok((bytes, Vec::new()));
    }
    let (record, rest) = bytes
        .split_at_checked(work_end)
        .ok_or(CutExecutionRecordError::WrongLength)?;
    let (count, digests) = rest
        .split_first()
        .ok_or(CutExecutionRecordError::WrongLength)?;
    if *count == 0 || digests.len() != usize::from(*count) * CUT_EXECUTION_RECORD_WORK_ID_BYTES {
        return Err(CutExecutionRecordError::WrongLength);
    }
    let (digests, _) = digests.as_chunks::<CUT_EXECUTION_RECORD_WORK_ID_BYTES>();
    let batch = digests.iter().copied().map(Hash384).collect();
    Ok((record, batch))
}

fn validate_work_id_limit(maximum_work_ids: u32) -> Result<(), CutExecutionRecordError> {
    if maximum_work_ids == 0 || maximum_work_ids > MAX_CUT_EXECUTION_WORK_IDS {
        return Err(CutExecutionRecordError::InvalidWorkIdLimit);
    }
    Ok(())
}

fn execution_set(
    work_ids: &[Hash384],
    maximum_work_ids: u32,
) -> Result<ExecutionSet, CutExecutionRecordError> {
    validate_work_id_limit(maximum_work_ids)?;
    let count =
        u32::try_from(work_ids.len()).map_err(|_| CutExecutionRecordError::WorkIdCountOverflow)?;
    if count > maximum_work_ids {
        return Err(CutExecutionRecordError::WorkIdLimit {
            count,
            maximum: maximum_work_ids,
        });
    }
    ExecutionSet::new(work_ids.to_vec()).map_err(|error| match error {
        ExecutionError::NotSorted => CutExecutionRecordError::NotSorted,
        ExecutionError::Duplicate => CutExecutionRecordError::Duplicate,
        ExecutionError::Arithmetic => CutExecutionRecordError::WorkIdCountOverflow,
    })
}

#[cfg(test)]
#[path = "tests/cut_execution_record.rs"]
mod tests;
