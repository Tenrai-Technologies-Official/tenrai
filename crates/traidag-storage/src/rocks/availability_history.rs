use super::{CertifiedCutInstallError, TraiDagStore, schema};
use crate::{AvailableWorkRecord, RETAINED_HEADER_BYTES, RetainedWork};
use rocksdb::WriteBatch;
use std::collections::BTreeMap;
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    ExecutionRules, WORK_HEADER_BYTES, WorkBody, WorkBodyError, WorkHeader, WorkHeaderError,
};
use thiserror::Error;

/// The height in front of a retained header.
const RETAINED_PREFIX_BYTES: usize = RETAINED_HEADER_BYTES - WORK_HEADER_BYTES;

const AVAILABILITY_HISTORY_RECORD_VERSION: u16 = 1;
pub(super) const AVAILABILITY_HISTORY_RECORD_PREFIX_BYTES: usize = 2 + 4;
pub(super) const AVAILABILITY_HISTORY_RAW_WORK_PREFIX_BYTES: usize = WORK_HEADER_BYTES + 4;

/// Raw work retained while one or more replay cuts reference it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct AvailabilityHistoryRecord {
    references: u32,
    header: WorkHeader,
    body: WorkBody,
}

#[derive(Debug, Error)]
pub(super) enum AvailabilityHistoryRecordError {
    #[error("availability history record has an unsupported version {0}")]
    UnsupportedVersion(u16),
    #[error("availability history record has the wrong length")]
    WrongLength,
    #[error("availability history record body exceeds the active limit")]
    BodyLimit,
    #[error("availability history record body is not in canonical form")]
    NonCanonicalBody,
    #[error("availability history record has no references")]
    ZeroReferences,
    #[error("availability history record reference count overflowed")]
    ReferenceOverflow,
    #[error("availability history record does not match the admitted work")]
    WorkMismatch,
    #[error("availability history record does not match its storage key")]
    BlockIdMismatch,
    #[error("availability history record header belongs to another chain")]
    ChainMismatch,
    #[error(transparent)]
    Header(#[from] WorkHeaderError),
    #[error(transparent)]
    Body(#[from] WorkBodyError),
}

impl AvailabilityHistoryRecord {
    pub(super) fn new(work: &AvailableWorkRecord) -> Self {
        Self {
            references: 1,
            header: work.header().clone(),
            body: work.body().clone(),
        }
    }

    pub(super) fn decode_for_block(
        block_id: Hash384,
        bytes: &[u8],
        rules: ExecutionRules,
    ) -> Result<Self, AvailabilityHistoryRecordError> {
        let (references, raw_work) = Self::references_and_raw_work(bytes)?;
        if raw_work.len() < AVAILABILITY_HISTORY_RAW_WORK_PREFIX_BYTES {
            return Err(AvailabilityHistoryRecordError::WrongLength);
        }

        let header_end = WORK_HEADER_BYTES;
        let body_length_end = header_end + 4;
        let body_length = usize::try_from(u32::from_be_bytes(
            raw_work[header_end..body_length_end]
                .try_into()
                .expect("fixed record field"),
        ))
        .map_err(|_| AvailabilityHistoryRecordError::BodyLimit)?;
        if body_length > rules.work_body().max_body_bytes {
            return Err(AvailabilityHistoryRecordError::BodyLimit);
        }
        let expected = AVAILABILITY_HISTORY_RAW_WORK_PREFIX_BYTES
            .checked_add(body_length)
            .ok_or(AvailabilityHistoryRecordError::BodyLimit)?;
        if raw_work.len() != expected {
            return Err(AvailabilityHistoryRecordError::WrongLength);
        }

        let header = WorkHeader::from_bytes(&raw_work[..header_end])?;
        let body_bytes = &raw_work[body_length_end..];
        let body = WorkBody::from_bytes(body_bytes, rules.work_body())?;
        if body.encode() != body_bytes {
            return Err(AvailabilityHistoryRecordError::NonCanonicalBody);
        }
        let record = Self {
            references,
            header,
            body,
        };
        record.validate(block_id, rules)?;
        Ok(record)
    }

    pub(super) fn encode(&self) -> Vec<u8> {
        let raw_work = Self::encode_raw_work(&self.header, &self.body);
        let mut bytes =
            Vec::with_capacity(AVAILABILITY_HISTORY_RECORD_PREFIX_BYTES + raw_work.len());
        bytes.extend_from_slice(&AVAILABILITY_HISTORY_RECORD_VERSION.to_be_bytes());
        bytes.extend_from_slice(&self.references.to_be_bytes());
        bytes.extend_from_slice(&raw_work);
        bytes
    }

    pub(super) fn increment_encoded(
        bytes: &[u8],
        work: &AvailableWorkRecord,
    ) -> Result<Vec<u8>, AvailabilityHistoryRecordError> {
        let (_, raw_work) = Self::references_and_raw_work(bytes)?;
        if raw_work != Self::encode_raw_work(work.header(), work.body()) {
            return Err(AvailabilityHistoryRecordError::WorkMismatch);
        }
        Self::add_reference(bytes)
    }

    /// Counts one more replay; the caller has checked the work.
    pub(super) fn add_reference(bytes: &[u8]) -> Result<Vec<u8>, AvailabilityHistoryRecordError> {
        let (references, _) = Self::references_and_raw_work(bytes)?;
        let references = references
            .checked_add(1)
            .ok_or(AvailabilityHistoryRecordError::ReferenceOverflow)?;
        let mut updated = bytes.to_vec();
        updated[2..6].copy_from_slice(&references.to_be_bytes());
        Ok(updated)
    }

    pub(super) fn matches_encoded(
        bytes: &[u8],
        work: &AvailableWorkRecord,
    ) -> Result<bool, AvailabilityHistoryRecordError> {
        let (_, raw_work) = Self::references_and_raw_work(bytes)?;
        Ok(raw_work == Self::encode_raw_work(work.header(), work.body()))
    }

    /// A registered block's record keeps only the count: its work is the retained copy.
    pub(super) fn is_retained_reference(
        bytes: &[u8],
    ) -> Result<bool, AvailabilityHistoryRecordError> {
        let (_, raw_work) = Self::references_and_raw_work(bytes)?;
        Ok(raw_work.is_empty())
    }

    /// The count-only form of a record that holds exactly this retained work; `None` when the
    /// record is count-only already or holds other bytes.
    pub(super) fn retained_reference(
        bytes: &[u8],
        header: &[u8],
        body: &[u8],
    ) -> Result<Option<Vec<u8>>, AvailabilityHistoryRecordError> {
        let (_, raw_work) = Self::references_and_raw_work(bytes)?;
        let Ok(length) = u32::try_from(body.len()) else {
            return Ok(None);
        };
        let holds = raw_work.len() == AVAILABILITY_HISTORY_RAW_WORK_PREFIX_BYTES + body.len()
            && raw_work[..WORK_HEADER_BYTES] == *header
            && raw_work[WORK_HEADER_BYTES..AVAILABILITY_HISTORY_RAW_WORK_PREFIX_BYTES]
                == length.to_be_bytes()
            && raw_work[AVAILABILITY_HISTORY_RAW_WORK_PREFIX_BYTES..] == *body;
        Ok(holds.then(|| bytes[..AVAILABILITY_HISTORY_RECORD_PREFIX_BYTES].to_vec()))
    }

    /// The record to store for work this cut makes available: only the count when the same cut
    /// retains the very same work.
    pub(super) fn counted_if_retained(
        encoded: Vec<u8>,
        retained: Option<&RetainedWork>,
    ) -> Result<Vec<u8>, AvailabilityHistoryRecordError> {
        let Some(retained) = retained else {
            return Ok(encoded);
        };
        Ok(Self::retained_reference(
            &encoded,
            &retained.header()[RETAINED_PREFIX_BYTES..],
            retained.body(),
        )?
        .unwrap_or(encoded))
    }

    /// Checks a stored record in either form; the count-only form has no work of its own.
    pub(super) fn validate_encoded(
        block_id: Hash384,
        bytes: &[u8],
        rules: ExecutionRules,
    ) -> Result<(), AvailabilityHistoryRecordError> {
        if Self::is_retained_reference(bytes)? {
            return Ok(());
        }
        Self::decode_for_block(block_id, bytes, rules).map(|_| ())
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn decrement_encoded(
        bytes: &[u8],
    ) -> Result<Option<Vec<u8>>, AvailabilityHistoryRecordError> {
        Self::release_encoded(bytes, 1)
    }

    pub(super) fn release_encoded(
        bytes: &[u8],
        references_to_release: u32,
    ) -> Result<Option<Vec<u8>>, AvailabilityHistoryRecordError> {
        let (references, _) = Self::references_and_raw_work(bytes)?;
        let remaining = references
            .checked_sub(references_to_release)
            .ok_or(AvailabilityHistoryRecordError::ZeroReferences)?;
        if remaining == 0 {
            return Ok(None);
        }
        let mut updated = bytes.to_vec();
        updated[2..6].copy_from_slice(&remaining.to_be_bytes());
        Ok(Some(updated))
    }

    pub(super) fn header(&self) -> &WorkHeader {
        &self.header
    }

    pub(super) fn body(&self) -> &WorkBody {
        &self.body
    }

    fn references_and_raw_work(
        bytes: &[u8],
    ) -> Result<(u32, &[u8]), AvailabilityHistoryRecordError> {
        if bytes.len() < AVAILABILITY_HISTORY_RECORD_PREFIX_BYTES {
            return Err(AvailabilityHistoryRecordError::WrongLength);
        }
        let version = u16::from_be_bytes(bytes[0..2].try_into().expect("fixed record field"));
        if version != AVAILABILITY_HISTORY_RECORD_VERSION {
            return Err(AvailabilityHistoryRecordError::UnsupportedVersion(version));
        }
        let references = u32::from_be_bytes(bytes[2..6].try_into().expect("fixed record field"));
        if references == 0 {
            return Err(AvailabilityHistoryRecordError::ZeroReferences);
        }
        Ok((
            references,
            &bytes[AVAILABILITY_HISTORY_RECORD_PREFIX_BYTES..],
        ))
    }

    fn encode_raw_work(header: &WorkHeader, body: &WorkBody) -> Vec<u8> {
        let body = body.encode();
        let mut bytes = Vec::with_capacity(AVAILABILITY_HISTORY_RAW_WORK_PREFIX_BYTES + body.len());
        bytes.extend_from_slice(&header.encode());
        bytes.extend_from_slice(
            &u32::try_from(body.len())
                .expect("validated work body uses a u32 length field")
                .to_be_bytes(),
        );
        bytes.extend_from_slice(&body);
        bytes
    }

    fn validate(
        &self,
        block_id: Hash384,
        rules: ExecutionRules,
    ) -> Result<(), AvailabilityHistoryRecordError> {
        if self.header.block_id() != block_id {
            return Err(AvailabilityHistoryRecordError::BlockIdMismatch);
        }
        if self.header.chain_id() != rules.chain_id() {
            return Err(AvailabilityHistoryRecordError::ChainMismatch);
        }
        self.body.validate(rules.work_body())?;
        self.body.validate_header(&self.header, rules.work_mass())?;
        Ok(())
    }
}

impl TraiDagStore {
    /// Whether the retained copy of a block holds exactly this header and body.
    pub(super) fn retained_work_is(
        &self,
        work: &AvailableWorkRecord,
    ) -> Result<bool, CertifiedCutInstallError> {
        let key = work.block_id();
        let header = self.get_value(schema::CF_WORK_HEADER, key.as_bytes())?;
        let body = self.get_value(schema::CF_WORK_BODY, key.as_bytes())?;
        Ok(match (header, body) {
            (Some(header), Some(body)) => {
                header.len() == RETAINED_HEADER_BYTES
                    && header[RETAINED_PREFIX_BYTES..] == work.header().encode()
                    && body == work.body().encode()
            }
            _ => false,
        })
    }

    /// The blocks a cut registers keep only a count as availability record, so each is on disk
    /// once. `staged` holds the records the same batch writes.
    pub(super) fn stage_retained_history(
        &self,
        batch: &mut WriteBatch,
        retained: &[RetainedWork],
        mut staged: BTreeMap<Hash384, Vec<u8>>,
    ) -> Result<(), CertifiedCutInstallError> {
        let unstaged = retained
            .iter()
            .map(RetainedWork::block_id)
            .filter(|id| !staged.contains_key(id))
            .collect::<Vec<_>>();
        let keys = unstaged
            .iter()
            .map(|id| id.as_bytes().as_slice())
            .collect::<Vec<_>>();
        let stored = self.get_values(schema::CF_WORK_AVAILABILITY_HISTORY, &keys)?;
        for (id, bytes) in unstaged.into_iter().zip(stored) {
            if let Some(bytes) = bytes {
                staged.insert(id, bytes);
            }
        }
        for work in retained {
            let Some(bytes) = staged.get(&work.block_id()) else {
                continue;
            };
            if let Some(counted) = AvailabilityHistoryRecord::retained_reference(
                bytes,
                &work.header()[RETAINED_PREFIX_BYTES..],
                work.body(),
            )
            .map_err(|_| CertifiedCutInstallError::AvailabilityHistoryRecord)?
            {
                self.put_value(
                    batch,
                    schema::CF_WORK_AVAILABILITY_HISTORY,
                    work.block_id().as_bytes(),
                    &counted,
                )?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "tests/history/availability_history.rs"]
mod tests;
