use super::{RetentionStoreError, StoreError, TraiDagStore, schema};
use crate::{
    CompactWork, CompactWorkError, RETAINED_HEADER_BYTES, RetainedWork, RetainedWorkError,
};
use rocksdb::{ReadOptions, WriteBatch};
use tenrai_primitives::Hash384;
use tenrai_traidag::{GenesisDescriptor, RuleSchedule, WORK_HEADER_BYTES, WorkHeader};
use thiserror::Error;

mod work_execution_index;
pub(in crate::rocks) use work_execution_index::{
    WORK_EXECUTION_CURSOR_KEY, WORK_EXECUTION_INDEX_KEY_BYTES, WORK_EXECUTION_INDEX_VALUE_BYTES,
    work_execution_key, work_execution_key_is_reserved,
};

pub(super) const COMPACT_HISTORY_FLOOR_KEY: &[u8] = b"retention/compact-history-floor/v1";
const COMPACT_WORK_READ_BATCH: usize = 64;

pub(super) struct CompactWorkSource {
    id: Hash384,
    header: Vec<u8>,
    body: Vec<u8>,
}

#[derive(Debug, Error)]
pub enum CompactHistoryError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Work(#[from] RetainedWorkError),
    #[error(transparent)]
    Projection(#[from] CompactWorkError),
    #[error("a finalized work block is missing its canonical source")]
    MissingSource,
    #[error("a finalized work block's canonical source changed during pruning")]
    SourceChanged,
}

impl TraiDagStore {
    /// A local display projection. This method never reconstructs a canonical WorkBody.
    pub fn compact_work(
        &self,
        rules: RuleSchedule,
        id: Hash384,
    ) -> Result<Option<(WorkHeader, CompactWork, u64)>, CompactHistoryError> {
        let view = self.read_view();
        let Some(bytes) =
            self.get_value_uncached(schema::CF_COMPACT_WORK, id.as_bytes(), Some(&view))?
        else {
            return Ok(None);
        };
        let raw_header = self
            .get_value_uncached(schema::CF_WORK_HEADER, id.as_bytes(), Some(&view))?
            .ok_or(CompactHistoryError::MissingSource)?;
        let (header, registration_height) = decode_header(id, &raw_header)?;
        let projection = CompactWork::decode(&bytes, &header, rules, registration_height)?;
        Ok(Some((header, projection, registration_height)))
    }

    #[cfg(test)]
    pub(super) fn stage_compact_work(
        &self,
        batch: &mut WriteBatch,
        rules: RuleSchedule,
        id: Hash384,
        reads: &ReadOptions,
    ) -> Result<CompactWorkSource, CompactHistoryError> {
        let key = id.as_bytes();
        let raw_header = self
            .db
            .get_cf_opt(&self.cf(schema::CF_WORK_HEADER)?, key, reads)
            .map_err(StoreError::from)?
            .ok_or(CompactHistoryError::MissingSource)?;
        let raw_body = self
            .db
            .get_cf_opt(&self.cf(schema::CF_WORK_BODY)?, key, reads)
            .map_err(StoreError::from)?
            .ok_or(CompactHistoryError::MissingSource)?;
        self.stage_compact_work_source(
            batch,
            rules,
            CompactWorkSource {
                id,
                header: raw_header,
                body: raw_body,
            },
        )
    }

    pub(super) fn stage_compact_work_batch(
        &self,
        batch: &mut WriteBatch,
        rules: RuleSchedule,
        ids: &[Hash384],
        reads: &ReadOptions,
    ) -> Result<Vec<CompactWorkSource>, CompactHistoryError> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let header_column = self.cf(schema::CF_WORK_HEADER)?;
        let body_column = self.cf(schema::CF_WORK_BODY)?;
        let mut sources = Vec::with_capacity(ids.len());
        for chunk in ids.chunks(COMPACT_WORK_READ_BATCH) {
            let keys = chunk.iter().map(Hash384::as_bytes);
            let headers =
                self.db
                    .batched_multi_get_cf_opt(&header_column, keys.clone(), false, reads);
            let bodies = self
                .db
                .batched_multi_get_cf_opt(&body_column, keys, false, reads);
            for ((id, header), body) in chunk.iter().zip(headers).zip(bodies) {
                let source = CompactWorkSource {
                    id: *id,
                    header: header
                        .map_err(StoreError::from)?
                        .ok_or(CompactHistoryError::MissingSource)?
                        .to_vec(),
                    body: body
                        .map_err(StoreError::from)?
                        .ok_or(CompactHistoryError::MissingSource)?
                        .to_vec(),
                };
                sources.push(self.stage_compact_work_source(batch, rules, source)?);
            }
        }
        Ok(sources)
    }

    fn stage_compact_work_source(
        &self,
        batch: &mut WriteBatch,
        rules: RuleSchedule,
        source: CompactWorkSource,
    ) -> Result<CompactWorkSource, CompactHistoryError> {
        let key = source.id.as_bytes();
        let header = self
            .unmask_value(schema::CF_WORK_HEADER, key, Some(source.header.clone()))?
            .ok_or(CompactHistoryError::MissingSource)?;
        let body = self
            .unmask_value(schema::CF_WORK_BODY, key, Some(source.body.clone()))?
            .ok_or(CompactHistoryError::MissingSource)?;
        let (_, body, height) = RetainedWork::decode(source.id, &header, &body, rules)?;
        let compact = CompactWork::from_validated(&body, rules, height)?;
        self.put_value(batch, schema::CF_COMPACT_WORK, key, &compact.encode())?;
        Ok(source)
    }

    /// The caller holds the install lock until the prepared batch is committed.
    pub(super) fn verify_compact_work_sources(
        &self,
        sources: &[CompactWorkSource],
    ) -> Result<(), CompactHistoryError> {
        if sources.is_empty() {
            return Ok(());
        }
        let keys: Vec<_> = sources.iter().map(|source| source.id.as_bytes()).collect();
        let headers = self
            .db
            .batched_multi_get_cf(&self.cf(schema::CF_WORK_HEADER)?, &keys, false);
        let bodies = self
            .db
            .batched_multi_get_cf(&self.cf(schema::CF_WORK_BODY)?, &keys, false);
        for ((source, header), body) in sources.iter().zip(headers).zip(bodies) {
            if header.map_err(StoreError::from)?.as_deref() != Some(source.header.as_slice())
                || body.map_err(StoreError::from)?.as_deref() != Some(source.body.as_slice())
            {
                return Err(CompactHistoryError::SourceChanged);
            }
        }
        Ok(())
    }

    /// First height with continuous compact metadata; older isolated consensus records may remain.
    pub fn retained_compact_history_floor(
        &self,
        genesis: GenesisDescriptor,
    ) -> Result<u64, RetentionStoreError> {
        let _guard = self
            .install_lock
            .lock()
            .map_err(|_| RetentionStoreError::LockPoisoned)?;
        self.assert_genesis_descriptor(genesis)?;
        self.read_compact_history_floor()
    }

    pub(super) fn read_compact_history_floor(&self) -> Result<u64, RetentionStoreError> {
        self.read_compact_history_floor_with(&ReadOptions::default())
    }

    pub(super) fn read_compact_history_floor_with(
        &self,
        reads: &ReadOptions,
    ) -> Result<u64, RetentionStoreError> {
        self.db
            .get_cf_opt(
                &self.cf(schema::CF_RETENTION)?,
                COMPACT_HISTORY_FLOOR_KEY,
                reads,
            )
            .map_err(StoreError::from)?
            .map(|raw| {
                <[u8; 8]>::try_from(raw.as_ref())
                    .map(u64::from_be_bytes)
                    .map_err(|_| StoreError::Corrupt.into())
            })
            .unwrap_or_else(|| self.read_body_history_floor_with(reads))
    }

    pub(super) fn stage_initial_compact_history_floor(
        &self,
        batch: &mut WriteBatch,
    ) -> Result<(), RetentionStoreError> {
        let column = self.cf(schema::CF_RETENTION)?;
        if self
            .db
            .get_cf(&column, COMPACT_HISTORY_FLOOR_KEY)
            .map_err(StoreError::from)?
            .is_none()
        {
            batch.put_cf(
                &column,
                COMPACT_HISTORY_FLOOR_KEY,
                self.read_body_history_floor()?.to_be_bytes(),
            );
        }
        Ok(())
    }

    pub(super) fn stage_compact_history_floor(
        &self,
        batch: &mut WriteBatch,
        floor: u64,
    ) -> Result<(), RetentionStoreError> {
        let floor = floor.max(self.read_compact_history_floor()?);
        batch.put_cf(
            &self.cf(schema::CF_RETENTION)?,
            COMPACT_HISTORY_FLOOR_KEY,
            floor.to_be_bytes(),
        );
        Ok(())
    }

    pub(super) fn compact_retention_target(
        &self,
        genesis: GenesisDescriptor,
    ) -> Result<u64, RetentionStoreError> {
        // Legacy direct body-pruning callers have no independent compact policy.
        if self
            .db
            .get_cf(&self.cf(schema::CF_RETENTION)?, COMPACT_HISTORY_FLOOR_KEY)
            .map_err(StoreError::from)?
            .is_none()
        {
            return self.read_body_history_floor();
        }
        let metadata = self.read_retention_metadata(genesis)?;
        Ok(
            metadata.map_or(self.read_compact_history_floor()?, |metadata| {
                metadata
                    .checkpoint()
                    .floors()
                    .floor(crate::RetentionDataKind::CertifiedCuts)
            }),
        )
    }
}

fn decode_header(id: Hash384, bytes: &[u8]) -> Result<(WorkHeader, u64), RetainedWorkError> {
    if bytes.len() != RETAINED_HEADER_BYTES {
        return Err(RetainedWorkError::HeaderLength);
    }
    let height = u64::from_be_bytes(
        bytes[..8]
            .try_into()
            .map_err(|_| RetainedWorkError::HeaderLength)?,
    );
    let encoded: &[u8; WORK_HEADER_BYTES] = bytes[8..]
        .try_into()
        .map_err(|_| RetainedWorkError::HeaderLength)?;
    let header = WorkHeader::from_bytes(encoded)?;
    if header.block_id() != id {
        return Err(RetainedWorkError::IdentityMismatch);
    }
    Ok((header, height))
}
