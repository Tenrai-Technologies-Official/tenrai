use super::*;
use crate::{BodyPruningError, BodyPruningLimits};

const WORK_EXECUTION_PREFIX: &[u8] = b"retention/work-execution/v1/";
pub(in crate::rocks) const WORK_EXECUTION_INDEX_KEY_BYTES: usize = WORK_EXECUTION_PREFIX.len() + 48;
pub(in crate::rocks) const WORK_EXECUTION_INDEX_VALUE_BYTES: usize = 9;
pub(in crate::rocks) const WORK_EXECUTION_CURSOR_KEY: &[u8] = b"retention/work-execution-cursor/v1";

pub(in crate::rocks) fn work_execution_key(id: Hash384) -> Vec<u8> {
    let mut key = Vec::with_capacity(WORK_EXECUTION_INDEX_KEY_BYTES);
    key.extend_from_slice(WORK_EXECUTION_PREFIX);
    key.extend_from_slice(id.as_bytes());
    key
}

pub(in crate::rocks) fn work_execution_key_is_reserved(key: &[u8]) -> bool {
    key.starts_with(WORK_EXECUTION_PREFIX)
}

fn decode_work_execution_height(bytes: &[u8]) -> Result<u64, StoreError> {
    let [1, height @ ..] = bytes else {
        return Err(StoreError::Corrupt);
    };
    let height = u64::from_be_bytes(height.try_into().map_err(|_| StoreError::Corrupt)?);
    if height == 0 {
        return Err(StoreError::Corrupt);
    }
    Ok(height)
}

impl TraiDagStore {
    #[cfg(test)]
    pub(in crate::rocks) fn work_execution_height(
        &self,
        id: Hash384,
    ) -> Result<Option<u64>, StoreError> {
        self.get_value(schema::CF_WORK_FINALITY, &work_execution_key(id))?
            .as_deref()
            .map(decode_work_execution_height)
            .transpose()
    }

    /// Written with the certified execution record, and checked rather than overwritten on replay.
    pub(in crate::rocks) fn stage_work_execution_index(
        &self,
        batch: &mut WriteBatch,
        height: u64,
        ids: &[Hash384],
    ) -> Result<usize, StoreError> {
        if height == 0 {
            return Err(StoreError::Corrupt);
        }
        let mut value = [0_u8; WORK_EXECUTION_INDEX_VALUE_BYTES];
        value[0] = 1;
        value[1..].copy_from_slice(&height.to_be_bytes());
        let mut writes = 0;
        let keys = ids
            .iter()
            .copied()
            .map(work_execution_key)
            .collect::<Vec<_>>();
        let key_refs = keys.iter().map(Vec::as_slice).collect::<Vec<_>>();
        let existing = self.get_values(schema::CF_WORK_FINALITY, &key_refs)?;
        for (key, stored) in keys.into_iter().zip(existing) {
            match stored
                .as_deref()
                .map(decode_work_execution_height)
                .transpose()?
            {
                Some(existing) if existing == height => continue,
                Some(_) => return Err(StoreError::Corrupt),
                None => {}
            }
            self.put_value(batch, schema::CF_WORK_FINALITY, &key, &value)?;
            writes += 1;
        }
        let cursor = self.work_execution_cursor()?;
        let starts_here = cursor.is_none()
            && height
                == self
                    .read_compact_history_floor()
                    .map_err(|_| StoreError::Corrupt)?
                    .max(1);
        if cursor == Some(height) || starts_here {
            let next = height.checked_add(1).ok_or(StoreError::Corrupt)?;
            batch.put_cf(
                &self.cf(schema::CF_RETENTION)?,
                WORK_EXECUTION_CURSOR_KEY,
                next.to_be_bytes(),
            );
            writes += 1;
        }
        Ok(writes)
    }

    fn work_execution_cursor(&self) -> Result<Option<u64>, StoreError> {
        self.db
            .get_cf(&self.cf(schema::CF_RETENTION)?, WORK_EXECUTION_CURSOR_KEY)?
            .map(|bytes| {
                <[u8; 8]>::try_from(bytes.as_ref())
                    .map(u64::from_be_bytes)
                    .map_err(|_| StoreError::Corrupt)
            })
            .transpose()
    }

    /// Indexes retained certified execution records before registration-based cleanup is allowed.
    /// The cursor survives restart; new installs advance it after the backfill catches the head.
    pub(in crate::rocks) fn backfill_work_execution_index(
        &self,
        genesis: GenesisDescriptor,
        limits: BodyPruningLimits,
    ) -> Result<bool, super::super::BodyPruningStoreError> {
        let _guard = self
            .install_lock
            .lock()
            .map_err(|_| super::super::BodyPruningStoreError::LockPoisoned)?;
        let head = self.require_retention_genesis(genesis)?;
        let stored = self.work_execution_cursor()?;
        let mut cursor = stored.unwrap_or(self.read_compact_history_floor()?.max(1));
        if cursor > head.height().saturating_add(1) {
            return Err(StoreError::Corrupt.into());
        }
        if stored.is_some() && cursor == head.height().saturating_add(1) {
            return Ok(false);
        }
        let mut batch = WriteBatch::default();
        let (mut cuts, mut ids) = (0, 0);
        while cursor <= head.height() && cuts < limits.maximum_cut_records() {
            let source = self.load_finalized_pruning_source(cursor, head)?;
            if ids + source.work_ids().len() > limits.maximum_work_ids() {
                if cuts == 0 {
                    return Err(BodyPruningError::CutExceedsWorkIdLimit.into());
                }
                break;
            }
            let work = source
                .work_ids()
                .iter()
                .map(|key| key.work_id())
                .collect::<Vec<_>>();
            self.stage_work_execution_index(&mut batch, cursor, &work)?;
            ids += work.len();
            cuts += 1;
            cursor = cursor.checked_add(1).ok_or(StoreError::Corrupt)?;
        }
        batch.put_cf(
            &self.cf(schema::CF_RETENTION)?,
            WORK_EXECUTION_CURSOR_KEY,
            cursor.to_be_bytes(),
        );
        self.write_sync(batch)?;
        Ok(cursor <= head.height())
    }

    pub(in crate::rocks) fn queued_work(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
    ) -> Result<std::collections::BTreeSet<Hash384>, super::super::FinalizedStateStoreError> {
        let view = self.finalized_state(genesis, rules)?;
        Ok(view
            .registration_queue()?
            .entries()
            .iter()
            .map(|entry| entry.registered().block_id())
            .chain(
                view.availability_queue()?
                    .entries()
                    .iter()
                    .map(|entry| entry.descriptor().block_id()),
            )
            .collect())
    }

    pub(in crate::rocks) fn stage_retired_registered_work(
        &self,
        batch: &mut WriteBatch,
        ids: &[Hash384],
        last_gone: u64,
        queued: &std::collections::BTreeSet<Hash384>,
    ) -> Result<(), StoreError> {
        let ids: Vec<_> = ids
            .iter()
            .copied()
            .filter(|id| !queued.contains(id))
            .collect();
        let keys: Vec<_> = ids.iter().copied().map(work_execution_key).collect();
        let key_refs: Vec<_> = keys.iter().map(Vec::as_slice).collect();
        let heights = self.get_values(schema::CF_WORK_FINALITY, &key_refs)?;
        for ((id, key), height) in ids.into_iter().zip(keys).zip(heights) {
            if height
                .as_deref()
                .map(decode_work_execution_height)
                .transpose()?
                .is_some_and(|height| height > last_gone)
            {
                continue;
            }
            for column in [
                schema::CF_WORK_HEADER,
                schema::CF_WORK_BODY,
                schema::CF_COMPACT_WORK,
            ] {
                batch.delete_cf(&self.cf(column)?, id.as_bytes());
            }
            batch.delete_cf(&self.cf(schema::CF_WORK_FINALITY)?, key);
        }
        Ok(())
    }
}
