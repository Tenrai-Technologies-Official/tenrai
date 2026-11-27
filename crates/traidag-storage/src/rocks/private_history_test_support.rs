//! Test-only access to the same bounded retirements the maintenance worker executes.

use super::{HistoryRetirementError, StoreError, TraiDagStore, schema};
use crate::RetentionFloors;
use rocksdb::WriteBatch;
use tenrai_traidag::{GenesisDescriptor, RuleSchedule};

impl TraiDagStore {
    /// Advances only private history in tests, keeping genuine certified cuts untouched so that
    /// API tests distinguish missing query history from a fabricated or missing finality proof.
    pub fn retire_private_history_for_test(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        raw_floor: u64,
        compact_floor: u64,
    ) -> Result<bool, HistoryRetirementError> {
        let head = self.finalized_head(genesis, rules)?;
        if compact_floor > raw_floor || raw_floor > head.height() || raw_floor > 4096 {
            return Err(StoreError::Corrupt.into());
        }
        // Use this helper only with small private fixtures.
        // Ordinary work payloads must go through production pruning.
        for height in 1..raw_floor {
            let historical = self
                .historical_cut(genesis, rules, height)?
                .ok_or(StoreError::Corrupt)?;
            if !historical.registrations.is_empty()
                || self
                    .executed_work_at(height)?
                    .is_some_and(|ids| !ids.is_empty())
            {
                return Err(StoreError::Corrupt.into());
            }
        }
        let floors = RetentionFloors::new(compact_floor, compact_floor, raw_floor, head.height());
        let current = self.load_retention_metadata(genesis)?;
        if current
            .as_ref()
            .is_none_or(|metadata| metadata.checkpoint().floors() != floors)
        {
            self.advance_retention_checkpoint(genesis, floors)
                .map_err(|_| StoreError::Corrupt)?;
        }
        {
            let _guard = self
                .install_lock
                .lock()
                .map_err(|_| StoreError::DurabilityLockPoisoned)?;
            let mut batch = WriteBatch::default();
            // Preserve the independent compact floor before advertising any missing raw data,
            // as the production body-retirement transaction does.
            self.stage_initial_compact_history_floor(&mut batch)?;
            batch.put_cf(
                &self.cf(schema::CF_RETENTION)?,
                super::retention::BODY_HISTORY_FLOOR_KEY,
                raw_floor.max(self.read_body_history_floor()?).to_be_bytes(),
            );
            self.write_sync(batch)?;
        }
        if self.drop_tsp2_items_below(raw_floor, 64, true)? {
            return Ok(true);
        }
        // Exercise the real maintenance wrapper too: its install-lock ownership must not
        // recurse into the raw primitive's lock. Its normal checks see our actual raw floor.
        if self
            .retire_tsp2_items(crate::BodyPruningLimits::new(64, 4096).unwrap(), true)
            .map_err(|_| StoreError::Corrupt)?
        {
            return Ok(true);
        }
        if self.retire_private_funding_before(rules, compact_floor, 4096)? == 4096 {
            return Ok(true);
        }
        Ok(self.retire_tsp2_metadata_below(compact_floor, 64)? == 64)
    }
}
