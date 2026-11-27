use super::*;

const RAW_ITEMS_CURSOR: &[u8] = b"retention/private-raw-items-through/v1";

impl TraiDagStore {
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn drop_tsp2_items_below(
        &self,
        floor: u64,
        maximum: usize,
        keep_rows: bool,
    ) -> Result<bool, Tsp2RowError> {
        let guard = self
            .acquire_install_lock()
            .map_err(|_| StoreError::DurabilityLockPoisoned)?;
        self.drop_tsp2_items_below_locked(&guard, floor, maximum, keep_rows)
    }

    /// The raw cursor and frame deletion share the caller's body-floor consistency lock.
    /// Item lists and statement locators survive until the compact-query horizon.
    pub(in crate::rocks) fn drop_tsp2_items_below_locked(
        &self,
        guard: &crate::rocks::StoreInstallLockGuard<'_>,
        floor: u64,
        maximum: usize,
        keep_rows: bool,
    ) -> Result<bool, Tsp2RowError> {
        if !guard.guards(self) {
            return Err(Tsp2RowError::Malformed(floor));
        }
        let cursor = self
            .get_value(schema::CF_RETENTION, RAW_ITEMS_CURSOR)?
            .map(|raw| {
                <[u8; 8]>::try_from(raw.as_slice())
                    .map(u64::from_be_bytes)
                    .map_err(|_| Tsp2RowError::Malformed(floor))
            })
            .transpose()?
            .unwrap_or(0);
        if cursor >= floor {
            return Ok(false);
        }
        let lists = self.cf(schema::CF_TSP2_CUT_ITEMS)?;
        let items = self.cf(schema::CF_TSP2_ITEM)?;
        let meta = self.cf(schema::CF_TSP2_HISTORY_META)?;
        let nullifiers = self.cf(schema::CF_TSP2_NULLIFIER)?;
        let mut batch = WriteBatch::default();
        let mut dropped = 0;
        let mut next = cursor;
        let mut more = false;
        let kept = self.tsp2_rows_kept()?;
        let (mut first_note, mut first_spend_height) = (kept.first_note, kept.first_spend_height);
        for entry in self.db.iterator_cf(
            &lists,
            IteratorMode::From(&cursor.to_be_bytes(), Direction::Forward),
        ) {
            let (key, value) = entry.map_err(StoreError::from)?;
            let height = u64::from_be_bytes(
                key.as_ref()
                    .try_into()
                    .map_err(|_| Tsp2RowError::Malformed(floor))?,
            );
            if height >= floor {
                break;
            }
            if dropped == maximum {
                more = true;
                break;
            }
            let list =
                Tsp2CutItems::from_bytes(&value).map_err(|_| Tsp2RowError::Malformed(height))?;
            for id in list.ids() {
                batch.delete_cf(&items, id.encode());
            }
            let ends_key = tsp2_row_ends_key(height);
            if !keep_rows {
                if let Some(end) = self.get_value(schema::CF_TSP2_HISTORY_META, &ends_key)? {
                    let end = <[u8; 8]>::try_from(end.as_slice())
                        .map_err(|_| Tsp2RowError::Malformed(height))?;
                    first_note = first_note.max(u64::from_be_bytes(end));
                }
                batch.delete_range_cf(
                    &nullifiers,
                    nullifier_key(height, 0),
                    nullifier_key(height + 1, 0),
                );
                first_spend_height = first_spend_height.max(height + 1);
            }
            batch.delete_cf(&meta, ends_key);
            next = height.saturating_add(1);
            dropped += 1;
        }
        if !more {
            next = floor;
        }
        batch.put_cf(
            &self.cf(schema::CF_RETENTION)?,
            RAW_ITEMS_CURSOR,
            next.to_be_bytes(),
        );
        if dropped > 0 {
            if first_note > kept.first_note {
                let (from, to) = (kept.first_note.to_be_bytes(), first_note.to_be_bytes());
                batch.delete_range_cf(&self.cf(schema::CF_TSP2_NOTE_ENTRY)?, from, to);
                batch.delete_range_cf(&self.cf(schema::CF_TSP2_CAPSULE)?, from, to);
            }
            batch.put_cf(
                &self.cf(schema::CF_RETENTION)?,
                PRIVATE_ROWS_FROM_KEY,
                Tsp2RowsKept {
                    first_note,
                    first_spend_height,
                }
                .encode(),
            );
        }
        self.write_sync(batch)?;
        Ok(more)
    }

    pub(crate) fn retire_tsp2_metadata_below(
        &self,
        floor: u64,
        maximum: usize,
    ) -> Result<usize, Tsp2RowError> {
        if maximum == 0 {
            return Ok(0);
        }
        let _install = self
            .install_lock
            .lock()
            .map_err(|_| StoreError::DurabilityLockPoisoned)?;
        let lists = self.cf(schema::CF_TSP2_CUT_ITEMS)?;
        let meta = self.cf(schema::CF_TSP2_HISTORY_META)?;
        let mut batch = WriteBatch::default();
        let mut removed = 0;
        let mut query_floor = 0;
        for row in self.db.iterator_cf(&lists, IteratorMode::Start) {
            let (key, bytes) = row.map_err(StoreError::from)?;
            let height = u64::from_be_bytes(
                key.as_ref()
                    .try_into()
                    .map_err(|_| Tsp2RowError::Malformed(floor))?,
            );
            if height >= floor || removed == maximum {
                break;
            }
            let list =
                Tsp2CutItems::from_bytes(&bytes).map_err(|_| Tsp2RowError::Malformed(height))?;
            for statement in list.statements() {
                batch.delete_cf(&meta, tsp2_statement_key(*statement));
            }
            batch.delete_cf(&lists, key);
            removed += 1;
            query_floor = height.saturating_add(1);
        }
        if removed > 0 {
            self.stage_compact_history_floor(&mut batch, query_floor)
                .map_err(|_| Tsp2RowError::Malformed(query_floor))?;
            self.write_sync(batch)?;
        }
        Ok(removed)
    }
}
