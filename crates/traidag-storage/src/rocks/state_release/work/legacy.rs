use super::*;

const SCAN_AFTER: &[u8] = b"work-index-scan-after/v1";

#[derive(Default)]
pub(super) struct Legacy {
    started: bool,
    after: Option<Hash384>,
    wrap_at: Option<Hash384>,
    wrapped: bool,
    done: bool,
    pending: Option<Slice>,
}

struct Slice {
    after: Option<Hash384>,
    ids: Vec<Hash384>,
}

impl Legacy {
    pub(super) fn position(&self) -> u32 {
        if self.done {
            return 100;
        }
        let offset = |id: Hash384| u32::from(u16::from_be_bytes([id.0[0], id.0[1]]));
        let current = self.after.map_or(0, offset);
        let start = self.wrap_at.map_or(0, offset);
        ((current + 65536 - start) % 65536) * 100 / 65536
    }

    pub(super) fn needs_read(&self) -> bool {
        !self.done && self.pending.is_none()
    }

    pub(super) fn candidates(&self) -> &[Hash384] {
        self.pending.as_ref().map_or(&[], |slice| &slice.ids)
    }

    pub(super) fn stage(
        &self,
        store: &TraiDagStore,
        batch: &mut WriteBatch,
    ) -> Result<(), StoreError> {
        if let Some(slice) = &self.pending {
            let meta = store.cf(schema::CF_META)?;
            match slice.after {
                Some(id) => batch.put_cf(&meta, SCAN_AFTER, id.as_bytes()),
                None => batch.delete_cf(&meta, SCAN_AFTER),
            }
        }
        Ok(())
    }

    pub(super) fn finish(&mut self) {
        if let Some(slice) = self.pending.take() {
            if slice.after.is_none() {
                self.done = self.wrapped || self.wrap_at.is_none();
                self.wrapped = true;
            }
            self.after = slice.after;
        }
    }
}

impl TraiDagStore {
    pub(super) fn scan_old_work_nodes(
        &self,
        history: &mut History,
        limit: usize,
    ) -> Result<(), StoreError> {
        if !history.legacy.needs_read() || limit == 0 {
            return Ok(());
        }
        let start = Instant::now();
        if !history.legacy.started {
            let cursor = self
                .db
                .get_cf(&self.cf(schema::CF_META)?, SCAN_AFTER)?
                .and_then(|bytes| bytes.try_into().ok().map(Hash384));
            history.legacy.after = cursor;
            history.legacy.wrap_at = cursor;
            history.legacy.started = true;
        }
        let after = history.legacy.after;
        let nodes = self.cf(schema::CF_STATE_NODE)?;
        let mut reads = ReadOptions::default();
        reads.fill_cache(false);
        let mode = after.as_ref().map_or(IteratorMode::Start, |id| {
            IteratorMode::From(id.as_bytes(), Direction::Forward)
        });
        let mut rows = self.db.iterator_cf_opt(&nodes, reads, mode);
        let mut slice = Slice {
            after: None,
            ids: Vec::new(),
        };
        let mut turn = None;
        for i in 0..SCAN_LIMIT {
            if slice.ids.len() == limit
                || self.walks_stopped()
                || self.walks_take_turns()
                || self.walk_steps_back()
                || (slice.after.is_some() && start.elapsed() >= SCAN_TIME)
            {
                break;
            }
            if i % 32 == 0 {
                drop(turn.take());
                turn = Some(self.walk_turn_for(32));
                if self.walks_take_turns() || self.walk_steps_back() || self.walks_stopped() {
                    break;
                }
            }
            let Some(row) = rows.next() else {
                slice.after = None;
                history.legacy.pending = Some(slice);
                return Ok(());
            };
            let (key, stored) = row?;
            let id = Hash384(key.as_ref().try_into().map_err(|_| StoreError::Corrupt)?);
            if Some(id) == after {
                continue;
            }
            if history.legacy.wrapped && history.legacy.wrap_at.is_some_and(|stop| id > stop) {
                slice.after = None;
                history.legacy.pending = Some(slice);
                return Ok(());
            }
            history.stats.read += 1;
            slice.after = Some(id);
            if history.absent.contains_key(&id) || history.protected(&id) {
                continue;
            }
            let bytes = self
                .unmask_value(schema::CF_STATE_NODE, &key, Some(stored.into_vec()))?
                .ok_or(StoreError::Corrupt)?;
            if SettlementState::is_work_index_node(id, &bytes) {
                slice.ids.push(id);
            }
        }
        if slice.after.is_some() {
            history.legacy.pending = Some(slice);
        }
        Ok(())
    }
}
