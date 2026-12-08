//! Finite, ascending address history under one per-request RocksDB snapshot.

use super::*;

impl TraiDagStore {
    /// Complete events in `(after_height, at_height]`, ordered by height, kind and outpoint.
    /// The returned head and complete-history boundary belong to the same snapshot as the rows.
    /// A continuation never pins a snapshot between requests; retirement fails the whole range.
    pub fn lock_history_range(
        &self,
        lock: SpendLock,
        after_height: u64,
        at_height: u64,
        after: Option<LockEventCursor>,
        limit: usize,
    ) -> Result<(LockPage<LockEvent>, u64), LockIndexError> {
        self.require_address_index()?;
        if limit == 0 || limit > MAX_LOCK_INDEX_PAGE {
            return Err(LockIndexError::PageLimit);
        }
        if after_height > at_height
            || after.is_some_and(|last| last.height <= after_height || last.height > at_height)
        {
            return Err(LockIndexError::InvalidRange);
        }
        let snapshot = self.db.snapshot();
        let meta = self.cf(schema::CF_INDEX_META)?;
        let head = snapshot
            .get_cf(&meta, HEAD_KEY)?
            .map(|bytes| decode_head(&bytes))
            .transpose()?
            .filter(|head| head.height >= at_height)
            .ok_or(LockIndexError::IndexBehind)?;
        let from = snapshot
            .get_cf(&meta, CHANGES_FROM_KEY)?
            .map(|bytes| decode_height(&bytes))
            .transpose()?;
        let mut page = LockPage {
            head: Some(head),
            items: Vec::with_capacity(limit),
            more: false,
        };
        if after_height == at_height {
            return Ok((page, from.unwrap_or(head.height.saturating_add(1))));
        }
        let first_height = after_height + 1; // Nonempty interval implies after_height < u64::MAX.
        let from = from
            .filter(|from| *from <= first_height)
            .ok_or(LockIndexError::HistoryNotHeld)?;
        let start = after.map_or_else(
            || {
                event_key(
                    lock,
                    first_height,
                    LockEventKind::Received,
                    OutPoint {
                        transaction_id: Hash384::ZERO,
                        output_index: 0,
                    },
                )
            },
            |last| event_key(lock, last.height, last.kind, last.outpoint),
        );
        let column = self.cf(schema::CF_LOCK_HISTORY)?;
        let mut reads = rocksdb::ReadOptions::default();
        reads.fill_cache(false);
        for entry in snapshot.iterator_cf_opt(
            &column,
            reads,
            IteratorMode::From(&start, Direction::Forward),
        ) {
            let (key, value) = entry?;
            if !key.starts_with(lock.as_bytes()) {
                break;
            }
            if key.len() != EVENT_KEY_BYTES {
                return Err(LockIndexError::Malformed);
            }
            if decode_height(&key[SPEND_LOCK_BYTES..SPEND_LOCK_BYTES + 8])? > at_height {
                break;
            }
            if after.is_some() && key.as_ref() == start.as_slice() {
                continue;
            }
            // Decode the lookahead too: corrupt data must not silently advertise more history.
            let event = decode_event(lock, &key, &value)?;
            if page.items.len() == limit {
                page.more = true;
                break;
            }
            page.items.push(event);
        }
        Ok((page, from))
    }
}
