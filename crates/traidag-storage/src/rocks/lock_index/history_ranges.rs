//! A bounded batch of finite forward ranges, all read at one short RocksDB snapshot.

use super::*;
use std::collections::BTreeSet;

const MAX_RANGES: usize = 64;
const MAX_EVENTS: usize = 256;
type Snapshot<'a> = rocksdb::SnapshotWithThreadMode<'a, rocksdb::DB>;

/// `completed` is a cumulative prefix; `last` belongs only to the next active owner.
pub struct LockHistoryRangesPage {
    pub head: LockIndexHead,
    pub history_from: u64,
    pub events: Vec<(usize, LockEvent)>,
    pub completed: usize,
    pub last: Option<LockEventCursor>,
}

impl TraiDagStore {
    /// Reads at most256 events across1..64 original ranges. A continuation rechecks every
    /// original nonempty interval, including owners already in the completed prefix.
    pub fn lock_history_ranges(
        &self,
        ranges: &[(SpendLock, u64)],
        at_height: u64,
        completed: usize,
        last: Option<LockEventCursor>,
        limit: usize,
    ) -> Result<LockHistoryRangesPage, LockIndexError> {
        self.require_address_index()?;
        self.lock_history_ranges_at(
            &self.db.snapshot(),
            ranges,
            at_height,
            completed,
            last,
            limit,
        )
    }

    fn lock_history_ranges_at(
        &self,
        snapshot: &Snapshot<'_>,
        ranges: &[(SpendLock, u64)],
        at_height: u64,
        completed: usize,
        last: Option<LockEventCursor>,
        limit: usize,
    ) -> Result<LockHistoryRangesPage, LockIndexError> {
        if ranges.is_empty() || ranges.len() > MAX_RANGES || limit == 0 || limit > MAX_EVENTS {
            return Err(LockIndexError::PageLimit);
        }
        if completed >= ranges.len()
            || ranges.iter().any(|(_, after)| *after > at_height)
            || ranges
                .iter()
                .map(|(lock, _)| *lock)
                .collect::<BTreeSet<_>>()
                .len()
                != ranges.len()
            || last.is_some_and(|cursor| {
                cursor.height <= ranges[completed].1 || cursor.height > at_height
            })
        {
            return Err(LockIndexError::InvalidRange);
        }
        let meta = self.cf(schema::CF_INDEX_META)?;
        let head = snapshot
            .get_cf(&meta, HEAD_KEY)?
            .map(|bytes| decode_head(&bytes))
            .transpose()?
            .filter(|head| head.height >= at_height)
            .ok_or(LockIndexError::IndexBehind)?;
        let first = snapshot
            .get_cf(&meta, CHANGES_FROM_KEY)?
            .map(|bytes| decode_height(&bytes))
            .transpose()?;
        // Do this before producing any response, even if a skipped/previously completed owner
        // is the one whose original range has now been retired.
        for (_, after) in ranges {
            if *after < at_height && !first.is_some_and(|from| from <= after + 1) {
                return Err(LockIndexError::HistoryNotHeld);
            }
        }
        let mut page = LockHistoryRangesPage {
            head,
            history_from: first.unwrap_or(head.height.saturating_add(1)),
            events: Vec::with_capacity(limit),
            completed,
            last,
        };
        let column = self.cf(schema::CF_LOCK_HISTORY)?;
        for (owner, (lock, after)) in ranges.iter().enumerate().skip(completed) {
            if *after == at_height {
                page.completed = owner + 1;
                page.last = None;
                continue;
            }
            let held = page.last;
            let start = held.map_or_else(
                || {
                    event_key(
                        *lock,
                        after + 1,
                        LockEventKind::Received,
                        OutPoint {
                            transaction_id: Hash384::ZERO,
                            output_index: 0,
                        },
                    )
                },
                |last| event_key(*lock, last.height, last.kind, last.outpoint),
            );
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
                if held.is_some() && key.as_ref() == start.as_slice() {
                    continue;
                }
                let event = decode_event(*lock, &key, &value)?;
                // Decode the single lookahead too. No corrupt event can become a cursor.
                if page.events.len() == limit {
                    return Ok(page);
                }
                page.last = Some(LockEventCursor {
                    height: event.height,
                    kind: event.kind,
                    outpoint: event.record.outpoint(),
                });
                page.events.push((owner, event));
            }
            page.completed = owner + 1;
            page.last = None;
        }
        Ok(page)
    }
}

#[cfg(test)]
#[path = "../tests/state/lock_index/history_ranges.rs"]
mod tests;
