use super::{StoreError, TraiDagStore, schema};
use rocksdb::{Direction, IteratorMode, ReadOptions, WriteBatch};
use std::{collections::BTreeMap, sync::TryLockError};
use tenrai_primitives::{Hash384, SPEND_LOCK_BYTES, SpendLock};
use tenrai_traidag::{OutPoint, UtxoRecord, UtxoRecordError, UtxoSource};
use thiserror::Error;

mod batch;
mod codec;
mod forward;
mod history_ranges;
use codec::{by_height_value, decode_by_height_value, decode_event, event_value};
pub use history_ranges::LockHistoryRangesPage;

const HEAD_KEY: &[u8] = b"lock-index/head";
/// The first height whose changes the by-height entries hold in full.
const CHANGES_FROM_KEY: &[u8] = b"lock-index/changes-from";
const RETIRE_FROM_KEY: &[u8] = b"lock-index/retire-from";
const BALANCE_PREFIX: &[u8] = b"lock-index/balance/";
const META_RANGE_END: &[u8] = b"lock-index0";
const OUTPOINT_BYTES: usize = 48 + 4;
const UTXO_KEY_BYTES: usize = SPEND_LOCK_BYTES + OUTPOINT_BYTES;
const UTXO_VALUE_BYTES: usize = 16 + 8 + 1;
const EVENT_KEY_BYTES: usize = SPEND_LOCK_BYTES + 8 + 1 + OUTPOINT_BYTES;
/// Lock keys start with their profile, which is never zero, so these keys stay apart from them.
const BY_HEIGHT: u8 = 0;
const BY_HEIGHT_KEY_BYTES: usize = 1 + 8 + 1 + OUTPOINT_BYTES;
const HEAD_BYTES: usize = 8 + 48 + 48;
const BALANCE_BYTES: usize = 16 + 8;
const RANGE_END: [u8; 128] = [0xff; 128];
const EMPTY_RETIREMENT_STEP: u64 = 256;

pub const MAX_LOCK_INDEX_PAGE: usize = 1_024;

/// The finalized cut the lock index reflects.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LockIndexHead {
    pub height: u64,
    pub cut_id: Hash384,
    pub state_root: Hash384,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum LockEventKind {
    Received = 0,
    Spent = 1,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LockEvent {
    pub height: u64,
    pub kind: LockEventKind,
    pub record: UtxoRecord,
    pub spender: Option<Hash384>,
}

/// A position in one lock's history; pages run from newest to oldest.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LockEventCursor {
    pub height: u64,
    pub kind: LockEventKind,
    pub outpoint: OutPoint,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LockBalance {
    pub atoms: u128,
    pub utxos: u64,
}

/// One cut's effect on the index. A spent output names its spender when that is known.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LockIndexUpdate {
    pub spent: Vec<(UtxoRecord, Option<Hash384>)>,
    pub created: Vec<UtxoRecord>,
}

pub struct LockPage<T> {
    pub head: Option<LockIndexHead>,
    pub items: Vec<T>,
    pub more: bool,
}

/// One short read of the address index, including its history boundary.
pub struct LockIndexRead<'a> {
    store: &'a TraiDagStore,
    snapshot: rocksdb::SnapshotWithThreadMode<'a, rocksdb::DB>,
    head: Option<LockIndexHead>,
}

#[derive(Debug, Error)]
pub enum LockIndexError {
    #[error("the address index is turned off on this node")]
    Disabled,
    #[error("the requested history range or its continuation is invalid")]
    InvalidRange,
    #[error("the address index has not reached the requested range")]
    IndexBehind,
    #[error("the address index no longer holds the complete requested range")]
    HistoryNotHeld,
    #[error(transparent)]
    Retention(#[from] super::RetentionStoreError),
    #[error("the lock index is at {current:?}; height {next} does not follow it")]
    NotContiguous { current: Option<u64>, next: u64 },
    #[error("a lock index record is malformed")]
    Malformed,
    #[error("a lock balance would underflow, so the index must be rebuilt")]
    BalanceUnderflow,
    #[error("a lock balance would overflow, so the index must be rebuilt")]
    BalanceOverflow,
    #[error("the page size is outside the supported range")]
    PageLimit,
    #[error(transparent)]
    Record(#[from] UtxoRecordError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Rocks(#[from] rocksdb::Error),
}

struct LockHistoryRetirement {
    batch: WriteBatch,
    retired: usize,
    query_floor: u64,
}

impl TraiDagStore {
    pub fn lock_index_head(&self) -> Result<Option<LockIndexHead>, LockIndexError> {
        self.db
            .get_cf(&self.cf(schema::CF_INDEX_META)?, HEAD_KEY)?
            .map(|bytes| decode_head(&bytes))
            .transpose()
    }

    /// Applies the cut after the current head in one write.
    pub fn apply_lock_index(
        &self,
        head: LockIndexHead,
        update: &LockIndexUpdate,
    ) -> Result<(), LockIndexError> {
        let _index = self
            .lock_index_mutation
            .lock()
            .map_err(|_| StoreError::Corrupt)?;
        let current = self.lock_index_head()?;
        if current.map(|current| current.height.saturating_add(1)) != Some(head.height) {
            return Err(LockIndexError::NotContiguous {
                current: current.map(|current| current.height),
                next: head.height,
            });
        }
        let utxos = self.cf(schema::CF_UTXO_BY_LOCK)?;
        let history = self.cf(schema::CF_LOCK_HISTORY)?;
        let meta = self.cf(schema::CF_INDEX_META)?;
        let mut batch = WriteBatch::default();
        // Start by-height entries at this cut for stores with an older index.
        if self.db.get_cf(&meta, CHANGES_FROM_KEY)?.is_none() {
            batch.put_cf(&meta, CHANGES_FROM_KEY, head.height.to_be_bytes());
        }
        let mut balances = BTreeMap::<SpendLock, LockBalance>::new();
        for (record, spender) in &update.spent {
            batch.delete_cf(&utxos, utxo_key(record.lock(), record.outpoint()));
            batch.put_cf(
                &history,
                event_key(
                    record.lock(),
                    head.height,
                    LockEventKind::Spent,
                    record.outpoint(),
                ),
                event_value(record, LockEventKind::Spent, *spender),
            );
            batch.put_cf(
                &history,
                by_height_key(head.height, LockEventKind::Spent, record.outpoint()),
                by_height_value(record.lock(), head.height, head.height),
            );
            let balance = self.cached_balance(&mut balances, record.lock())?;
            balance.atoms = balance
                .atoms
                .checked_sub(record.amount())
                .ok_or(LockIndexError::BalanceUnderflow)?;
            balance.utxos = balance
                .utxos
                .checked_sub(1)
                .ok_or(LockIndexError::BalanceUnderflow)?;
        }
        self.stage_created(
            &mut batch,
            &mut balances,
            &update.created,
            Some(head.height),
        )?;
        stage_balances(&mut batch, &meta, balances);
        batch.put_cf(&meta, HEAD_KEY, encode_head(head));
        self.db.write(batch)?;
        self.hold_state_history_for_index(Some(head.height));
        Ok(())
    }

    /// Retires at most `maximum` old address events.
    /// Live unspent outputs stay. The address index reports its own changes boundary separately
    /// from the shared transaction-query floor, including after an index rebuild.
    pub fn retire_lock_history_below(
        &self,
        below: u64,
        maximum: usize,
    ) -> Result<usize, LockIndexError> {
        Ok(self
            .retire_lock_history(below, maximum, false)?
            .unwrap_or_default())
    }

    pub(super) fn try_retire_lock_history_below(
        &self,
        below: u64,
        maximum: usize,
    ) -> Result<Option<usize>, LockIndexError> {
        self.retire_lock_history(below, maximum, true)
    }

    fn retire_lock_history(
        &self,
        below: u64,
        maximum: usize,
        background: bool,
    ) -> Result<Option<usize>, LockIndexError> {
        if maximum == 0 {
            return Ok(Some(0));
        }
        let _index = if background {
            match self.lock_index_mutation.try_lock() {
                Ok(guard) => guard,
                Err(TryLockError::WouldBlock) => return Ok(None),
                Err(TryLockError::Poisoned(_)) => return Err(StoreError::Corrupt.into()),
            }
        } else {
            self.lock_index_mutation
                .lock()
                .map_err(|_| StoreError::Corrupt)?
        };
        let Some(mut plan) = self.prepare_lock_history_retirement(below, maximum)? else {
            return Ok(Some(0));
        };
        let _install = if background {
            let Some(guard) = self
                .try_history_retirement_lock()
                .map_err(|_| StoreError::Corrupt)?
            else {
                return Ok(None);
            };
            guard
        } else {
            self.install_lock.lock().map_err(|_| StoreError::Corrupt)?
        };
        if plan.retired > 0 {
            self.stage_compact_history_floor(&mut plan.batch, plan.query_floor)?;
        }
        if background {
            self.write_unsynced(plan.batch)?;
        } else {
            self.write_sync(plan.batch)?;
        }
        Ok(Some(plan.retired))
    }

    fn prepare_lock_history_retirement(
        &self,
        below: u64,
        maximum: usize,
    ) -> Result<Option<LockHistoryRetirement>, LockIndexError> {
        // A seed without a published head can still insert earlier keys.
        let Some(head) = self.lock_index_head()? else {
            return Ok(None);
        };
        let below = below.min(head.height.saturating_add(1));
        let end = history_height_bound(below);
        let meta = self.cf(schema::CF_INDEX_META)?;
        let cursor = self.db.get_cf(&meta, RETIRE_FROM_KEY)?;
        if cursor
            .as_ref()
            .is_some_and(|key| key.len() != BY_HEIGHT_KEY_BYTES || key.first() != Some(&BY_HEIGHT))
        {
            return Err(LockIndexError::Malformed);
        }
        let start = cursor.as_deref().unwrap_or(&[BY_HEIGHT]);
        if below == 0 || start >= end.as_slice() {
            return Ok(None);
        }

        let column = self.cf(schema::CF_LOCK_HISTORY)?;
        let mut options = ReadOptions::default();
        options.fill_cache(false);
        options.set_iterate_upper_bound(end.to_vec());
        let mut batch = WriteBatch::default();
        let mut retired = 0_usize;
        let mut query_floor = 0;
        let mut last = None;
        for entry in self
            .db
            .iterator_cf_opt(
                &column,
                options,
                IteratorMode::From(start, Direction::Forward),
            )
            .take(maximum)
        {
            let (key, value) = entry?;
            let (kind, outpoint) = decode_by_height_key(&key)?;
            let height = decode_height(&key[1..9])?;
            let (lock, event_height) = decode_by_height_value(&key, &value)?;
            batch.delete_cf(&column, event_key(lock, event_height, kind, outpoint));
            batch.delete_cf(&column, &key);
            retired += 1;
            query_floor = query_floor.max(height.saturating_add(1));
            last = Some(key);
        }
        if retired == 0
            && let Some(cursor) = &cursor
            && below.saturating_sub(decode_height(&cursor[1..9])?) < EMPTY_RETIREMENT_STEP
        {
            return Ok(None);
        }
        let next = if retired == maximum {
            next_history_key(last.ok_or(LockIndexError::Malformed)?)?
        } else {
            end.to_vec().into_boxed_slice()
        };
        batch.put_cf(&meta, RETIRE_FROM_KEY, next);
        if retired > 0 {
            let previous = self
                .db
                .get_cf(&meta, CHANGES_FROM_KEY)?
                .map(|bytes| decode_height(&bytes))
                .transpose()?
                .unwrap_or(0);
            batch.put_cf(&meta, CHANGES_FROM_KEY, below.max(previous).to_be_bytes());
        }
        Ok(Some(LockHistoryRetirement {
            batch,
            retired,
            query_floor,
        }))
    }

    /// Writes part of the UTXO set a new index starts from; the last chunk sets the head.
    pub fn seed_lock_index(
        &self,
        head: LockIndexHead,
        records: &[UtxoRecord],
        last_chunk: bool,
    ) -> Result<(), LockIndexError> {
        let _index = self
            .lock_index_mutation
            .lock()
            .map_err(|_| StoreError::Corrupt)?;
        if let Some(current) = self.lock_index_head()? {
            return Err(LockIndexError::NotContiguous {
                current: Some(current.height),
                next: head.height,
            });
        }
        let meta = self.cf(schema::CF_INDEX_META)?;
        let mut batch = WriteBatch::default();
        let mut balances = BTreeMap::new();
        // A genesis seed captures the entire initial state.
        // A later seed lacks spent outputs, so indexed changes begin after it.
        let genesis = head.height == 0;
        self.stage_created(&mut batch, &mut balances, records, genesis.then_some(0))?;
        stage_balances(&mut batch, &meta, balances);
        if last_chunk {
            let from = if genesis {
                0
            } else {
                head.height.saturating_add(1)
            };
            batch.put_cf(&meta, CHANGES_FROM_KEY, from.to_be_bytes());
            batch.put_cf(&meta, HEAD_KEY, encode_head(head));
        }
        self.db.write(batch)?;
        if last_chunk {
            self.hold_state_history_for_index(Some(head.height));
        }
        Ok(())
    }

    pub fn reset_lock_index(&self) -> Result<(), LockIndexError> {
        let _index = self
            .lock_index_mutation
            .lock()
            .map_err(|_| StoreError::Corrupt)?;
        let mut batch = WriteBatch::default();
        let everything = (&[0_u8][..], &RANGE_END[..]);
        batch.delete_range_cf(
            &self.cf(schema::CF_UTXO_BY_LOCK)?,
            everything.0,
            everything.1,
        );
        batch.delete_range_cf(
            &self.cf(schema::CF_LOCK_HISTORY)?,
            everything.0,
            everything.1,
        );
        batch.delete_range_cf(
            &self.cf(schema::CF_INDEX_META)?,
            &b"lock-index/"[..],
            META_RANGE_END,
        );
        self.db.write(batch)?;
        self.hold_state_history_for_index(None);
        Ok(())
    }

    pub fn lock_index_read(&self) -> Result<LockIndexRead<'_>, LockIndexError> {
        self.require_address_index()?;
        let snapshot = self.db.snapshot();
        let head = snapshot
            .get_cf(&self.cf(schema::CF_INDEX_META)?, HEAD_KEY)?
            .map(|bytes| decode_head(&bytes))
            .transpose()?;
        Ok(LockIndexRead {
            store: self,
            snapshot,
            head,
        })
    }

    pub fn lock_balance(
        &self,
        lock: SpendLock,
    ) -> Result<(Option<LockIndexHead>, LockBalance), LockIndexError> {
        let view = self.lock_index_read()?;
        Ok((view.head(), view.balance(lock)?))
    }

    /// Unspent outputs of one lock in outpoint order, after `after` when given.
    pub fn lock_utxos(
        &self,
        lock: SpendLock,
        after: Option<OutPoint>,
        limit: usize,
    ) -> Result<LockPage<UtxoRecord>, LockIndexError> {
        self.require_address_index()?;
        if limit == 0 || limit > MAX_LOCK_INDEX_PAGE {
            return Err(LockIndexError::PageLimit);
        }
        let snapshot = self.db.snapshot();
        let head = snapshot
            .get_cf(&self.cf(schema::CF_INDEX_META)?, HEAD_KEY)?
            .map(|bytes| decode_head(&bytes))
            .transpose()?;
        let start = match after {
            Some(outpoint) => utxo_key(lock, outpoint),
            None => lock.as_bytes().to_vec(),
        };
        let mut items = Vec::with_capacity(limit);
        let mut more = false;
        let column = self.cf(schema::CF_UTXO_BY_LOCK)?;
        for entry in snapshot.iterator_cf(&column, IteratorMode::From(&start, Direction::Forward)) {
            let (key, value) = entry?;
            if !key.starts_with(lock.as_bytes()) {
                break;
            }
            if after.is_some() && key.as_ref() == start.as_slice() {
                continue;
            }
            if items.len() == limit {
                more = true;
                break;
            }
            items.push(decode_utxo(lock, &key, &value)?);
        }
        Ok(LockPage { head, items, more })
    }

    /// Every output the cut at `height` created or spent, or `None` when the index does not
    /// hold that cut in full.
    pub fn lock_changes_at(&self, height: u64) -> Result<Option<Vec<LockEvent>>, LockIndexError> {
        self.require_address_index()?;
        let snapshot = self.db.snapshot();
        let meta = self.cf(schema::CF_INDEX_META)?;
        let Some(head) = snapshot
            .get_cf(&meta, HEAD_KEY)?
            .map(|bytes| decode_head(&bytes))
            .transpose()?
        else {
            return Ok(None);
        };
        let Some(from) = snapshot
            .get_cf(&meta, CHANGES_FROM_KEY)?
            .map(|bytes| decode_height(&bytes))
            .transpose()?
        else {
            return Ok(None);
        };
        if height < from || height > head.height {
            return Ok(None);
        }
        let column = self.cf(schema::CF_LOCK_HISTORY)?;
        let mut prefix = vec![BY_HEIGHT];
        prefix.extend_from_slice(&height.to_be_bytes());
        let mut events = Vec::new();
        for entry in snapshot.iterator_cf(&column, IteratorMode::From(&prefix, Direction::Forward))
        {
            let (key, value) = entry?;
            if !key.starts_with(&prefix) {
                break;
            }
            let (kind, outpoint) = decode_by_height_key(&key)?;
            let (lock, event_height) = decode_by_height_value(&key, &value)?;
            let event = event_key(lock, event_height, kind, outpoint);
            let stored = snapshot
                .get_cf(&column, &event)?
                .ok_or(LockIndexError::Malformed)?;
            events.push(decode_event(lock, &event, &stored)?);
        }
        Ok(Some(events))
    }

    /// The first cut the index holds in full; what an address did before it is gone from here or
    /// never came here. `None` until the index holds anything.
    pub fn lock_changes_from(&self) -> Result<Option<u64>, LockIndexError> {
        self.require_address_index()?;
        self.db
            .get_cf(&self.cf(schema::CF_INDEX_META)?, CHANGES_FROM_KEY)?
            .map(|bytes| decode_height(&bytes))
            .transpose()
    }

    /// History of one lock from newest to oldest, strictly before `before` when given.
    pub fn lock_history(
        &self,
        lock: SpendLock,
        before: Option<LockEventCursor>,
        limit: usize,
    ) -> Result<LockPage<LockEvent>, LockIndexError> {
        self.lock_index_read()?.history(lock, before, limit)
    }
}

impl LockIndexRead<'_> {
    pub fn head(&self) -> Option<LockIndexHead> {
        self.head
    }

    pub fn changes_from(&self) -> Result<Option<u64>, LockIndexError> {
        self.snapshot
            .get_cf(&self.store.cf(schema::CF_INDEX_META)?, CHANGES_FROM_KEY)?
            .map(|bytes| decode_height(&bytes))
            .transpose()
    }

    pub fn balance(&self, lock: SpendLock) -> Result<LockBalance, LockIndexError> {
        Ok(self
            .snapshot
            .get_cf(&self.store.cf(schema::CF_INDEX_META)?, balance_key(lock))?
            .map(|bytes| decode_balance(&bytes))
            .transpose()?
            .unwrap_or_default())
    }

    pub fn history(
        &self,
        lock: SpendLock,
        before: Option<LockEventCursor>,
        limit: usize,
    ) -> Result<LockPage<LockEvent>, LockIndexError> {
        if limit == 0 || limit > MAX_LOCK_INDEX_PAGE {
            return Err(LockIndexError::PageLimit);
        }
        let start = match before {
            Some(cursor) => event_key(lock, cursor.height, cursor.kind, cursor.outpoint),
            None => {
                let mut key = lock.as_bytes().to_vec();
                key.extend_from_slice(&[0xff; EVENT_KEY_BYTES - SPEND_LOCK_BYTES]);
                key
            }
        };
        let mut items = Vec::with_capacity(limit);
        let mut more = false;
        let column = self.store.cf(schema::CF_LOCK_HISTORY)?;
        for entry in self
            .snapshot
            .iterator_cf(&column, IteratorMode::From(&start, Direction::Reverse))
        {
            let (key, value) = entry?;
            if !key.starts_with(lock.as_bytes()) {
                break;
            }
            if before.is_some() && key.as_ref() == start.as_slice() {
                continue;
            }
            if items.len() == limit {
                more = true;
                break;
            }
            items.push(decode_event(lock, &key, &value)?);
        }
        Ok(LockPage {
            head: self.head,
            items,
            more,
        })
    }
}

impl TraiDagStore {
    /// Stages created outputs; with `by_height`, also as changes of the cut at that height.
    fn stage_created(
        &self,
        batch: &mut WriteBatch,
        balances: &mut BTreeMap<SpendLock, LockBalance>,
        records: &[UtxoRecord],
        by_height: Option<u64>,
    ) -> Result<(), LockIndexError> {
        let utxos = self.cf(schema::CF_UTXO_BY_LOCK)?;
        let history = self.cf(schema::CF_LOCK_HISTORY)?;
        for record in records {
            batch.put_cf(
                &utxos,
                utxo_key(record.lock(), record.outpoint()),
                utxo_value(record),
            );
            batch.put_cf(
                &history,
                event_key(
                    record.lock(),
                    record.created_finalized_height(),
                    LockEventKind::Received,
                    record.outpoint(),
                ),
                event_value(record, LockEventKind::Received, None),
            );
            if let Some(height) = by_height {
                batch.put_cf(
                    &history,
                    by_height_key(height, LockEventKind::Received, record.outpoint()),
                    by_height_value(record.lock(), record.created_finalized_height(), height),
                );
            }
            let balance = self.cached_balance(balances, record.lock())?;
            balance.atoms = balance
                .atoms
                .checked_add(record.amount())
                .ok_or(LockIndexError::BalanceOverflow)?;
            balance.utxos = balance
                .utxos
                .checked_add(1)
                .ok_or(LockIndexError::BalanceOverflow)?;
        }
        Ok(())
    }

    fn cached_balance<'a>(
        &self,
        balances: &'a mut BTreeMap<SpendLock, LockBalance>,
        lock: SpendLock,
    ) -> Result<&'a mut LockBalance, LockIndexError> {
        match balances.entry(lock) {
            std::collections::btree_map::Entry::Occupied(slot) => Ok(slot.into_mut()),
            std::collections::btree_map::Entry::Vacant(slot) => {
                let stored = self
                    .db
                    .get_cf(&self.cf(schema::CF_INDEX_META)?, balance_key(lock))?
                    .map(|bytes| decode_balance(&bytes))
                    .transpose()?
                    .unwrap_or_default();
                Ok(slot.insert(stored))
            }
        }
    }
}

/// The height the address index applied last, read once when the store opens.
pub(super) fn stored_lock_index_height(db: &rocksdb::DB) -> Option<u64> {
    let meta = db.cf_handle(schema::CF_INDEX_META)?;
    let bytes = db.get_cf(&meta, HEAD_KEY).ok()??;
    decode_head(&bytes).ok().map(|head| head.height)
}

fn stage_balances(
    batch: &mut WriteBatch,
    meta: &std::sync::Arc<rocksdb::BoundColumnFamily<'_>>,
    balances: BTreeMap<SpendLock, LockBalance>,
) {
    for (lock, balance) in balances {
        if balance.utxos == 0 && balance.atoms == 0 {
            batch.delete_cf(meta, balance_key(lock));
        } else {
            let mut value = Vec::with_capacity(BALANCE_BYTES);
            value.extend_from_slice(&balance.atoms.to_be_bytes());
            value.extend_from_slice(&balance.utxos.to_be_bytes());
            batch.put_cf(meta, balance_key(lock), value);
        }
    }
}

fn outpoint_bytes(outpoint: OutPoint) -> [u8; OUTPOINT_BYTES] {
    let mut bytes = [0_u8; OUTPOINT_BYTES];
    bytes[..48].copy_from_slice(outpoint.transaction_id.as_bytes());
    bytes[48..].copy_from_slice(&outpoint.output_index.to_be_bytes());
    bytes
}

fn decode_outpoint(bytes: &[u8]) -> Result<OutPoint, LockIndexError> {
    let transaction_id: [u8; 48] = bytes
        .get(..48)
        .and_then(|slice| slice.try_into().ok())
        .ok_or(LockIndexError::Malformed)?;
    let index: [u8; 4] = bytes
        .get(48..OUTPOINT_BYTES)
        .and_then(|slice| slice.try_into().ok())
        .ok_or(LockIndexError::Malformed)?;
    Ok(OutPoint {
        transaction_id: Hash384(transaction_id),
        output_index: u32::from_be_bytes(index),
    })
}

fn utxo_key(lock: SpendLock, outpoint: OutPoint) -> Vec<u8> {
    let mut key = Vec::with_capacity(UTXO_KEY_BYTES);
    key.extend_from_slice(lock.as_bytes());
    key.extend_from_slice(&outpoint_bytes(outpoint));
    key
}

fn utxo_value(record: &UtxoRecord) -> Vec<u8> {
    let mut value = Vec::with_capacity(UTXO_VALUE_BYTES);
    value.extend_from_slice(&record.amount().to_be_bytes());
    value.extend_from_slice(&record.created_finalized_height().to_be_bytes());
    value.push(record.source().as_byte());
    value
}

fn decode_record_value(
    lock: SpendLock,
    outpoint: OutPoint,
    value: &[u8],
) -> Result<UtxoRecord, LockIndexError> {
    if value.len() < UTXO_VALUE_BYTES {
        return Err(LockIndexError::Malformed);
    }
    let amount = u128::from_be_bytes(value[..16].try_into().expect("checked length"));
    let height = u64::from_be_bytes(value[16..24].try_into().expect("checked length"));
    let source = UtxoSource::from_byte(value[24])?;
    Ok(UtxoRecord::new(outpoint, amount, lock, height, source)?)
}

fn decode_utxo(lock: SpendLock, key: &[u8], value: &[u8]) -> Result<UtxoRecord, LockIndexError> {
    if key.len() != UTXO_KEY_BYTES || value.len() != UTXO_VALUE_BYTES {
        return Err(LockIndexError::Malformed);
    }
    decode_record_value(lock, decode_outpoint(&key[SPEND_LOCK_BYTES..])?, value)
}

fn event_key(lock: SpendLock, height: u64, kind: LockEventKind, outpoint: OutPoint) -> Vec<u8> {
    let mut key = Vec::with_capacity(EVENT_KEY_BYTES);
    key.extend_from_slice(lock.as_bytes());
    key.extend_from_slice(&height.to_be_bytes());
    key.push(kind as u8);
    key.extend_from_slice(&outpoint_bytes(outpoint));
    key
}

fn by_height_key(height: u64, kind: LockEventKind, outpoint: OutPoint) -> Vec<u8> {
    let mut key = Vec::with_capacity(BY_HEIGHT_KEY_BYTES);
    key.push(BY_HEIGHT);
    key.extend_from_slice(&height.to_be_bytes());
    key.push(kind as u8);
    key.extend_from_slice(&outpoint_bytes(outpoint));
    key
}

fn history_height_bound(height: u64) -> [u8; BY_HEIGHT_KEY_BYTES] {
    let mut key = [0; BY_HEIGHT_KEY_BYTES];
    key[0] = BY_HEIGHT;
    key[1..9].copy_from_slice(&height.to_be_bytes());
    key
}

fn next_history_key(mut key: Box<[u8]>) -> Result<Box<[u8]>, LockIndexError> {
    for byte in key.iter_mut().rev() {
        let (next, carry) = byte.overflowing_add(1);
        *byte = next;
        if !carry {
            return Ok(key);
        }
    }
    Err(LockIndexError::Malformed)
}

/// The lock and the height of its event, which for a created output is the height it carries.
fn decode_by_height_key(key: &[u8]) -> Result<(LockEventKind, OutPoint), LockIndexError> {
    if key.len() != BY_HEIGHT_KEY_BYTES || key[0] != BY_HEIGHT {
        return Err(LockIndexError::Malformed);
    }
    let kind = match key[9] {
        0 => LockEventKind::Received,
        1 => LockEventKind::Spent,
        _ => return Err(LockIndexError::Malformed),
    };
    Ok((kind, decode_outpoint(&key[10..])?))
}

fn decode_height(bytes: &[u8]) -> Result<u64, LockIndexError> {
    Ok(u64::from_be_bytes(
        bytes.try_into().map_err(|_| LockIndexError::Malformed)?,
    ))
}

fn balance_key(lock: SpendLock) -> Vec<u8> {
    let mut key = Vec::with_capacity(BALANCE_PREFIX.len() + SPEND_LOCK_BYTES);
    key.extend_from_slice(BALANCE_PREFIX);
    key.extend_from_slice(lock.as_bytes());
    key
}

fn decode_balance(bytes: &[u8]) -> Result<LockBalance, LockIndexError> {
    if bytes.len() != BALANCE_BYTES {
        return Err(LockIndexError::Malformed);
    }
    Ok(LockBalance {
        atoms: u128::from_be_bytes(bytes[..16].try_into().expect("checked length")),
        utxos: u64::from_be_bytes(bytes[16..].try_into().expect("checked length")),
    })
}

#[cfg(test)]
#[path = "tests/state/lock_index/retirement.rs"]
mod retirement_tests;

fn encode_head(head: LockIndexHead) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(HEAD_BYTES);
    bytes.extend_from_slice(&head.height.to_be_bytes());
    bytes.extend_from_slice(head.cut_id.as_bytes());
    bytes.extend_from_slice(head.state_root.as_bytes());
    bytes
}

fn decode_head(bytes: &[u8]) -> Result<LockIndexHead, LockIndexError> {
    if bytes.len() != HEAD_BYTES {
        return Err(LockIndexError::Malformed);
    }
    Ok(LockIndexHead {
        height: u64::from_be_bytes(bytes[..8].try_into().expect("checked length")),
        cut_id: Hash384(bytes[8..56].try_into().expect("checked length")),
        state_root: Hash384(bytes[56..].try_into().expect("checked length")),
    })
}
