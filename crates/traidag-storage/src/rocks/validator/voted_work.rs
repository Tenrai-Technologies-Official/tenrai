use super::{StoreError, TraiDagStore, schema};
use rocksdb::{DB, Direction, IteratorMode, WriteBatch};
use std::{collections::BTreeMap, sync::atomic::Ordering};
use tenrai_primitives::Hash384;
use tenrai_traidag::tsp2::cut_items::Tsp2ItemId;
use tenrai_traidag::{WORK_HEADER_BYTES, WorkBody, WorkBodyLimits, WorkHeader};
use thiserror::Error;

const VOTED_WORK_KEY_BYTES: usize = 8 + 48;
/// A private item kept for a vote: the height, then the item's identifier. One byte longer than a
/// block's key, so both share the custody, its closed heights and its pruning by height, and each
/// kind's readers pass over the other.
const VOTED_PRIVATE_KEY_BYTES: usize = 8 + Tsp2ItemId::BYTES;
/// One cut runs at most four statements of about a megabyte and sixteen registrations; a height
/// keeps the items of several candidates, one for each view a validator voted in.
const MAX_VOTED_PRIVATE_BYTES: u64 = 64 * 1024 * 1024;
/// Sorts after every key, so a range up to it covers all of them.
const PAST_EVERY_KEY: [u8; VOTED_WORK_KEY_BYTES + 1] = [u8::MAX; VOTED_WORK_KEY_BYTES + 1];
pub(super) const USAGE_PREFIX: &[u8] = b"availability-voted-work-usage/v1/";
pub(super) const CLOSED_THROUGH_KEY: &[u8] = b"availability-voted-work-closed-through/v1";
/// Local custody policy, not a consensus admission limit. One current maximum
/// Testnet100 proposal is under 14 MiB; this holds at least eighteen such batches.
const MAX_VOTED_WORK_RECORDS: u64 = 65_536;
const MAX_VOTED_WORK_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Clone, Copy, Default)]
struct Usage {
    records: u64,
    bytes: u64,
}

impl Usage {
    fn add(
        &mut self,
        bytes: usize,
        maximum_records: u64,
        maximum_bytes: u64,
    ) -> Result<(), VotedWorkError> {
        self.records = self
            .records
            .checked_add(1)
            .ok_or(VotedWorkError::Capacity)?;
        self.bytes = self
            .bytes
            .checked_add(u64::try_from(bytes).map_err(|_| VotedWorkError::Capacity)?)
            .ok_or(VotedWorkError::Capacity)?;
        self.require_capacity(maximum_records, maximum_bytes)
    }

    fn require_capacity(
        self,
        maximum_records: u64,
        maximum_bytes: u64,
    ) -> Result<(), VotedWorkError> {
        if self.records > maximum_records || self.bytes > maximum_bytes {
            return Err(VotedWorkError::Capacity);
        }
        Ok(())
    }

    fn encode(self) -> [u8; 16] {
        let mut bytes = [0; 16];
        bytes[..8].copy_from_slice(&self.records.to_be_bytes());
        bytes[8..].copy_from_slice(&self.bytes.to_be_bytes());
        bytes
    }

    fn decode(bytes: &[u8]) -> Result<Self, VotedWorkError> {
        let bytes: &[u8; 16] = bytes.try_into().map_err(|_| VotedWorkError::Malformed)?;
        Ok(Self {
            records: u64::from_be_bytes(bytes[..8].try_into().expect("fixed word")),
            bytes: u64::from_be_bytes(bytes[8..].try_into().expect("fixed word")),
        })
    }
}

#[derive(Debug, Error)]
pub enum VotedWorkError {
    #[error("the availability custody lock was poisoned")]
    LockPoisoned,
    #[error(transparent)]
    Storage(#[from] StoreError),
    #[error(transparent)]
    Rocks(#[from] rocksdb::Error),
    #[error("work kept for an availability vote is malformed")]
    Malformed,
    #[error("work kept for an availability vote belongs to another chain")]
    WrongChain,
    #[error("the stored availability work conflicts with these bytes")]
    Conflict,
    #[error("the local availability custody budget is full; new work cannot be voted available")]
    Capacity,
    #[error("the availability custody height is already installed or retired")]
    ClosedHeight,
}

#[cfg(feature = "test-support")]
thread_local! {
    static VOTED_WORK_RETIREMENT_TEST_HOOK: std::cell::RefCell<Option<super::DurabilityTestHook>> =
        const { std::cell::RefCell::new(None) };
}

/// Work this validator voted available for. An availability certificate tells the committee
/// that a quorum holds the work, so it has to outlive a restart of that quorum; it is kept
/// until the cut of its height is installed.
impl TraiDagStore {
    /// A logged write: the vote's own journal record and this one reach the disk together,
    /// before the vote leaves.
    pub fn record_voted_work<'a>(
        &self,
        height: u64,
        works: impl IntoIterator<Item = (&'a WorkHeader, &'a WorkBody)>,
    ) -> Result<(), VotedWorkError> {
        self.record_voted_work_bounded(height, works, MAX_VOTED_WORK_RECORDS, MAX_VOTED_WORK_BYTES)
    }

    pub(super) fn record_voted_work_bounded<'a>(
        &self,
        height: u64,
        works: impl IntoIterator<Item = (&'a WorkHeader, &'a WorkBody)>,
        maximum_records: u64,
        maximum_bytes: u64,
    ) -> Result<(), VotedWorkError> {
        if height == 0 {
            return Err(VotedWorkError::Malformed);
        }
        let _guard = self
            .availability_journal_lock
            .lock()
            .map_err(|_| VotedWorkError::LockPoisoned)?;
        if height <= self.voted_work_closed_through()? {
            return Err(VotedWorkError::ClosedHeight);
        }
        let mut added = BTreeMap::new();
        let mut incoming = Usage::default();
        for (header, body) in works {
            if header.chain_id() != self.identity.chain_id() {
                return Err(VotedWorkError::WrongChain);
            }
            let body_bytes = body.encode();
            if header.parents_root() != body.parents_root()
                || header.payload_root() != body.payload_root()
                || usize::try_from(header.payload_length()).ok() != Some(body_bytes.len())
            {
                return Err(VotedWorkError::Malformed);
            }
            let mut value = header.encode().to_vec();
            value.extend_from_slice(&body_bytes);
            let key = voted_work_key(height, header.block_id());
            if let Some(existing) = added.get(&key) {
                if existing != &value {
                    return Err(VotedWorkError::Conflict);
                }
                continue;
            }
            if let Some(existing) = self.get_value(schema::CF_WORK_LOCAL, &key)? {
                if existing != value {
                    return Err(VotedWorkError::Conflict);
                }
                continue;
            }
            incoming.add(value.len(), maximum_records, maximum_bytes)?;
            added.insert(key, value);
        }
        // Retransmission of exact existing obligations remains available even at
        // the limit, and an empty availability outcome never consumes custody.
        if added.is_empty() {
            return Ok(());
        }
        let mut usage = self.voted_work_usage(height, maximum_records, maximum_bytes)?;
        for value in added.values() {
            usage.add(value.len(), maximum_records, maximum_bytes)?;
        }
        let mut batch = WriteBatch::default();
        for (key, value) in added {
            self.put_value(&mut batch, schema::CF_WORK_LOCAL, &key, &value)?;
        }
        batch.put_cf(
            &self.cf(schema::CF_META)?,
            usage_key(height),
            usage.encode(),
        );
        self.write_logged(batch)?;
        self.voted_work_up_to.fetch_max(height, Ordering::AcqRel);
        Ok(())
    }

    pub fn voted_work(
        &self,
        height: u64,
        limits: WorkBodyLimits,
    ) -> Result<Vec<(WorkHeader, WorkBody)>, VotedWorkError> {
        self.voted_work_bounded(height, limits, MAX_VOTED_WORK_RECORDS, MAX_VOTED_WORK_BYTES)
    }

    /// Serves one exact custody obligation without restoring a whole height into
    /// the finite work pool. Signed availability remains servable after eviction.
    pub fn voted_work_at(
        &self,
        height: u64,
        block_id: Hash384,
        limits: WorkBodyLimits,
    ) -> Result<Option<(WorkHeader, WorkBody)>, VotedWorkError> {
        let key = voted_work_key(height, block_id);
        let Some(value) = self.get_value(schema::CF_WORK_LOCAL, &key)? else {
            return Ok(None);
        };
        if value.len()
            > WORK_HEADER_BYTES
                .checked_add(limits.max_body_bytes)
                .ok_or(VotedWorkError::Capacity)?
        {
            return Err(VotedWorkError::Capacity);
        }
        let work = decode_voted_work(&key, &value, limits)?;
        if work.0.chain_id() != self.identity.chain_id() {
            return Err(VotedWorkError::WrongChain);
        }
        Ok(Some(work))
    }

    pub(super) fn voted_work_bounded(
        &self,
        height: u64,
        limits: WorkBodyLimits,
        maximum_records: u64,
        maximum_bytes: u64,
    ) -> Result<Vec<(WorkHeader, WorkBody)>, VotedWorkError> {
        let _guard = self
            .availability_journal_lock
            .lock()
            .map_err(|_| VotedWorkError::LockPoisoned)?;
        let column = self.cf(schema::CF_WORK_LOCAL)?;
        let prefix = height.to_be_bytes();
        let mut works = Vec::new();
        let mut usage = Usage::default();
        for item in self
            .db
            .iterator_cf(&column, IteratorMode::From(&prefix, Direction::Forward))
        {
            let (key, value) = item?;
            if !key.starts_with(&prefix) {
                break;
            }
            if key.len() == VOTED_PRIVATE_KEY_BYTES {
                continue;
            }
            let value = self
                .unmask_value(schema::CF_WORK_LOCAL, &key, Some(value.to_vec()))?
                .ok_or(VotedWorkError::Malformed)?;
            usage.add(value.len(), maximum_records, maximum_bytes)?;
            let work = decode_voted_work(&key, &value, limits)?;
            if work.0.chain_id() != self.identity.chain_id() {
                return Err(VotedWorkError::WrongChain);
            }
            works.push(work);
        }
        Ok(works)
    }

    /// Keeps the private items of a cut this validator votes for, before the vote leaves: once a
    /// quorum voted, the cut has to outlive a restart of every voter, and the items may be held
    /// nowhere else. They stay until the cut of their height is installed, as the work does.
    pub fn record_voted_private_items<'a>(
        &self,
        height: u64,
        items: impl IntoIterator<Item = &'a (Tsp2ItemId, Vec<u8>)>,
    ) -> Result<(), VotedWorkError> {
        if height == 0 {
            return Err(VotedWorkError::Malformed);
        }
        let _guard = self
            .availability_journal_lock
            .lock()
            .map_err(|_| VotedWorkError::LockPoisoned)?;
        if height <= self.voted_work_closed_through()? {
            return Err(VotedWorkError::ClosedHeight);
        }
        let mut kept = self.voted_private_bytes(height)?;
        let mut batch = WriteBatch::default();
        let mut added = BTreeMap::new();
        for (id, bytes) in items {
            let key = voted_private_key(height, *id);
            if let Some(existing) = added
                .get(&key)
                .cloned()
                .or(self.get_value(schema::CF_WORK_LOCAL, &key)?)
            {
                if existing != *bytes {
                    return Err(VotedWorkError::Conflict);
                }
                continue;
            }
            kept = u64::try_from(bytes.len())
                .ok()
                .and_then(|length| kept.checked_add(length))
                .filter(|kept| *kept <= MAX_VOTED_PRIVATE_BYTES)
                .ok_or(VotedWorkError::Capacity)?;
            self.put_value(&mut batch, schema::CF_WORK_LOCAL, &key, bytes)?;
            added.insert(key, bytes.clone());
        }
        if added.is_empty() {
            return Ok(());
        }
        self.write_logged(batch)?;
        self.voted_work_up_to.fetch_max(height, Ordering::AcqRel);
        Ok(())
    }

    /// The private items kept for votes at `height`.
    pub fn voted_private_items(
        &self,
        height: u64,
    ) -> Result<Vec<(Tsp2ItemId, Vec<u8>)>, VotedWorkError> {
        let _guard = self
            .availability_journal_lock
            .lock()
            .map_err(|_| VotedWorkError::LockPoisoned)?;
        let column = self.cf(schema::CF_WORK_LOCAL)?;
        let prefix = height.to_be_bytes();
        let mut items = Vec::new();
        for item in self
            .db
            .iterator_cf(&column, IteratorMode::From(&prefix, Direction::Forward))
        {
            let (key, value) = item?;
            if !key.starts_with(&prefix) {
                break;
            }
            if key.len() != VOTED_PRIVATE_KEY_BYTES {
                continue;
            }
            let id = <&[u8; Tsp2ItemId::BYTES]>::try_from(&key[8..])
                .ok()
                .and_then(Tsp2ItemId::from_bytes)
                .ok_or(VotedWorkError::Malformed)?;
            let value = self
                .unmask_value(schema::CF_WORK_LOCAL, &key, Some(value.to_vec()))?
                .ok_or(VotedWorkError::Malformed)?;
            items.push((id, value));
        }
        Ok(items)
    }

    /// Bytes the private items kept at `height` take on disk.
    fn voted_private_bytes(&self, height: u64) -> Result<u64, VotedWorkError> {
        let column = self.cf(schema::CF_WORK_LOCAL)?;
        let prefix = height.to_be_bytes();
        let mut kept = 0_u64;
        for item in self
            .db
            .iterator_cf(&column, IteratorMode::From(&prefix, Direction::Forward))
        {
            let (key, value) = item?;
            if !key.starts_with(&prefix) {
                break;
            }
            if key.len() == VOTED_PRIVATE_KEY_BYTES {
                kept = u64::try_from(value.len())
                    .ok()
                    .and_then(|length| kept.checked_add(length))
                    .ok_or(VotedWorkError::Capacity)?;
            }
        }
        Ok(kept)
    }

    /// Drops custody up to an installed height, atomically with its quota counters
    /// and closed-height boundary. A racing old writer cannot recreate it.
    pub fn prune_voted_work(&self, height: u64) -> Result<(), VotedWorkError> {
        let _guard = self
            .availability_journal_lock
            .lock()
            .map_err(|_| VotedWorkError::LockPoisoned)?;
        let up_to = self.voted_work_up_to.load(Ordering::Acquire);
        let closed_through = self.voted_work_closed_through()?;
        if up_to == 0 && height <= closed_through {
            return Ok(());
        }
        let mut batch = WriteBatch::default();
        // Only heights above the last closure can hold votes.
        // Start there to avoid overlapping tombstones and memtable fragmentation.
        let from = match closed_through {
            0 => Some(0),
            closed => closed.checked_add(1),
        };
        if let Some(from) = from.filter(|from| up_to != 0 && *from <= height) {
            let column = self.cf(schema::CF_WORK_LOCAL)?;
            let start = from.to_be_bytes();
            match height.checked_add(1) {
                Some(next) => batch.delete_range_cf(&column, start, next.to_be_bytes()),
                None => batch.delete_range_cf(&column, &start[..], &PAST_EVERY_KEY[..]),
            }
            let end = height
                .checked_add(1)
                .map(usage_key)
                .unwrap_or_else(past_usage_keys);
            batch.delete_range_cf(&self.cf(schema::CF_META)?, usage_key(from), end);
        }
        batch.put_cf(
            &self.cf(schema::CF_META)?,
            CLOSED_THROUGH_KEY,
            height.max(closed_through).to_be_bytes(),
        );
        #[cfg(feature = "test-support")]
        if let Some(before) = VOTED_WORK_RETIREMENT_TEST_HOOK.with(|hook| hook.take()) {
            before()?;
        }
        // After a crash, the durable head tells startup which custody to retire.
        self.write_unsynced(batch)?;
        if up_to <= height {
            let _ = self.voted_work_up_to.compare_exchange(
                up_to,
                0,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
        }
        Ok(())
    }

    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn before_voted_work_retirement_for_test(
        hook: impl FnOnce() -> Result<(), StoreError> + 'static,
    ) {
        VOTED_WORK_RETIREMENT_TEST_HOOK
            .with(|slot| assert!(slot.replace(Some(Box::new(hook))).is_none()));
    }

    /// Keeps only what votes at `height` kept, as after a restart or a snapshot install.
    pub fn keep_only_voted_work(&self, height: u64) -> Result<(), VotedWorkError> {
        let _guard = self
            .availability_journal_lock
            .lock()
            .map_err(|_| VotedWorkError::LockPoisoned)?;
        let closed_through = self.voted_work_closed_through()?;
        if height == 0 || height <= closed_through {
            return Err(VotedWorkError::ClosedHeight);
        }
        self.voted_work_up_to.fetch_max(height, Ordering::AcqRel);
        let column = self.cf(schema::CF_WORK_LOCAL)?;
        let mut batch = WriteBatch::default();
        batch.delete_range_cf(&column, [0_u8; 8], height.to_be_bytes());
        let meta = self.cf(schema::CF_META)?;
        batch.delete_range_cf(&meta, usage_key(0), usage_key(height));
        if let Some(next) = height.checked_add(1) {
            batch.delete_range_cf(&column, &next.to_be_bytes()[..], &PAST_EVERY_KEY[..]);
            batch.delete_range_cf(&meta, usage_key(next), past_usage_keys());
        }
        batch.put_cf(
            &meta,
            CLOSED_THROUGH_KEY,
            closed_through.max(height - 1).to_be_bytes(),
        );
        self.write_sync(batch)?;
        Ok(())
    }

    /// A store without its count is scanned with the same finite budget. Oversized
    /// custody stays on disk; a new vote cannot silently discard its obligations.
    fn voted_work_usage(
        &self,
        height: u64,
        maximum_records: u64,
        maximum_bytes: u64,
    ) -> Result<Usage, VotedWorkError> {
        if let Some(bytes) = self
            .db
            .get_cf(&self.cf(schema::CF_META)?, usage_key(height))?
        {
            let usage = Usage::decode(&bytes)?;
            usage.require_capacity(maximum_records, maximum_bytes)?;
            return Ok(usage);
        }
        let column = self.cf(schema::CF_WORK_LOCAL)?;
        let prefix = height.to_be_bytes();
        let mut usage = Usage::default();
        for item in self
            .db
            .iterator_cf(&column, IteratorMode::From(&prefix, Direction::Forward))
        {
            let (key, value) = item?;
            if !key.starts_with(&prefix) {
                break;
            }
            if key.len() == VOTED_PRIVATE_KEY_BYTES {
                continue;
            }
            if key.len() != VOTED_WORK_KEY_BYTES {
                return Err(VotedWorkError::Malformed);
            }
            let value = self
                .unmask_value(schema::CF_WORK_LOCAL, &key, Some(value.to_vec()))?
                .ok_or(VotedWorkError::Malformed)?;
            usage.add(value.len(), maximum_records, maximum_bytes)?;
        }
        Ok(usage)
    }

    fn voted_work_closed_through(&self) -> Result<u64, VotedWorkError> {
        self.db
            .get_cf(&self.cf(schema::CF_META)?, CLOSED_THROUGH_KEY)?
            .map(|bytes| {
                <[u8; 8]>::try_from(bytes.as_ref())
                    .map(u64::from_be_bytes)
                    .map_err(|_| VotedWorkError::Malformed)
            })
            .transpose()
            .map(|height| height.unwrap_or(0))
    }
}

fn usage_key(height: u64) -> Vec<u8> {
    [USAGE_PREFIX, &height.to_be_bytes()].concat()
}

fn past_usage_keys() -> Vec<u8> {
    [USAGE_PREFIX, &[u8::MAX; 9]].concat()
}

/// The height of the newest voted work on disk when the store opens, 0 when there is none. One
/// that cannot be read counts as the highest, so the next prune still runs.
pub(super) fn newest_voted_height(db: &DB) -> u64 {
    let Some(column) = db.cf_handle(schema::CF_WORK_LOCAL) else {
        return 0;
    };
    match db.iterator_cf(&column, IteratorMode::End).next() {
        None => 0,
        Some(Ok((key, _))) => key
            .get(..8)
            .and_then(|height| <[u8; 8]>::try_from(height).ok())
            .map_or(u64::MAX, u64::from_be_bytes),
        Some(Err(_)) => u64::MAX,
    }
}

fn voted_work_key(height: u64, block_id: Hash384) -> [u8; VOTED_WORK_KEY_BYTES] {
    let mut key = [0_u8; VOTED_WORK_KEY_BYTES];
    key[..8].copy_from_slice(&height.to_be_bytes());
    key[8..].copy_from_slice(block_id.as_bytes());
    key
}

fn voted_private_key(height: u64, id: Tsp2ItemId) -> [u8; VOTED_PRIVATE_KEY_BYTES] {
    let mut key = [0_u8; VOTED_PRIVATE_KEY_BYTES];
    key[..8].copy_from_slice(&height.to_be_bytes());
    key[8..].copy_from_slice(&id.encode());
    key
}

fn decode_voted_work(
    key: &[u8],
    value: &[u8],
    limits: WorkBodyLimits,
) -> Result<(WorkHeader, WorkBody), VotedWorkError> {
    if key.len() != VOTED_WORK_KEY_BYTES || value.len() < WORK_HEADER_BYTES {
        return Err(VotedWorkError::Malformed);
    }
    let header = WorkHeader::from_bytes(&value[..WORK_HEADER_BYTES])
        .map_err(|_| VotedWorkError::Malformed)?;
    let body = WorkBody::from_bytes(&value[WORK_HEADER_BYTES..], limits)
        .map_err(|_| VotedWorkError::Malformed)?;
    if header.block_id().as_bytes() != &key[8..] {
        return Err(VotedWorkError::Malformed);
    }
    Ok((header, body))
}
