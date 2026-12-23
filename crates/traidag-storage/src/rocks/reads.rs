use super::*;

/// Keys past this many are looked up in parts on several threads. A lookup of a stored node waits
/// for the device, one read after another on its thread; a cut of a few thousand nodes on a slow
/// disk spends seconds on one thread, and the parts let those reads overlap.
const KEYS_PER_LOOKUP_THREAD: usize = 1_024;

/// State nodes of a cut not written again because the store held them byte for byte.
#[derive(Clone, Copy, Debug, Default)]
pub(in crate::rocks) struct HeldNodes {
    pub(in crate::rocks) nodes: usize,
    pub(in crate::rocks) bytes: usize,
}

/// What a column holds under the key of a record about to be written.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::rocks) enum Stored {
    Absent,
    /// The record's own bytes.
    Same,
    /// Other bytes, which an immutable record must never overwrite.
    Other,
}
/// The threads one batch of lookups takes at most.
pub(in crate::rocks) const LOOKUP_THREADS: usize = 8;

/// `look_up` over `items` in parts on up to `threads` threads, the answers in input order. A part
/// whose thread cannot start is looked up here.
pub(in crate::rocks) fn looked_up_in_parts<T: Sync, A: Send>(
    items: &[T],
    threads: usize,
    look_up: impl Fn(&[T]) -> Result<Vec<A>, StoreError> + Sync,
) -> Result<Vec<A>, StoreError> {
    let parts = items
        .len()
        .div_ceil(KEYS_PER_LOOKUP_THREAD)
        .clamp(1, threads.max(1));
    if parts == 1 {
        return look_up(items);
    }
    let size = items.len().div_ceil(parts);
    let look_up = &look_up;
    let purpose = tenrai_traidag::read_purpose::read_purpose();
    std::thread::scope(|scope| {
        let workers = items
            .chunks(size)
            .map(|part| {
                std::thread::Builder::new()
                    .spawn_scoped(scope, move || {
                        tenrai_traidag::read_purpose::set_thread_read_purpose(purpose);
                        look_up(part)
                    })
                    .map_err(|_| part)
            })
            .collect::<Vec<_>>();
        let mut answers = Vec::with_capacity(items.len());
        for worker in workers {
            answers.extend(match worker {
                Ok(worker) => worker
                    .join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic))?,
                Err(part) => look_up(part)?,
            });
        }
        Ok(answers)
    })
}

/// Runs `first` here and `second` on a thread of its own, or `second` after `first` when no
/// thread starts.
pub(in crate::rocks) fn side_by_side<A, B: Send>(
    first: impl FnOnce() -> A,
    second: impl FnOnce() -> B + Send,
) -> (A, B) {
    let second = std::sync::Mutex::new(Some(second));
    let take = || {
        second
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    };
    let purpose = tenrai_traidag::read_purpose::read_purpose();
    std::thread::scope(|scope| {
        let spawned = std::thread::Builder::new().spawn_scoped(scope, || {
            tenrai_traidag::read_purpose::set_thread_read_purpose(purpose);
            take().map(|second| second())
        });
        let first = first();
        let second = match spawned {
            Ok(handle) => handle
                .join()
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic)),
            Err(_) => None,
        };
        let second = second
            .or_else(|| take().map(|second| second()))
            .expect("the second part ran on its thread or here");
        (first, second)
    })
}

impl TraiDagStore {
    /// Gets one column's values in one RocksDB batch and unmasks them in input order.
    pub(crate) fn get_values(
        &self,
        column: &'static str,
        keys: &[&[u8]],
    ) -> Result<Vec<Option<Vec<u8>>>, StoreError> {
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        let column_handle = self.cf(column)?;
        let key_refs: Vec<&[u8]> = keys.to_vec();
        let raw = self
            .db
            .batched_multi_get_cf(&column_handle, &key_refs, false);
        let mut values = Vec::with_capacity(keys.len());
        for (key, value) in keys.iter().copied().zip(raw) {
            values.push(self.unmask_value(column, key, value?.map(|value| value.to_vec()))?);
        }
        Ok(values)
    }

    /// Whether the column holds another value under the key of one of the records, looked up
    /// in parts on up to `threads` threads.
    pub(in crate::rocks) fn state_records_clash(
        &self,
        column: &'static str,
        records: &[StateWrite],
        threads: usize,
    ) -> Result<bool, StoreError> {
        Ok(self
            .state_records_stored(column, records, threads)?
            .contains(&Stored::Other))
    }

    /// What the column holds under each record's key, looked up in parts on up to `threads`
    /// threads, in the order of the records.
    pub(in crate::rocks) fn state_records_stored(
        &self,
        column: &'static str,
        records: &[StateWrite],
        threads: usize,
    ) -> Result<Vec<Stored>, StoreError> {
        #[cfg(feature = "measurement")]
        let (started, check) = (
            std::time::Instant::now(),
            std::sync::Mutex::new(self.clash_check_view(column, records)),
        );
        let stored = looked_up_in_parts(records, threads, |part| {
            #[cfg(feature = "measurement")]
            let probe = super::clash_probe::Probe::start();
            let stored = self.records_stored(column, part)?;
            #[cfg(feature = "measurement")]
            {
                // The part is counted before the shared tally is locked, so threads only
                // wait for one another to append.
                let found_cached = (column == schema::CF_STATE_NODE).then(|| {
                    self.nodes().held_count(
                        part.iter()
                            .zip(&stored)
                            .filter(|(_, stored)| **stored != Stored::Absent)
                            .map(|(record, _)| record.key()),
                    )
                });
                let measured = probe.finish(part.len(), &stored, found_cached);
                check
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .add(measured);
            }
            Ok(stored)
        })?;
        #[cfg(feature = "measurement")]
        check
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .log(column, started.elapsed());
        Ok(stored)
    }

    /// The node cache's view of the checked keys before the lookups: held now, counted exactly,
    /// and a hint of how many it may have taken in once.
    #[cfg(feature = "measurement")]
    fn clash_check_view(
        &self,
        column: &'static str,
        records: &[StateWrite],
    ) -> super::clash_probe::Check {
        if column != schema::CF_STATE_NODE {
            return super::clash_probe::Check::default();
        }
        let (held, seen_hint) = self
            .nodes()
            .held_and_seen(records.iter().map(StateWrite::key));
        super::clash_probe::Check::new(Some(held), seen_hint)
    }

    /// What the column holds under the key of each record.
    fn records_stored(
        &self,
        column: &'static str,
        records: &[StateWrite],
    ) -> Result<Vec<Stored>, StoreError> {
        let keys = records
            .iter()
            .map(|record| record.key().0)
            .collect::<Vec<_>>();
        let key_refs = keys.iter().map(|key| key.as_slice()).collect::<Vec<_>>();
        let values = self.get_values(column, &key_refs)?;
        Ok(records
            .iter()
            .zip(values)
            .map(|(record, existing)| match existing {
                None => Stored::Absent,
                Some(existing) if existing.as_slice() == record.value() => Stored::Same,
                Some(_) => Stored::Other,
            })
            .collect())
    }

    /// Stages one value, framing only the local column families selected for masking.
    pub(crate) fn put_value(
        &self,
        batch: &mut WriteBatch,
        column: &'static str,
        key: &[u8],
        value: &[u8],
    ) -> Result<(), StoreError> {
        let column_handle = self.cf(column)?;
        if let Some(values) = self.masked_values.as_ref().filter(|_| masks_column(column)) {
            batch.put_cf(
                &column_handle,
                key,
                values
                    .frame_value(column, key, value)
                    .map_err(StoreError::from)?,
            );
        } else {
            batch.put_cf(&column_handle, key, value);
        }
        Ok(())
    }

    pub(in crate::rocks) fn frame_state_nodes(
        &self,
        records: &[StateWrite],
    ) -> Result<Option<Vec<Vec<u8>>>, StoreError> {
        let Some(values) = self.masked_values.as_ref() else {
            return Ok(None);
        };
        let frames = looked_up_in_parts(records, 2, |part| {
            part.iter()
                .map(|record| {
                    Self::frame_state_node(values, record.key().as_bytes(), record.value())
                })
                .collect()
        })?;
        Ok(Some(frames))
    }

    /// Stages the state nodes of a cut, except those `held` marks as stored byte for byte.
    pub(in crate::rocks) fn stage_state_nodes(
        &self,
        batch: &mut WriteBatch,
        records: &[StateWrite],
        frames: Option<&[Vec<u8>]>,
        held: Option<&[bool]>,
    ) -> Result<HeldNodes, StoreError> {
        let column = self.cf(schema::CF_STATE_NODE)?;
        let held = held.filter(|held| held.len() == records.len());
        let mut skipped = HeldNodes::default();
        let mut stage = |index: usize, record: &StateWrite, bytes: &[u8]| {
            if held.is_some_and(|held| held[index]) {
                skipped.nodes += 1;
                skipped.bytes += record.value().len();
            } else {
                batch.put_cf(&column, record.key().as_bytes(), bytes);
            }
        };
        match (frames, self.masked_values.is_some()) {
            (Some(frames), true) if frames.len() == records.len() => {
                for (index, (record, frame)) in records.iter().zip(frames).enumerate() {
                    stage(index, record, frame);
                }
            }
            (None, false) => {
                for (index, record) in records.iter().enumerate() {
                    stage(index, record, record.value());
                }
            }
            _ => return Err(StoreError::LocalMaskedValue),
        }
        Ok(skipped)
    }

    fn frame_state_node(
        values: &LocalMaskedValues,
        key: &[u8],
        value: &[u8],
    ) -> Result<Vec<u8>, StoreError> {
        values
            .frame_state_node(key, value)
            .map_err(StoreError::from)
    }

    #[cfg(test)]
    pub(in crate::rocks) fn put_state_node(
        &self,
        batch: &mut WriteBatch,
        key: &[u8],
        value: &[u8],
    ) -> Result<(), StoreError> {
        let column = self.cf(schema::CF_STATE_NODE)?;
        let Some(values) = self.masked_values.as_ref() else {
            batch.put_cf(&column, key, value);
            return Ok(());
        };
        let framed = Self::frame_state_node(values, key, value)?;
        batch.put_cf(&column, key, framed);
        Ok(())
    }

    /// Returns the exact bytes a staged value occupies after optional local framing.
    pub(crate) fn stored_value_len(
        &self,
        column: &'static str,
        logical_len: usize,
    ) -> Result<usize, StoreError> {
        self.masked_values
            .as_ref()
            .filter(|_| masks_column(column))
            .map(|values| values.framed_len(logical_len).map_err(StoreError::from))
            .unwrap_or(Ok(logical_len))
    }

    pub(super) fn unmask_value(
        &self,
        column: &'static str,
        key: &[u8],
        value: Option<Vec<u8>>,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        let Some(value) = value else {
            return Ok(None);
        };
        let Some(values) = self.masked_values.as_ref().filter(|_| masks_column(column)) else {
            return Ok(Some(value));
        };
        Ok(Some(
            values
                .unframe_value(column, key, &value)
                .map_err(StoreError::from)?,
        ))
    }

    pub(super) fn assert_genesis_descriptor(
        &self,
        genesis: GenesisDescriptor,
    ) -> Result<(), StoreError> {
        self.assert_identity(StoreIdentity::from_genesis(genesis)?)?;

        let meta = self.cf(CF_META)?;
        let anchor = self
            .db
            .get_cf(&meta, install::GENESIS_HEAD_KEY)?
            .ok_or(StoreError::GenesisHeadMissing)?;
        FinalizedHead::decode_record(&anchor).map_err(|_| StoreError::GenesisHeadMalformed)?;
        if anchor.as_slice() != genesis.head_record() {
            return Err(StoreError::GenesisHeadMismatch);
        }

        let current = self
            .db
            .get_cf(&meta, install::FINALIZED_HEAD_KEY)?
            .ok_or(StoreError::FinalizedHeadMissing)?;
        let current = FinalizedHead::decode_record(&current)
            .map_err(|_| StoreError::FinalizedHeadMalformed)?;
        if current.height() == 0 && current.encode().as_slice() != anchor.as_slice() {
            return Err(StoreError::FinalizedHeadGenesisMismatch);
        }
        if current.chain_id() != genesis.chain_id() {
            return Err(StoreError::FinalizedHeadChainId);
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn initialize(&self, genesis: Option<GenesisDescriptor>) -> Result<(), StoreError> {
        let meta = self.cf(CF_META)?;
        if self
            .db
            .iterator_cf(&meta, rocksdb::IteratorMode::Start)
            .next()
            .is_some()
        {
            return Err(StoreError::Corrupt);
        }

        let mut batch = WriteBatch::default();
        self.append_local_mask_metadata(&mut batch)?;
        batch.put_cf(&meta, META_SCHEMA, SCHEMA_VERSION);
        batch.put_cf(&meta, META_CHAIN_ID, self.identity.chain_id().as_bytes());
        batch.put_cf(
            &meta,
            META_GENESIS_HASH,
            self.identity.genesis_hash().as_bytes(),
        );
        batch.put_cf(
            &meta,
            META_PARAMS_HASH,
            self.identity.params_hash().as_bytes(),
        );
        if let Some(genesis) = genesis {
            batch.put_cf(&meta, install::GENESIS_HEAD_KEY, genesis.head_record());
            batch.put_cf(&meta, install::FINALIZED_HEAD_KEY, genesis.head_record());
            let checkpoint = ArchiveVerificationCheckpoint::new(
                self.identity,
                FinalizedHead::decode_record(genesis.head_record())
                    .map_err(|_| StoreError::FinalizedHeadMalformed)?,
            )?;
            batch.put_cf(
                &meta,
                archive_checkpoint::ARCHIVE_VERIFICATION_CHECKPOINT_KEY,
                checkpoint.encode(),
            );
        }
        self.write_sync(batch)
    }

    pub(super) fn meta(&self, key: &[u8]) -> Result<Vec<u8>, StoreError> {
        self.db
            .get_cf(&self.cf(CF_META)?, key)?
            .ok_or(StoreError::Corrupt)
    }

    pub(super) fn read_hash(&self, key: &[u8]) -> Result<Hash384, StoreError> {
        let bytes: [u8; 48] = self
            .meta(key)?
            .as_slice()
            .try_into()
            .map_err(|_| StoreError::Corrupt)?;
        Ok(Hash384(bytes))
    }

    pub(super) fn cf(
        &self,
        name: &'static str,
    ) -> Result<Arc<rocksdb::BoundColumnFamily<'_>>, StoreError> {
        self.db
            .cf_handle(name)
            .ok_or(StoreError::MissingColumnFamily(name))
    }

    #[cfg(test)]
    pub(super) fn cf_by_name(&self, name: &str) -> Option<Arc<rocksdb::BoundColumnFamily<'_>>> {
        self.db.cf_handle(name)
    }

    /// Appends to the log without waiting for the disk. A journal record only has to be on disk
    /// before the message it protects leaves the node; `sync_logged` then waits once for all of
    /// them. A crash can only lose the newest records, so what remains stays consistent.
    pub(crate) fn write_logged(&self, batch: WriteBatch) -> Result<(), StoreError> {
        let result = self.db.write(batch);
        // An error may follow a visible WAL or memtable write.
        // Sync again before publishing an idempotent retry.
        self.logged.store(true, Ordering::Release);
        result?;
        Ok(())
    }

    /// `write_logged`, unless RocksDB would first slow the write down or stop it, as it does while
    /// compactions fall behind: then nothing is written and `false` comes back, so a writer that
    /// holds a lock others wait for can let go of it instead of waiting there.
    pub(crate) fn write_logged_unless_slowed(&self, batch: WriteBatch) -> Result<bool, StoreError> {
        let mut options = WriteOptions::default();
        options.set_no_slowdown(true);
        match self.db.write_opt(batch, &options) {
            Ok(()) => {
                self.logged.store(true, Ordering::Release);
                Ok(true)
            }
            Err(error) if error.kind() == rocksdb::ErrorKind::Incomplete => Ok(false),
            Err(error) => {
                self.logged.store(true, Ordering::Release);
                Err(error.into())
            }
        }
    }

    /// Puts every logged record on disk.
    #[track_caller]
    pub fn sync_logged(&self) -> Result<(), StoreError> {
        let requested = std::time::Instant::now();
        let _guard = self
            .durability_lock
            .lock()
            .map_err(|_| StoreError::DurabilityLockPoisoned)?;
        let started = std::time::Instant::now();
        let wait = started.duration_since(requested);
        if !self.logged.swap(false, Ordering::AcqRel) {
            self.note_slow_sync(
                wait,
                std::time::Duration::ZERO,
                std::panic::Location::caller(),
            );
            return Ok(());
        }
        self.flush_wal_holding(wait, started)
    }

    /// Syncs outstanding background writes outside their install lock.
    #[track_caller]
    pub(super) fn sync_unsynced(&self) -> Result<(), StoreError> {
        let target = self.unsynced_through.load(Ordering::Acquire);
        if self.durable_through.load(Ordering::Acquire) >= target {
            return Ok(());
        }
        let requested = std::time::Instant::now();
        let _guard = self
            .durability_lock
            .lock()
            .map_err(|_| StoreError::DurabilityLockPoisoned)?;
        let started = std::time::Instant::now();
        if self.durable_through.load(Ordering::Acquire) >= target {
            return Ok(());
        }
        self.logged.store(false, Ordering::Release);
        self.flush_wal_holding(started.duration_since(requested), started)
    }

    /// Syncs the log while the caller holds the durability lock and has cleared `logged`.
    #[track_caller]
    fn flush_wal_holding(
        &self,
        wait: std::time::Duration,
        started: std::time::Instant,
    ) -> Result<(), StoreError> {
        let covered = self.db.latest_sequence_number();
        let synced =
            durability_test_hook().and_then(|()| self.db.flush_wal(true).map_err(StoreError::from));
        if let Err(error) = synced {
            self.logged.store(true, Ordering::Release);
            return Err(error);
        }
        self.durable_through.fetch_max(covered, Ordering::AcqRel);
        self.note_slow_sync(wait, started.elapsed(), std::panic::Location::caller());
        Ok(())
    }

    /// Whether logged records need another `sync_logged` or synced write.
    /// A false value may mean that a barrier is in flight; it is not a durability guarantee.
    pub fn has_logged_records(&self) -> bool {
        self.logged.load(Ordering::Acquire)
    }

    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn before_durable_write_for_test(hook: impl FnOnce() -> Result<(), StoreError> + 'static) {
        DURABILITY_TEST_HOOK.with(|slot| assert!(slot.replace(Some(Box::new(hook))).is_none()));
    }

    #[track_caller]
    pub(crate) fn write_sync(&self, batch: WriteBatch) -> Result<(), StoreError> {
        let requested = std::time::Instant::now();
        let guard = self
            .durability_lock
            .lock()
            .map_err(|_| StoreError::DurabilityLockPoisoned)?;
        self.write_sync_holding(batch, requested, guard)
    }

    /// Defers before a background write when another writer owns the durability lock.
    #[track_caller]
    pub(super) fn try_write_sync(&self, batch: WriteBatch) -> Result<bool, StoreError> {
        let requested = std::time::Instant::now();
        let guard = match self.durability_lock.try_lock() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::WouldBlock) => return Ok(false),
            Err(std::sync::TryLockError::Poisoned(_)) => {
                return Err(StoreError::DurabilityLockPoisoned);
            }
        };
        self.write_sync_holding(batch, requested, guard)?;
        Ok(true)
    }

    /// Defers replayable work while a sync is active or RocksDB throttles writes.
    pub(super) fn try_write_unsynced(&self, batch: WriteBatch) -> Result<bool, StoreError> {
        match self.durability_lock.try_lock() {
            Ok(guard) => drop(guard),
            Err(std::sync::TryLockError::WouldBlock) => return Ok(false),
            Err(std::sync::TryLockError::Poisoned(_)) => {
                return Err(StoreError::DurabilityLockPoisoned);
            }
        }
        let mut options = WriteOptions::default();
        options.set_no_slowdown(true);
        match self.db.write_opt(batch, &options) {
            Ok(()) => {
                self.note_unsynced();
                Ok(true)
            }
            Err(error) if error.kind() == rocksdb::ErrorKind::Incomplete => Ok(false),
            Err(error) => {
                self.note_unsynced();
                Err(error.into())
            }
        }
    }

    /// Writes a replayable batch for the shared `sync_unsynced` barrier.
    pub(super) fn write_unsynced(&self, batch: WriteBatch) -> Result<(), StoreError> {
        let written = self.db.write(batch);
        self.note_unsynced();
        written?;
        Ok(())
    }

    /// A failed write may still be visible, so it waits for the barrier too.
    fn note_unsynced(&self) {
        self.unsynced_through
            .fetch_max(self.db.latest_sequence_number(), Ordering::AcqRel);
    }

    /// Include lock wait in the write latency that throttles background reads.
    pub(super) fn note_slow_sync(
        &self,
        wait: std::time::Duration,
        took: std::time::Duration,
        at: &std::panic::Location<'_>,
    ) {
        if wait.saturating_add(took) >= SLOW_SYNC_WRITE {
            self.slow_syncs.note();
            tracing::debug!(
                millis = took.as_millis(),
                durability_wait_ms = wait.as_millis(),
                %at,
                "durable write was slow"
            );
        }
    }

    #[track_caller]
    fn write_sync_holding(
        &self,
        batch: WriteBatch,
        requested: std::time::Instant,
        _guard: std::sync::MutexGuard<'_, ()>,
    ) -> Result<(), StoreError> {
        let started = std::time::Instant::now();
        // A synced write covers earlier WAL entries. An empty batch needs an explicit flush.
        self.logged.swap(false, Ordering::AcqRel);
        if batch.is_empty() {
            return self.flush_wal_holding(started.duration_since(requested), started);
        }
        let mut options = WriteOptions::default();
        options.set_sync(true);
        let covered = self.db.latest_sequence_number();
        let synced = durability_test_hook()
            .and_then(|()| self.db.write_opt(batch, &options).map_err(StoreError::from));
        if let Err(error) = synced {
            // A failed write can already be visible.
            // An idempotent retry must still pass a durability barrier.
            self.logged.store(true, Ordering::Release);
            return Err(error);
        }
        self.durable_through.fetch_max(covered, Ordering::AcqRel);
        self.note_slow_sync(
            started.duration_since(requested),
            started.elapsed(),
            std::panic::Location::caller(),
        );
        Ok(())
    }
}

#[cfg(any(test, feature = "test-support"))]
pub(super) type DurabilityTestHook = Box<dyn FnOnce() -> Result<(), StoreError>>;

/// The failing sync a test asked for; outside tests every sync goes ahead.
fn durability_test_hook() -> Result<(), StoreError> {
    #[cfg(any(test, feature = "test-support"))]
    run_durability_test_hook()?;
    Ok(())
}

#[cfg(any(test, feature = "test-support"))]
fn run_durability_test_hook() -> Result<(), StoreError> {
    let hook = DURABILITY_TEST_HOOK.with(|cell| cell.borrow_mut().take());
    match hook {
        Some(hook) => hook(),
        None => Ok(()),
    }
}
