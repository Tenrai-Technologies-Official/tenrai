use super::*;
use checkpoint::Build;
use tenrai_traidag::{FinalizedHead, GenesisDescriptor, RuleSchedule};

impl TraiDagStore {
    /// One bounded maintenance pass. A legacy index is never public before its sorted keys
    /// rebuild a certified root; the installer covers all later cuts in the same atomic write.
    pub fn maintain_private_nullifier_keys(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
    ) -> Result<NullifierKeyMaintenance, NullifierKeyIndexError> {
        let guard = self
            .acquire_install_lock()
            .map_err(|_| StoreError::DurabilityLockPoisoned)?;
        let finalized = self
            .finalized_state_locked(&guard, genesis, rules)
            .map_err(|_| NullifierKeyIndexError::Malformed)?;
        let head = finalized.head();
        let mut stored = self.get_value(schema::CF_RETENTION, BUILD_KEY)?;
        let ready = self.get_value(schema::CF_RETENTION, TSP2_NULLIFIER_KEYS_READY_KEY)?;
        if stored.is_none() && ready.is_some() {
            let ready = Ready::decode(ready.as_deref().expect("present ready bytes"))?;
            if ready.through == head.height() {
                return Ok(NullifierKeyMaintenance::Ready);
            }
        }
        if ready.is_none() {
            stored = None;
        }
        let mut build = match stored {
            Some(bytes) => Build::decode(&bytes)?,
            None => {
                let root = finalized
                    .tsp2_values()
                    .map_err(|_| NullifierKeyIndexError::Malformed)?
                    .map(|values| values.permanent_nullifier_root())
                    .unwrap_or(
                        Tsp2NullifierKeyRootCheck::default()
                            .root()
                            .map_err(|_| NullifierKeyIndexError::Malformed)?,
                    );
                let floor = self
                    .recovered_snapshot_marker()
                    .map_err(|_| NullifierKeyIndexError::Malformed)?
                    .map(|marker| {
                        FinalizedHead::decode_record(&marker.head_record())
                            .map(|head| head.height())
                            .map_err(|_| NullifierKeyIndexError::Malformed)
                    })
                    .transpose()?
                    .unwrap_or(0);
                let build = Build {
                    phase: 1,
                    floor,
                    target: head.height(),
                    root,
                    raw_after: None,
                    key_after: None,
                    frontier: Tsp2NullifierKeyRootCheck::default(),
                };
                let mut batch = WriteBatch::default();
                batch.put_cf(
                    &self.cf(schema::CF_RETENTION)?,
                    TSP2_NULLIFIER_KEYS_READY_KEY,
                    Ready {
                        floor,
                        through: head.height(),
                    }
                    .encode(),
                );
                batch.put_cf(&self.cf(schema::CF_RETENTION)?, BUILD_KEY, build.encode());
                self.write_sync(batch)?;
                build
            }
        };
        if build.phase == 3 {
            return Ok(NullifierKeyMaintenance::Unavailable);
        }
        if build.target > head.height() {
            return Err(NullifierKeyIndexError::Malformed);
        }
        let mut batch = WriteBatch::default();
        let finished = match build.phase {
            1 => self.backfill_nullifier_rows(&mut build, &mut batch)?,
            2 => self.verify_nullifier_keys(&mut build)?,
            _ => return Err(NullifierKeyIndexError::Malformed),
        };
        if finished && build.phase == 2 {
            if build
                .frontier
                .root()
                .map_err(|_| NullifierKeyIndexError::Malformed)?
                != build.root
            {
                build.phase = 3;
                batch.put_cf(&self.cf(schema::CF_RETENTION)?, BUILD_KEY, build.encode());
                self.write_sync(batch)?;
                return Err(NullifierKeyIndexError::RootMismatch);
            }
            let ready = self
                .get_value(schema::CF_RETENTION, TSP2_NULLIFIER_KEYS_READY_KEY)?
                .as_deref()
                .map(Ready::decode)
                .transpose()?
                .ok_or(NullifierKeyIndexError::Unavailable)?;
            if ready.through != head.height() {
                return Err(NullifierKeyIndexError::Unavailable);
            }
            batch.delete_cf(&self.cf(schema::CF_RETENTION)?, BUILD_KEY);
            self.write_sync(batch)?;
            return Ok(NullifierKeyMaintenance::Ready);
        }
        batch.put_cf(&self.cf(schema::CF_RETENTION)?, BUILD_KEY, build.encode());
        self.write_sync(batch)?;
        Ok(NullifierKeyMaintenance::Building)
    }

    pub(super) fn backfill_nullifier_rows(
        &self,
        build: &mut Build,
        batch: &mut WriteBatch,
    ) -> Result<bool, NullifierKeyIndexError> {
        let rows = self.cf(schema::CF_TSP2_NULLIFIER)?;
        let index = self.cf(schema::CF_TSP2_NULLIFIER_KEYS)?;
        let start = build.raw_after.unwrap_or([0; 9]);
        let mut reads = ReadOptions::default();
        reads.fill_cache(false);
        let mut scanned = 0;
        for entry in
            self.db
                .iterator_cf_opt(&rows, reads, IteratorMode::From(&start, Direction::Forward))
        {
            let (key, raw) = entry.map_err(StoreError::from)?;
            let key: [u8; 9] = key.as_ref().try_into().map_err(|_| StoreError::Corrupt)?;
            if build.raw_after == Some(key) {
                continue;
            }
            let height = u64::from_be_bytes(key[..8].try_into().map_err(|_| StoreError::Corrupt)?);
            if height > build.target {
                break;
            }
            let raw = raw.as_ref().try_into().map_err(|_| StoreError::Corrupt)?;
            let nullifier =
                Tsp2NoteNullifier::from_hash384(Hash384(raw)).map_err(|_| StoreError::Corrupt)?;
            let index_key = index_key(Tsp2NullifierKeyRootCheck::key_of(nullifier));
            let valid_from = height.max(build.floor);
            let old = self
                .db
                .get_cf(&index, &index_key)
                .map_err(StoreError::from)?;
            let old = old
                .as_deref()
                .map(|raw| {
                    <[u8; 8]>::try_from(raw)
                        .map(u64::from_be_bytes)
                        .map_err(|_| StoreError::Corrupt)
                })
                .transpose()?;
            if old.is_none_or(|old| old > valid_from) {
                batch.put_cf(&index, index_key, valid_from.to_be_bytes());
            }
            build.raw_after = Some(key);
            scanned += 1;
            if scanned == MAX_SCANNED_KEYS {
                return Ok(false);
            }
        }
        build.phase = 2;
        // Verify staged keys on the next pass, once the batch is durable.
        Ok(false)
    }

    pub(super) fn verify_nullifier_keys(
        &self,
        build: &mut Build,
    ) -> Result<bool, NullifierKeyIndexError> {
        let column = self.cf(schema::CF_TSP2_NULLIFIER_KEYS)?;
        let start = index_key(build.key_after.unwrap_or(Hash384::ZERO));
        let mut reads = ReadOptions::default();
        reads.fill_cache(false);
        let mut scanned = 0;
        for entry in self.db.iterator_cf_opt(
            &column,
            reads,
            IteratorMode::From(&start, Direction::Forward),
        ) {
            let (key, raw) = entry.map_err(StoreError::from)?;
            if !key.starts_with(TSP2_NULLIFIER_KEYS_PREFIX) {
                break;
            }
            let key = decode_key(&key)?;
            if build.key_after == Some(key) {
                continue;
            }
            let height: [u8; 8] = raw.as_ref().try_into().map_err(|_| StoreError::Corrupt)?;
            if u64::from_be_bytes(height) <= build.target {
                build
                    .frontier
                    .insert_keys(&[key])
                    .map_err(|_| NullifierKeyIndexError::Malformed)?;
            }
            build.key_after = Some(key);
            scanned += 1;
            if scanned == MAX_SCANNED_KEYS {
                return Ok(false);
            }
        }
        Ok(true)
    }
}
