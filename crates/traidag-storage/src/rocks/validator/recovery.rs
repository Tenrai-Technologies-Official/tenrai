use super::{
    BackgroundWrites, META_CHAIN_ID, META_GENESIS_HASH, StoreError, TraiDagStore,
    availability_signer_safety::{
        AVAILABILITY_SIGNER_SAFETY_LAYOUT_META_KEY, VIEW_FLOOR_KEY_PREFIX,
    },
    install::{FINALITY_HALT_KEY, FINALIZED_HEAD_KEY},
    schema,
    voted_work::{CLOSED_THROUGH_KEY, USAGE_PREFIX, newest_voted_height},
};
use rocksdb::{DB, Options, WriteBatch};
use std::{
    path::Path,
    sync::{Arc, atomic::Ordering},
};
use tenrai_primitives::Hash384;
use tenrai_traidag::{DecodedFinalizedHeadRecord, FinalizedHead, GenesisDescriptor, RuleSchedule};

const JOURNALS: [&str; 7] = [
    schema::CF_SIGNER_SAFETY,
    schema::CF_AVAILABILITY_SIGNER_SAFETY,
    schema::CF_PROPOSER_SAFETY,
    schema::CF_VALIDATOR_OUTBOX,
    schema::CF_VALIDATOR_PREPARED_PROPOSAL,
    schema::CF_WORK_LOCAL,
    schema::CF_SAFETY_EVIDENCE,
];
const TRANSFER_BATCH_BYTES: usize = 8 << 20;

impl TraiDagStore {
    /// Reads the stopped predecessor's persisted target without opening its chain state. A halted
    /// predecessor has none to offer: it stays as it is.
    pub fn validator_recovery_head(
        path: &Path,
        genesis: GenesisDescriptor,
    ) -> Result<DecodedFinalizedHeadRecord, StoreError> {
        let db = open_predecessor(path)?;
        let metadata = db
            .cf_handle(schema::CF_META)
            .ok_or(StoreError::MissingColumnFamily(schema::CF_META))?;
        if db.get_cf(&metadata, META_CHAIN_ID)?.as_deref() != Some(genesis.chain_id().as_bytes()) {
            return Err(StoreError::WrongChainId);
        }
        if db.get_cf(&metadata, META_GENESIS_HASH)?.as_deref()
            != Some(genesis.genesis_id().as_bytes())
        {
            return Err(StoreError::WrongGenesis);
        }
        if halted(&db)? {
            return Err(StoreError::ValidatorRecoveryHalted);
        }
        let bytes = db
            .get_cf(&metadata, FINALIZED_HEAD_KEY)?
            .ok_or(StoreError::FinalizedHeadMissing)?;
        FinalizedHead::decode_record(&bytes).map_err(|_| StoreError::FinalizedHeadMalformed)
    }

    /// Checks the predecessor under the node's data-directory lease.
    pub fn holds_validator_recovery_state(path: &Path) -> Result<bool, StoreError> {
        let db = open_predecessor(path)?;
        for name in JOURNALS.into_iter().chain([schema::CF_META]) {
            let column = db
                .cf_handle(name)
                .ok_or(StoreError::MissingColumnFamily(name))?;
            let mut rows = db.iterator_cf(&column, rocksdb::IteratorMode::Start);
            if name != schema::CF_META {
                if rows.next().transpose()?.is_some() {
                    return Ok(true);
                }
                continue;
            }
            for row in rows {
                let (key, _) = row?;
                if key.as_ref() != CLOSED_THROUGH_KEY && journal_metadata(&key) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Copies intact journal records into an inactive store at the same certified head or at a
    /// certified head past it. Every signing record moves, so a slot signed before stays refused
    /// and records above the old head keep binding the key. Custody of voted work ends once the
    /// cut of its height is installed: what lies at or below the new head stays behind, and the
    /// replacement is closed through that head. A halted predecessor is refused before anything
    /// moves. The caller holds the node's lease and keeps the predecessor until this succeeds.
    pub fn transfer_validator_recovery_state(
        &self,
        predecessor: &Path,
        mask_key: [u8; 32],
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
    ) -> Result<(), StoreError> {
        let db = open_predecessor(predecessor)?;
        if halted(&db)? {
            return Err(StoreError::ValidatorRecoveryHalted);
        }
        let masked_values = Self::load_masked_values(&db, mask_key)?;
        let source = Self::from_open_database(
            Arc::new(db),
            self.identity,
            Some(Arc::new(masked_values)),
            BackgroundWrites::Buffered,
        );
        source.assert_identity(self.identity)?;
        let head = self
            .finalized_head(genesis, rules)
            .map_err(|_| StoreError::ValidatorRecoveryHead)?;
        let previous = source
            .db
            .get_cf(&source.cf(schema::CF_META)?, FINALIZED_HEAD_KEY)?
            .ok_or(StoreError::ValidatorRecoveryHead)?;
        let previous_height = FinalizedHead::decode_record(&previous)
            .map_err(|_| StoreError::ValidatorRecoveryHead)?
            .height();
        if previous.as_slice() != head.encode().as_slice() && previous_height >= head.height() {
            return Err(StoreError::ValidatorRecoveryHead);
        }
        // Custody closed above the new head would refuse the replacement's next opening.
        if closed_through(&source)?.max(closed_through(self)?) > head.height() {
            return Err(StoreError::ValidatorRecoveryConflict);
        }
        let closed = head.height();

        let mut batch = WriteBatch::default();
        let mut remaining = 0_u64;
        for name in JOURNALS.into_iter().chain([schema::CF_META]) {
            let column = source.cf(name)?;
            for row in source.db.iterator_cf(&column, rocksdb::IteratorMode::Start) {
                let (key, bytes) = row?;
                if !carried(name, &key, head.height()) {
                    continue;
                }
                remaining = remaining
                    .checked_add(1)
                    .ok_or(StoreError::ValidatorRecoveryConflict)?;
                let expected = decode_record(&source, name, &key, &bytes)?;
                match self.get_value(name, &key)? {
                    Some(value) if value == expected => continue,
                    None => {}
                    Some(_) => return Err(StoreError::ValidatorRecoveryConflict),
                }
                self.put_value(&mut batch, name, &key, &expected)?;
                if batch.size_in_bytes() >= TRANSFER_BATCH_BYTES {
                    self.write_sync(std::mem::take(&mut batch))?;
                }
            }
        }
        self.put_value(
            &mut batch,
            schema::CF_META,
            CLOSED_THROUGH_KEY,
            &closed.to_be_bytes(),
        )?;
        self.write_sync(batch)?;
        self.sync_logged()?;

        for name in JOURNALS.into_iter().chain([schema::CF_META]) {
            let column = self.cf(name)?;
            for row in self.db.iterator_cf(&column, rocksdb::IteratorMode::Start) {
                let (key, bytes) = row?;
                if !carried(name, &key, head.height()) {
                    continue;
                }
                let copied = decode_record(self, name, &key, &bytes)?;
                if source.get_value(name, &key)?.as_deref() != Some(copied.as_slice()) {
                    return Err(StoreError::ValidatorRecoveryConflict);
                }
                remaining = remaining
                    .checked_sub(1)
                    .ok_or(StoreError::ValidatorRecoveryConflict)?;
            }
        }
        if remaining != 0 || closed_through(self)? != closed {
            return Err(StoreError::ValidatorRecoveryConflict);
        }
        self.voted_work_up_to
            .store(newest_voted_height(&self.db), Ordering::Release);
        Ok(())
    }

    /// Marks this store halted, as conflicting finality certificates would.
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn halt_finality_for_test(&self) -> Result<(), StoreError> {
        let mut batch = WriteBatch::default();
        batch.put_cf(
            &self.cf(schema::CF_META)?,
            FINALITY_HALT_KEY,
            super::install::FINALITY_HALT_VALUE,
        );
        self.write_sync(batch)
    }
}

fn open_predecessor(path: &Path) -> Result<DB, StoreError> {
    if !schema::validate_existing_layout(path)? {
        return Err(StoreError::UninitializedDirectory);
    }
    let native_path = super::database_path::existing(path)?;
    Ok(DB::open_cf_descriptors_read_only(
        &Options::default(),
        native_path.as_ref(),
        schema::descriptors(),
        false,
    )?)
}

fn journal_metadata(key: &[u8]) -> bool {
    // Continuity keys use their bare digest as the key.
    key.len() == Hash384::ZERO.as_bytes().len()
        || key == FINALITY_HALT_KEY
        || key == AVAILABILITY_SIGNER_SAFETY_LAYOUT_META_KEY
        || key.starts_with(VIEW_FLOOR_KEY_PREFIX)
        || key == CLOSED_THROUGH_KEY
        || key.starts_with(USAGE_PREFIX)
}

/// What moves to a replacement at `head`: the closed height is set on its own.
fn carried(name: &str, key: &[u8], head: u64) -> bool {
    if name == schema::CF_META && (!journal_metadata(key) || key == CLOSED_THROUGH_KEY) {
        return false;
    }
    !retired_custody(name, key, head)
}

/// Voted work and its usage count at a height the replacement has installed.
fn retired_custody(name: &str, key: &[u8], head: u64) -> bool {
    let height = if name == schema::CF_WORK_LOCAL {
        key.get(..8)
    } else if name == schema::CF_META {
        key.strip_prefix(USAGE_PREFIX)
    } else {
        None
    };
    height
        .and_then(|bytes| <[u8; 8]>::try_from(bytes).ok())
        .is_some_and(|height| u64::from_be_bytes(height) <= head)
}

fn closed_through(store: &TraiDagStore) -> Result<u64, StoreError> {
    store
        .get_value(schema::CF_META, CLOSED_THROUGH_KEY)?
        .map(|bytes| {
            <[u8; 8]>::try_from(bytes.as_slice())
                .map(u64::from_be_bytes)
                .map_err(|_| StoreError::ValidatorRecoveryConflict)
        })
        .transpose()
        .map(Option::unwrap_or_default)
}

fn halted(db: &DB) -> Result<bool, StoreError> {
    let metadata = db
        .cf_handle(schema::CF_META)
        .ok_or(StoreError::MissingColumnFamily(schema::CF_META))?;
    Ok(db.get_cf(&metadata, FINALITY_HALT_KEY)?.is_some())
}

fn decode_record(
    store: &TraiDagStore,
    name: &'static str,
    key: &[u8],
    bytes: &[u8],
) -> Result<Vec<u8>, StoreError> {
    store
        .unmask_value(name, key, Some(bytes.to_vec()))?
        .ok_or(StoreError::ValidatorRecoveryConflict)
}
