use super::{StoreError, TraiDagStore, schema};
use crate::{
    FINALIZED_TRANSACTION_LOCATION_INDEX_BYTES, FinalizedTransactionRecord,
    FinalizedTransactionRecordError,
};
use rocksdb::{Direction, IteratorMode, WriteBatch};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use tenrai_primitives::Hash384;
use tenrai_traidag::DecodedFinalizedHeadRecord;
#[cfg(test)]
use tenrai_traidag::FinalizedHead;
use thiserror::Error;

use super::install::{CertifiedCutInstallError, FINALIZED_HEAD_KEY};

pub const MAX_FINALIZED_TRANSACTION_LOCATION_PAGE: usize = 256;
pub const MAX_FINALIZED_TRANSACTION_PRUNE_RECORDS: usize = 4_096;
const HEIGHT_INDEX_KEY_BYTES: usize = 8 + 48;
const LOCATION_SCAN_BUDGET: Duration = Duration::from_millis(200);
const MIN_SCANNED_LOCATIONS: usize = 64;
const LOCKED_SCAN_AFTER_COLLISIONS: usize = 4;

mod codec;

pub(super) struct PreparedTransactionLocationRecords {
    writes: Vec<TransactionLocationWrite>,
}

impl PreparedTransactionLocationRecords {
    fn new(writes: Vec<TransactionLocationWrite>) -> Self {
        Self { writes }
    }

    fn writes(&self) -> &[TransactionLocationWrite] {
        &self.writes
    }
}

struct TransactionLocationWrite {
    record: FinalizedTransactionRecord,
    replaced_height: Option<u64>,
    encoded: [u8; codec::COMPACT_BYTES],
}

impl TransactionLocationWrite {
    fn insert(record: FinalizedTransactionRecord, encoded: [u8; codec::COMPACT_BYTES]) -> Self {
        Self {
            record,
            replaced_height: None,
            encoded,
        }
    }

    fn replace(
        record: FinalizedTransactionRecord,
        replaced_height: u64,
        encoded: [u8; codec::COMPACT_BYTES],
    ) -> Self {
        Self {
            record,
            replaced_height: Some(replaced_height),
            encoded,
        }
    }

    fn record(&self) -> FinalizedTransactionRecord {
        self.record
    }

    fn replaced_height(&self) -> Option<u64> {
        self.replaced_height
    }
}

/// A bounded page from the finalized transaction-height index.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FinalizedTransactionLocationPage {
    records: Vec<FinalizedTransactionRecord>,
    next_after: Option<Hash384>,
}

impl FinalizedTransactionLocationPage {
    fn new(records: Vec<FinalizedTransactionRecord>, next_after: Option<Hash384>) -> Self {
        Self {
            records,
            next_after,
        }
    }

    pub fn records(&self) -> &[FinalizedTransactionRecord] {
        &self.records
    }

    pub const fn next_after(&self) -> Option<Hash384> {
        self.next_after
    }
}

/// Result of one deterministic transaction-location pruning batch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FinalizedTransactionPruneOutcome {
    pruned_records: usize,
    complete: bool,
}

pub(super) struct PreparedTransactionLocationPrune {
    batch: WriteBatch,
    query_floor: u64,
    scanned_head: Option<Vec<u8>>,
    outcome: FinalizedTransactionPruneOutcome,
}

impl FinalizedTransactionPruneOutcome {
    const NOTHING_LEFT: Self = Self {
        pruned_records: 0,
        complete: true,
    };

    pub const fn pruned_records(self) -> usize {
        self.pruned_records
    }

    /// No location below the requested height is left.
    pub const fn complete(self) -> bool {
        self.complete
    }
}

#[derive(Debug, Error)]
pub enum FinalizedTransactionLocationStoreError {
    #[error(transparent)]
    Retention(#[from] super::RetentionStoreError),
    #[error("transaction-location storage lock was poisoned")]
    LockPoisoned,
    #[error(transparent)]
    Storage(#[from] StoreError),
    #[error(transparent)]
    Rocks(#[from] rocksdb::Error),
    #[error(transparent)]
    Record(#[from] FinalizedTransactionRecordError),
    #[error(
        "finalized transaction-location page limit must be between one and {MAX_FINALIZED_TRANSACTION_LOCATION_PAGE}"
    )]
    PageLimit,
    #[error(
        "finalized transaction-location pruning limit must be between one and {MAX_FINALIZED_TRANSACTION_PRUNE_RECORDS}"
    )]
    PruneLimit,
    #[error("transaction-location primary key does not match its stored record")]
    PrimaryKeyMismatch,
    #[error("transaction-location height index key is malformed")]
    HeightIndexKey,
    #[error("transaction-location height index value is malformed")]
    HeightIndexValue,
    #[error("transaction-location height index points to a missing primary record")]
    PrimaryMissing,
    #[error("transaction-location height index does not match its primary record")]
    HeightIndexMismatch,
    #[error("transaction-location primary record has no matching height index")]
    HeightIndexMissing,
    #[error("transaction-location points to a missing finalized-height record")]
    FinalityHeightMissing,
    #[error("transaction-location does not match the finalized-height record")]
    FinalityHeightMismatch,
    #[error("transaction-location points to a missing verified-finality record")]
    FinalityMarkerMissing,
    #[error("transaction-location points to a malformed verified-finality record")]
    FinalityMarkerMalformed,
    #[error("transaction-location does not match its verified-finality record")]
    FinalityMarkerMismatch,
    #[error("transaction-location points to a missing cut-execution record")]
    ExecutionMissing,
    #[error("transaction-location points to a malformed cut-execution record")]
    ExecutionMalformed,
    #[error("transaction-location does not match its cut-execution record")]
    ExecutionMismatch,
    #[error("transaction-location work ordinal is outside its execution set")]
    WorkOrdinal,
}

impl TraiDagStore {
    /// Returns a durable terminal result after checking both local indexes.
    pub fn finalized_transaction_location(
        &self,
        transaction_id: Hash384,
    ) -> Result<Option<FinalizedTransactionRecord>, FinalizedTransactionLocationStoreError> {
        let mut reader = codec::Reader::new(self);
        let Some(record) = reader.read(transaction_id)? else {
            return Ok(None);
        };
        self.require_location_integrity(&mut reader, record)?;
        Ok(Some(record))
    }

    /// Lists current transaction statuses selected at one cut height in key order.
    pub fn finalized_transaction_locations_at_height(
        &self,
        height: u64,
        after: Option<Hash384>,
        limit: usize,
    ) -> Result<FinalizedTransactionLocationPage, FinalizedTransactionLocationStoreError> {
        if limit == 0 || limit > MAX_FINALIZED_TRANSACTION_LOCATION_PAGE {
            return Err(FinalizedTransactionLocationStoreError::PageLimit);
        }

        let mut reader = codec::Reader::new(self);
        let index = self.cf(schema::CF_TX_LOCATION_HEIGHT)?;
        let prefix = height.to_be_bytes();
        let mut start = prefix.to_vec();
        if let Some(cursor) = after {
            start.extend_from_slice(cursor.as_bytes());
        }
        let mut records = Vec::<FinalizedTransactionRecord>::with_capacity(limit);
        let mut next_after = None;
        for item in self.db.iterator_cf_opt(
            &index,
            reader.options(),
            IteratorMode::From(&start, Direction::Forward),
        ) {
            let (key, value) = item?;
            if !key.starts_with(&prefix) {
                break;
            }
            let transaction_id = transaction_id_from_height_key(height, &key)?;
            if after.is_some_and(|cursor| transaction_id <= cursor) {
                continue;
            }
            let record =
                self.require_indexed_location(&mut reader, transaction_id, height, &value)?;
            if records.len() == limit {
                next_after = records.last().map(|record| record.transaction_id());
                break;
            }
            records.push(record);
        }
        Ok(FinalizedTransactionLocationPage::new(records, next_after))
    }

    /// Deletes old auxiliary transaction locations. Archive nodes simply do not call this.
    pub fn prune_finalized_transaction_locations_before(
        &self,
        exclusive_height: u64,
        maximum_records: usize,
    ) -> Result<FinalizedTransactionPruneOutcome, FinalizedTransactionLocationStoreError> {
        validate_prune_limit(maximum_records)?;
        if exclusive_height == 0 {
            return Ok(FinalizedTransactionPruneOutcome::NOTHING_LEFT);
        }
        let _guard = self
            .install_lock
            .lock()
            .map_err(|_| FinalizedTransactionLocationStoreError::LockPoisoned)?;
        let Some(mut plan) =
            self.prepare_transaction_location_prune(exclusive_height, maximum_records, None)?
        else {
            return Ok(FinalizedTransactionPruneOutcome::NOTHING_LEFT);
        };
        self.stage_compact_history_floor(&mut plan.batch, plan.query_floor)?;
        self.write_sync(plan.batch)?;
        Ok(plan.outcome)
    }

    pub(super) fn try_prune_finalized_transaction_locations_before(
        &self,
        exclusive_height: u64,
        maximum_records: usize,
    ) -> Result<Option<FinalizedTransactionPruneOutcome>, FinalizedTransactionLocationStoreError>
    {
        validate_prune_limit(maximum_records)?;
        if exclusive_height == 0 {
            return Ok(Some(FinalizedTransactionPruneOutcome::NOTHING_LEFT));
        }
        if self.location_scan_collisions.load(Ordering::Acquire) >= LOCKED_SCAN_AFTER_COLLISIONS {
            let Some(_guard) = self
                .try_history_retirement_lock()
                .map_err(|_| FinalizedTransactionLocationStoreError::LockPoisoned)?
            else {
                return Ok(None);
            };
            let Some(plan) = self.prepare_transaction_location_prune(
                exclusive_height,
                maximum_records,
                Some(LOCATION_SCAN_BUDGET),
            )?
            else {
                self.location_scan_collisions.store(0, Ordering::Release);
                return Ok(Some(FinalizedTransactionPruneOutcome::NOTHING_LEFT));
            };
            return self.write_location_prune(plan);
        }
        let Some(plan) = self.prepare_transaction_location_prune(
            exclusive_height,
            maximum_records,
            Some(LOCATION_SCAN_BUDGET),
        )?
        else {
            return Ok(Some(FinalizedTransactionPruneOutcome::NOTHING_LEFT));
        };
        self.try_apply_transaction_location_prune(plan)
    }

    pub(super) fn try_apply_transaction_location_prune(
        &self,
        plan: PreparedTransactionLocationPrune,
    ) -> Result<Option<FinalizedTransactionPruneOutcome>, FinalizedTransactionLocationStoreError>
    {
        let Some(_guard) = self
            .try_history_retirement_lock()
            .map_err(|_| FinalizedTransactionLocationStoreError::LockPoisoned)?
        else {
            self.location_scan_collisions.fetch_add(1, Ordering::AcqRel);
            return Ok(None);
        };
        let head = self
            .db
            .get_cf(&self.cf(schema::CF_META)?, FINALIZED_HEAD_KEY)
            .map_err(StoreError::from)?;
        // Only installs add or replace locations, and each one moves the finalized head.
        if head != plan.scanned_head {
            self.location_scan_collisions.fetch_add(1, Ordering::AcqRel);
            return Ok(None);
        }
        self.write_location_prune(plan)
    }

    // The caller holds the install lock.
    fn write_location_prune(
        &self,
        mut plan: PreparedTransactionLocationPrune,
    ) -> Result<Option<FinalizedTransactionPruneOutcome>, FinalizedTransactionLocationStoreError>
    {
        self.stage_compact_history_floor(&mut plan.batch, plan.query_floor)?;
        if self.cut_store_busy() || !self.try_write_sync(plan.batch)? {
            return Ok(None);
        }
        self.location_scan_collisions.store(0, Ordering::Release);
        Ok(Some(plan.outcome))
    }

    pub(super) fn prepare_transaction_location_prune(
        &self,
        exclusive_height: u64,
        maximum_records: usize,
        budget: Option<Duration>,
    ) -> Result<Option<PreparedTransactionLocationPrune>, FinalizedTransactionLocationStoreError>
    {
        let started = Instant::now();
        let index = self.cf(schema::CF_TX_LOCATION_HEIGHT)?;
        let mut reader = codec::Reader::new(self);
        let scanned_head = reader.value(schema::CF_META, FINALIZED_HEAD_KEY)?;
        let mut selected = Vec::with_capacity(maximum_records);
        let mut complete = true;
        {
            for item in self
                .db
                .iterator_cf_opt(&index, reader.options(), IteratorMode::Start)
            {
                let (key, value) = item?;
                let (height, transaction_id) = parse_height_key(&key)?;
                if height >= exclusive_height {
                    break;
                }
                if selected.len() == maximum_records
                    || budget.is_some_and(|budget| {
                        selected.len() >= MIN_SCANNED_LOCATIONS && started.elapsed() >= budget
                    })
                {
                    complete = false;
                    break;
                }
                let record =
                    self.require_indexed_location(&mut reader, transaction_id, height, &value)?;
                selected.push((transaction_id, height_key(height, transaction_id), record));
            }
        }

        if selected.is_empty() {
            return Ok(None);
        }
        let primary = self.cf(schema::CF_TX_LOCATION)?;
        let mut batch = WriteBatch::default();
        for (transaction_id, key, _) in &selected {
            batch.delete_cf(&primary, transaction_id.as_bytes());
            batch.delete_cf(&index, key);
        }
        let query_floor = selected
            .iter()
            .map(|(_, _, record)| record.location().finalized_height().saturating_add(1))
            .max()
            .expect("a nonempty deletion batch");
        Ok(Some(PreparedTransactionLocationPrune {
            batch,
            query_floor,
            scanned_head,
            outcome: FinalizedTransactionPruneOutcome {
                pruned_records: selected.len(),
                complete,
            },
        }))
    }

    fn require_indexed_location(
        &self,
        reader: &mut codec::Reader<'_>,
        transaction_id: Hash384,
        height: u64,
        index_value: &[u8],
    ) -> Result<FinalizedTransactionRecord, FinalizedTransactionLocationStoreError> {
        let expected: [u8; FINALIZED_TRANSACTION_LOCATION_INDEX_BYTES] = index_value
            .try_into()
            .map_err(|_| FinalizedTransactionLocationStoreError::HeightIndexValue)?;
        let record = reader
            .read(transaction_id)?
            .ok_or(FinalizedTransactionLocationStoreError::PrimaryMissing)?;
        if record.location().finalized_height() != height
            || record.index_value().as_bytes() != expected.as_slice()
        {
            return Err(FinalizedTransactionLocationStoreError::HeightIndexMismatch);
        }
        reader.require_finality(record)?;
        Ok(record)
    }

    fn require_location_integrity(
        &self,
        reader: &mut codec::Reader<'_>,
        record: FinalizedTransactionRecord,
    ) -> Result<(), FinalizedTransactionLocationStoreError> {
        let key = height_key(
            record.location().finalized_height(),
            record.transaction_id(),
        );
        let value = reader
            .value(schema::CF_TX_LOCATION_HEIGHT, &key)?
            .ok_or(FinalizedTransactionLocationStoreError::HeightIndexMissing)?;
        let expected: [u8; FINALIZED_TRANSACTION_LOCATION_INDEX_BYTES] = value
            .as_slice()
            .try_into()
            .map_err(|_| FinalizedTransactionLocationStoreError::HeightIndexValue)?;
        if record.index_value().as_bytes() != expected.as_slice() {
            return Err(FinalizedTransactionLocationStoreError::HeightIndexMismatch);
        }
        reader.require_finality(record)
    }
}

fn validate_prune_limit(
    maximum_records: usize,
) -> Result<(), FinalizedTransactionLocationStoreError> {
    if maximum_records == 0 || maximum_records > MAX_FINALIZED_TRANSACTION_PRUNE_RECORDS {
        return Err(FinalizedTransactionLocationStoreError::PruneLimit);
    }
    Ok(())
}

pub(super) fn validate_install_records(
    records: &[FinalizedTransactionRecord],
    finalized: DecodedFinalizedHeadRecord,
    execution_work_ids: &[Hash384],
    maximum_records: u32,
) -> Result<(), CertifiedCutInstallError> {
    if records.len() > usize::try_from(maximum_records).unwrap_or(usize::MAX) {
        return Err(CertifiedCutInstallError::TransactionLocationLimit);
    }
    for pair in records.windows(2) {
        if pair[0].transaction_id() >= pair[1].transaction_id() {
            return Err(CertifiedCutInstallError::TransactionLocationOrder);
        }
    }
    for record in records {
        if !record.location().matches_head(finalized) {
            return Err(CertifiedCutInstallError::TransactionLocationFinality);
        }
        if execution_work_ids
            .binary_search(&record.location().work_id())
            .is_err()
        {
            return Err(CertifiedCutInstallError::TransactionLocationWork);
        }
    }
    Ok(())
}

pub(super) fn prepare_new_install_records(
    store: &TraiDagStore,
    records: &[FinalizedTransactionRecord],
    finalized: DecodedFinalizedHeadRecord,
    execution_work_ids: &[Hash384],
    maximum_records: u32,
) -> Result<PreparedTransactionLocationRecords, CertifiedCutInstallError> {
    validate_install_records(records, finalized, execution_work_ids, maximum_records)?;
    let primary = store.cf(schema::CF_TX_LOCATION)?;
    let index = store.cf(schema::CF_TX_LOCATION_HEIGHT)?;
    // Both keys of every record are read in one batch each; the checks keep their order.
    let ids = records
        .iter()
        .map(|record| record.transaction_id())
        .collect::<Vec<_>>();
    let index_keys = records
        .iter()
        .map(|record| {
            height_key(
                record.location().finalized_height(),
                record.transaction_id(),
            )
        })
        .collect::<Vec<_>>();
    let found = store
        .db
        .batched_multi_get_cf(&primary, ids.iter().map(Hash384::as_bytes), false);
    let indexed = store
        .db
        .batched_multi_get_cf(&index, index_keys.iter(), false);
    let mut reader = codec::Reader::new(store);
    let mut writes = Vec::with_capacity(records.len());
    for ((record, existing), indexed) in records.iter().zip(found).zip(indexed) {
        let encoded = codec::encode(*record, execution_work_ids)?;
        match existing? {
            Some(bytes) => {
                let existing = reader
                    .decode(record.transaction_id(), &bytes)
                    .map_err(codec::install_error)?;
                if existing.transaction_id() != record.transaction_id() {
                    return Err(CertifiedCutInstallError::TransactionLocationPrimaryKey);
                }
                require_install_location_integrity(&mut reader, existing)?;
                if incoming_replaces_existing(existing, *record)? {
                    writes.push(TransactionLocationWrite::replace(
                        *record,
                        existing.location().finalized_height(),
                        encoded,
                    ));
                }
            }
            None => {
                if indexed?.is_some() {
                    return Err(CertifiedCutInstallError::TransactionLocationIndexConflict);
                }
                writes.push(TransactionLocationWrite::insert(*record, encoded));
            }
        }
    }
    Ok(PreparedTransactionLocationRecords::new(writes))
}

pub(super) fn replay_records_match(
    store: &TraiDagStore,
    records: &[FinalizedTransactionRecord],
) -> Result<bool, CertifiedCutInstallError> {
    let mut reader = codec::Reader::new(store);
    for record in records {
        let Some(bytes) =
            reader.value(schema::CF_TX_LOCATION, record.transaction_id().as_bytes())?
        else {
            return Ok(false);
        };
        let existing = reader
            .decode(record.transaction_id(), &bytes)
            .map_err(codec::install_error)?;
        if existing.transaction_id() != record.transaction_id() {
            return Err(CertifiedCutInstallError::TransactionLocationPrimaryKey);
        }
        require_install_location_integrity(&mut reader, existing)?;
        if incoming_replaces_existing(existing, *record)? {
            return Ok(false);
        }
    }
    Ok(true)
}

pub(super) fn append_install_records(
    store: &TraiDagStore,
    batch: &mut WriteBatch,
    records: &PreparedTransactionLocationRecords,
) -> Result<(), CertifiedCutInstallError> {
    let primary = store.cf(schema::CF_TX_LOCATION)?;
    let index = store.cf(schema::CF_TX_LOCATION_HEIGHT)?;
    for write in records.writes() {
        let record = write.record();
        if let Some(previous_height) = write.replaced_height() {
            batch.delete_cf(&index, height_key(previous_height, record.transaction_id()));
        }
        let encoded = &write.encoded;
        let index_value = record.index_value();
        batch.put_cf(&primary, record.transaction_id().as_bytes(), encoded);
        batch.put_cf(
            &index,
            height_key(
                record.location().finalized_height(),
                record.transaction_id(),
            ),
            index_value.as_bytes(),
        );
    }
    Ok(())
}

pub(super) fn reserve_install_records(
    budget: &mut crate::CommitBudget,
    records: &PreparedTransactionLocationRecords,
) -> Result<(), CertifiedCutInstallError> {
    for write in records.writes() {
        let record = write.record();
        let index_key = height_key(
            record.location().finalized_height(),
            record.transaction_id(),
        );
        budget.reserve_record(
            crate::CommitClass::Index,
            record.transaction_id().as_bytes().len(),
            write.encoded.len(),
        )?;
        budget.reserve_record(
            crate::CommitClass::Index,
            index_key.len(),
            FINALIZED_TRANSACTION_LOCATION_INDEX_BYTES,
        )?;
    }
    Ok(())
}

fn incoming_replaces_existing(
    existing: FinalizedTransactionRecord,
    incoming: FinalizedTransactionRecord,
) -> Result<bool, CertifiedCutInstallError> {
    if existing.transaction_id() != incoming.transaction_id() {
        return Err(CertifiedCutInstallError::TransactionLocationPrimaryKey);
    }
    let existing_height = existing.location().finalized_height();
    let incoming_height = incoming.location().finalized_height();
    if existing_height > incoming_height {
        return Err(CertifiedCutInstallError::TransactionLocationConflict);
    }
    if existing_height == incoming_height {
        if existing != incoming {
            return Err(CertifiedCutInstallError::TransactionLocationConflict);
        }
        return Ok(false);
    }

    // Later cuts replace only when outcome priority rises: applied, conflict, expired, no effect.
    Ok(incoming.outcome().priority() > existing.outcome().priority())
}

fn require_install_location_integrity(
    reader: &mut codec::Reader<'_>,
    record: FinalizedTransactionRecord,
) -> Result<(), CertifiedCutInstallError> {
    let location = record.location();
    let key = height_key(location.finalized_height(), record.transaction_id());
    let value = reader
        .value(schema::CF_TX_LOCATION_HEIGHT, &key)?
        .ok_or(CertifiedCutInstallError::TransactionLocationIndexMissing)?;
    let expected: [u8; FINALIZED_TRANSACTION_LOCATION_INDEX_BYTES] = value
        .as_slice()
        .try_into()
        .map_err(|_| CertifiedCutInstallError::TransactionLocationIndexMalformed)?;
    if record.index_value().as_bytes() != expected.as_slice() {
        return Err(CertifiedCutInstallError::TransactionLocationIndexConflict);
    }
    reader
        .require_finality(record)
        .map_err(codec::install_error)
}

fn height_key(height: u64, transaction_id: Hash384) -> [u8; HEIGHT_INDEX_KEY_BYTES] {
    let mut key = [0_u8; HEIGHT_INDEX_KEY_BYTES];
    key[0..8].copy_from_slice(&height.to_be_bytes());
    key[8..].copy_from_slice(transaction_id.as_bytes());
    key
}

fn transaction_id_from_height_key(
    expected_height: u64,
    key: &[u8],
) -> Result<Hash384, FinalizedTransactionLocationStoreError> {
    let (height, transaction_id) = parse_height_key(key)?;
    if height != expected_height {
        return Err(FinalizedTransactionLocationStoreError::HeightIndexMismatch);
    }
    Ok(transaction_id)
}

fn parse_height_key(key: &[u8]) -> Result<(u64, Hash384), FinalizedTransactionLocationStoreError> {
    let bytes: [u8; HEIGHT_INDEX_KEY_BYTES] = key
        .try_into()
        .map_err(|_| FinalizedTransactionLocationStoreError::HeightIndexKey)?;
    let height = u64::from_be_bytes(bytes[0..8].try_into().expect("fixed height key"));
    let transaction_id = Hash384(
        bytes[8..]
            .try_into()
            .expect("fixed transaction-location index key"),
    );
    Ok((height, transaction_id))
}

#[cfg(test)]
#[path = "tests/history/transaction_location.rs"]
mod tests;
