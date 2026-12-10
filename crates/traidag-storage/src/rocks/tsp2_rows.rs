//! Note, recipient, nullifier and executed-frame rows for wallet recovery
//! and replay. Install them with committed private state. Pruning drops
//! executed frames below the body-history floor.

use rocksdb::{Direction, IteratorMode, WriteBatch};
use tenrai_primitives::{Hash384, SPEND_LOCK_BYTES, SpendLock};
use tenrai_traidag::tsp2::chain::{Tsp2ChainState, Tsp2CommittedValues, Tsp2CutOutcome};
use tenrai_traidag::tsp2::cut_items::{Tsp2CutItems, Tsp2ItemId, Tsp2StatementId};
use tenrai_traidag::tsp2::{Tsp2NoteNullifier, Tsp2PrivateNoteLogEntryBytes, Tsp2RecipientRecord};
use tenrai_traidag::{
    CutCandidate, FinalizedHead, GenesisDescriptor, RuleSchedule, StateCommitment,
};
use thiserror::Error;

use super::{
    ApplicationColumn, ApplicationRecord, FinalizedStateLocator, FinalizedStateStoreError,
    StoreError, TraiDagStore, schema,
};

/// The most rows one read returns.
pub const MAX_TSP2_ROWS_PAGE: usize = 512;

mod metadata;
mod retirement;

#[derive(Debug, Error)]
pub enum Tsp2RowError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Head(#[from] FinalizedStateStoreError),
    #[error(transparent)]
    Retention(#[from] super::RetentionStoreError),
    #[error("the private row at {0} is malformed")]
    Malformed(u64),
}

/// One note of the note log: its entry and its capsule.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Tsp2NoteRowRecord {
    pub leaf_index: u64,
    pub entry: Tsp2PrivateNoteLogEntryBytes,
    pub capsule: Vec<u8>,
}

/// One recipient record of the record log, with the owner it was registered for.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Tsp2RecordRowRecord {
    pub record_index: u64,
    pub owner: SpendLock,
    pub record: Tsp2RecipientRecord,
}

/// Where the private rows this node still holds begin, once it dropped any or was restored.
pub(super) const PRIVATE_ROWS_FROM_KEY: &[u8] = b"retention/private-rows-from";

/// From where a node holds the rows a wallet reads: the first leaf of the note log and the first
/// height of the spends. The record log has no such start: every node holds it whole.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Tsp2RowsKept {
    pub first_note: u64,
    pub first_spend_height: u64,
}

impl Tsp2RowsKept {
    pub(super) fn encode(self) -> [u8; 16] {
        let mut bytes = [0; 16];
        bytes[..8].copy_from_slice(&self.first_note.to_be_bytes());
        bytes[8..].copy_from_slice(&self.first_spend_height.to_be_bytes());
        bytes
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let bytes = <[u8; 16]>::try_from(bytes).ok()?;
        let (notes, spends) = bytes.split_at(8);
        Some(Self {
            first_note: u64::from_be_bytes(notes.try_into().ok()?),
            first_spend_height: u64::from_be_bytes(spends.try_into().ok()?),
        })
    }
}

/// The nullifiers of one cut.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Tsp2NullifierRow {
    pub height: u64,
    pub nullifier: Tsp2NoteNullifier,
}

/// The key of a cut a snapshot brought along. Record rows in the same column have eight bytes.
pub(super) fn tsp2_anchor_key(height: u64) -> [u8; 9] {
    let mut key = [b'a'; 9];
    key[1..].copy_from_slice(&height.to_be_bytes());
    key
}

/// The height of a row [`tsp2_anchor_key`] names; none for any other key of the column.
pub(super) fn tsp2_anchor_height(key: &[u8]) -> Option<u64> {
    match key {
        [b'a', height @ ..] => Some(u64::from_be_bytes(height.try_into().ok()?)),
        _ => None,
    }
}

/// The key of the height a statement ran at; record rows in the same column have eight bytes.
pub(super) fn tsp2_statement_key(statement: Tsp2StatementId) -> [u8; 1 + Tsp2ItemId::BYTES] {
    let mut key = [b's'; 1 + Tsp2ItemId::BYTES];
    key[1..].copy_from_slice(&Tsp2ItemId::Statement(statement).encode());
    key
}

/// The key of where the notes of the cut at `height` end, so that they can go with the cut when its
/// private values are long gone. Record rows in the same column have eight bytes.
pub(super) fn tsp2_row_ends_key(height: u64) -> [u8; 9] {
    let mut key = [b'e'; 9];
    key[1..].copy_from_slice(&height.to_be_bytes());
    key
}

fn nullifier_key(height: u64, position: u8) -> [u8; 9] {
    let mut key = [0; 9];
    key[..8].copy_from_slice(&height.to_be_bytes());
    key[8] = position;
    key
}

/// The application records of a cut's private rows at `height`, in column and key order: `items`
/// are the canonical bytes of what the cut ran.
pub fn tsp2_application_records(
    outcome: &Tsp2CutOutcome,
    height: u64,
    list: &Tsp2CutItems,
    items: &[(Tsp2ItemId, Vec<u8>)],
) -> Vec<ApplicationRecord> {
    let mut records = Vec::with_capacity(
        2 * outcome.notes().len()
            + outcome.records().len()
            + list.statements().len()
            + items.len()
            + 2
            + outcome.nullifiers().len(),
    );
    for note in outcome.notes() {
        records.push(ApplicationRecord::new(
            ApplicationColumn::Tsp2NoteEntry,
            note.leaf_index.to_be_bytes().to_vec(),
            note.entry.canonical_bytes().to_vec(),
        ));
    }
    for note in outcome.notes() {
        records.push(ApplicationRecord::new(
            ApplicationColumn::Tsp2Capsule,
            note.leaf_index.to_be_bytes().to_vec(),
            note.capsule.clone(),
        ));
    }
    for record in outcome.records() {
        let mut value = record.owner.as_bytes().to_vec();
        value.extend_from_slice(&record.record.encode());
        records.push(ApplicationRecord::new(
            ApplicationColumn::Tsp2Record,
            record.record_index.to_be_bytes().to_vec(),
            value,
        ));
    }
    if let Some(last) = outcome.notes().last() {
        records.push(ApplicationRecord::new(
            ApplicationColumn::Tsp2Record,
            tsp2_row_ends_key(height).to_vec(),
            (last.leaf_index + 1).to_be_bytes().to_vec(),
        ));
    }
    for statement in list.statements() {
        records.push(ApplicationRecord::new(
            ApplicationColumn::Tsp2Record,
            tsp2_statement_key(*statement).to_vec(),
            height.to_be_bytes().to_vec(),
        ));
    }
    let mut keyed: Vec<([u8; Tsp2ItemId::BYTES], &Vec<u8>)> = items
        .iter()
        .map(|(id, bytes)| (id.encode(), bytes))
        .collect();
    keyed.sort_unstable_by_key(|(key, _)| *key);
    for (key, bytes) in keyed {
        records.push(ApplicationRecord::new(
            ApplicationColumn::Tsp2Item,
            key.to_vec(),
            bytes.clone(),
        ));
    }
    if !list.is_empty() {
        records.push(ApplicationRecord::new(
            ApplicationColumn::Tsp2CutItems,
            height.to_be_bytes().to_vec(),
            list.encode(),
        ));
    }
    for (position, nullifier) in outcome.nullifiers().iter().enumerate() {
        records.push(ApplicationRecord::new(
            ApplicationColumn::Tsp2Nullifier,
            nullifier_key(height, position as u8).to_vec(),
            nullifier.as_hash384().as_bytes().to_vec(),
        ));
    }
    records
}

impl TraiDagStore {
    fn tsp2_value(&self, root: Hash384, failure: &mut Option<StoreError>) -> Option<Vec<u8>> {
        match self.get_value(schema::CF_STATE_VALUE, root.as_bytes()) {
            Ok(value) => value,
            Err(error) => {
                *failure = Some(error);
                None
            }
        }
    }

    pub(super) fn tsp2_committed_values(
        &self,
        compute_root: Hash384,
    ) -> Result<Tsp2CommittedValues, FinalizedStateStoreError> {
        let mut failure = None;
        let read =
            Tsp2CommittedValues::read(compute_root, |root| self.tsp2_value(root, &mut failure));
        if let Some(error) = failure {
            return Err(error.into());
        }
        read.map_err(|error| FinalizedStateStoreError::Tsp2State(error.to_string()))
    }

    pub(super) fn tsp2_chain_state(
        &self,
        head: FinalizedHead,
        state: StateCommitment,
    ) -> Result<Tsp2ChainState, FinalizedStateStoreError> {
        let mut failure = None;
        let read = Tsp2ChainState::read(head, state, |root| self.tsp2_value(root, &mut failure));
        if let Some(error) = failure {
            return Err(error.into());
        }
        read.map_err(|error| FinalizedStateStoreError::Tsp2State(error.to_string()))
    }

    /// The cut at `height` as a snapshot brought it along.
    pub(super) fn tsp2_anchor_row(
        &self,
        height: u64,
    ) -> Result<Option<CutCandidate>, FinalizedStateStoreError> {
        let Some(bytes) = self.get_value(schema::CF_TSP2_HISTORY_META, &tsp2_anchor_key(height))?
        else {
            return Ok(None);
        };
        CutCandidate::from_bytes(&bytes).map(Some).ok_or_else(|| {
            FinalizedStateStoreError::Tsp2State(format!("the anchor row at {height} is malformed"))
        })
    }

    /// The private state of the finalized cut a statement anchors to; none without private
    /// state at that cut.
    pub fn tsp2_anchor_state(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        locator: FinalizedStateLocator,
    ) -> Result<Option<Tsp2ChainState>, FinalizedStateStoreError> {
        let Some(candidate) = self.tsp2_anchor_row(locator.height())? else {
            return self
                .finalized_state_at(genesis, rules, locator)?
                .tsp2_state();
        };
        if candidate.id() != locator.cut_id() || candidate.state().root() != locator.state_root() {
            return Err(FinalizedStateStoreError::Tsp2State(
                "the anchor names another cut than this chain holds at its height".to_owned(),
            ));
        }
        self.tsp2_chain_state(FinalizedHead::from_candidate(candidate), candidate.state())
            .map(Some)
    }

    /// The height of the cut that ran `statement`, if this node holds that cut's rows.
    pub fn tsp2_statement_height(
        &self,
        statement: Tsp2StatementId,
    ) -> Result<Option<u64>, Tsp2RowError> {
        let Some(value) =
            self.get_value(schema::CF_TSP2_HISTORY_META, &tsp2_statement_key(statement))?
        else {
            return Ok(None);
        };
        let height: [u8; 8] = value
            .as_slice()
            .try_into()
            .map_err(|_| Tsp2RowError::Malformed(0))?;
        Ok(Some(u64::from_be_bytes(height)))
    }

    /// The items the cut at `height` ran; empty when it ran none.
    pub fn tsp2_cut_items(&self, height: u64) -> Result<Tsp2CutItems, Tsp2RowError> {
        match self.get_value(schema::CF_TSP2_CUT_ITEMS, &height.to_be_bytes())? {
            Some(bytes) => {
                Tsp2CutItems::from_bytes(&bytes).map_err(|_| Tsp2RowError::Malformed(height))
            }
            None => Ok(Tsp2CutItems::default()),
        }
    }

    /// The item lists of the newest cuts below `before`, newest first and at most `maximum`. Only
    /// a cut that ran private items has a list, so the cuts without any cost nothing here.
    pub fn tsp2_cut_items_before(
        &self,
        before: u64,
        maximum: usize,
    ) -> Result<Vec<(u64, Tsp2CutItems)>, Tsp2RowError> {
        let Some(last) = before.checked_sub(1) else {
            return Ok(Vec::new());
        };
        let lists = self.cf(schema::CF_TSP2_CUT_ITEMS)?;
        let start = last.to_be_bytes();
        let mut found = Vec::new();
        for entry in self
            .db
            .iterator_cf(&lists, IteratorMode::From(&start, Direction::Reverse))
        {
            if found.len() == maximum {
                break;
            }
            let (key, value) = entry.map_err(StoreError::from)?;
            let height = u64::from_be_bytes(
                key.as_ref()
                    .try_into()
                    .map_err(|_| Tsp2RowError::Malformed(last))?,
            );
            let items =
                Tsp2CutItems::from_bytes(&value).map_err(|_| Tsp2RowError::Malformed(height))?;
            found.push((height, items));
        }
        Ok(found)
    }

    /// The canonical bytes of one item a finalized cut ran, if this node still keeps them.
    pub fn tsp2_item(&self, id: Tsp2ItemId) -> Result<Option<Vec<u8>>, Tsp2RowError> {
        Ok(self.get_value(schema::CF_TSP2_ITEM, &id.encode())?)
    }

    /// The nullifiers of the cuts from `height` on, whole cuts only: at least one cut's when any
    /// follows, and no more than `limit` otherwise.
    pub fn tsp2_nullifiers_from(
        &self,
        height: u64,
        limit: usize,
    ) -> Result<Vec<Tsp2NullifierRow>, Tsp2RowError> {
        let column = self.cf(schema::CF_TSP2_NULLIFIER)?;
        let start = nullifier_key(height, 0);
        let mut rows: Vec<Tsp2NullifierRow> = Vec::new();
        for entry in self
            .db
            .iterator_cf(&column, IteratorMode::From(&start, Direction::Forward))
        {
            let (key, value) = entry.map_err(StoreError::from)?;
            let malformed = || Tsp2RowError::Malformed(height);
            let at = u64::from_be_bytes(
                key.get(..8)
                    .and_then(|bytes| bytes.try_into().ok())
                    .ok_or_else(malformed)?,
            );
            if rows.len() >= limit && rows.last().is_some_and(|last| last.height != at) {
                break;
            }
            let bytes: [u8; 48] = value.as_ref().try_into().map_err(|_| malformed())?;
            rows.push(Tsp2NullifierRow {
                height: at,
                nullifier: Tsp2NoteNullifier::from_hash384(tenrai_primitives::Hash384(bytes))
                    .map_err(|_| malformed())?,
            });
        }
        Ok(rows)
    }

    /// From where this node holds the note log and the spends; an empty answer below that says
    /// nothing about the chain.
    pub fn tsp2_rows_kept(&self) -> Result<Tsp2RowsKept, Tsp2RowError> {
        let stored = self
            .db
            .get_cf(&self.cf(schema::CF_RETENTION)?, PRIVATE_ROWS_FROM_KEY)
            .map_err(StoreError::from)?;
        stored.map_or(Ok(Tsp2RowsKept::default()), |bytes| {
            Tsp2RowsKept::decode(&bytes).ok_or(Tsp2RowError::Malformed(0))
        })
    }

    /// The note at `leaf_index`, if a finalized cut appended it.
    pub fn tsp2_note(&self, leaf_index: u64) -> Result<Option<Tsp2NoteRowRecord>, Tsp2RowError> {
        let key = leaf_index.to_be_bytes();
        let Some(entry) = self.get_value(schema::CF_TSP2_NOTE_ENTRY, &key)? else {
            return Ok(None);
        };
        let capsule = self
            .get_value(schema::CF_TSP2_CAPSULE, &key)?
            .ok_or(Tsp2RowError::Malformed(leaf_index))?;
        let entry = Tsp2PrivateNoteLogEntryBytes::from_canonical_bytes(&entry)
            .map_err(|_| Tsp2RowError::Malformed(leaf_index))?;
        Ok(Some(Tsp2NoteRowRecord {
            leaf_index,
            entry,
            capsule,
        }))
    }

    /// The notes from `from` on in leaf order, at most `limit` and [`MAX_TSP2_ROWS_PAGE`].
    pub fn tsp2_notes_from(
        &self,
        from: u64,
        limit: usize,
    ) -> Result<Vec<Tsp2NoteRowRecord>, Tsp2RowError> {
        let mut notes = Vec::new();
        let mut leaf_index = from;
        while notes.len() < limit.min(MAX_TSP2_ROWS_PAGE) {
            let Some(note) = self.tsp2_note(leaf_index)? else {
                break;
            };
            notes.push(note);
            let Some(next) = leaf_index.checked_add(1) else {
                break;
            };
            leaf_index = next;
        }
        Ok(notes)
    }

    /// The recipient record at `record_index`, if a finalized cut registered it.
    pub fn tsp2_record(
        &self,
        record_index: u64,
    ) -> Result<Option<Tsp2RecordRowRecord>, Tsp2RowError> {
        let Some(value) =
            self.get_value(schema::CF_TSP2_HISTORY_META, &record_index.to_be_bytes())?
        else {
            return Ok(None);
        };
        let malformed = || Tsp2RowError::Malformed(record_index);
        if value.len() <= SPEND_LOCK_BYTES {
            return Err(malformed());
        }
        let owner_bytes: [u8; SPEND_LOCK_BYTES] = value[..SPEND_LOCK_BYTES]
            .try_into()
            .map_err(|_| malformed())?;
        let owner = SpendLock::from_bytes(owner_bytes).map_err(|_| malformed())?;
        let record =
            Tsp2RecipientRecord::from_bytes(&value[SPEND_LOCK_BYTES..]).map_err(|_| malformed())?;
        Ok(Some(Tsp2RecordRowRecord {
            record_index,
            owner,
            record,
        }))
    }

    /// The records from `from` on in record order, at most `limit` and [`MAX_TSP2_ROWS_PAGE`].
    pub fn tsp2_records_from(
        &self,
        from: u64,
        limit: usize,
    ) -> Result<Vec<Tsp2RecordRowRecord>, Tsp2RowError> {
        let mut records = Vec::new();
        let mut record_index = from;
        while records.len() < limit.min(MAX_TSP2_ROWS_PAGE) {
            let Some(record) = self.tsp2_record(record_index)? else {
                break;
            };
            records.push(record);
            let Some(next) = record_index.checked_add(1) else {
                break;
            };
            record_index = next;
        }
        Ok(records)
    }
}
