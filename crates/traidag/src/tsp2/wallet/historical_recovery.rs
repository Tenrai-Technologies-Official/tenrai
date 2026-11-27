//! Two-pass seed recovery with account-local encrypted scratch runs.
//! The first pass keeps no owned openings or membership paths in memory.

use super::candidate_join::{Tsp2LocalCandidateJoin, Tsp2LocalJoinRequest};
use super::candidate_stream::CandidateStream;
use super::external_sort::{Tsp2LocalCandidateSort, Tsp2LocalSortRequest};
use super::inventory_change::Tsp2InventoryChange;
use super::inventory_io::Tsp2InventoryRequest;
use super::inventory_state::Tsp2PagedInventory;
use super::local_pages::{
    self, TSP2_LOCAL_SCAN_PAGE_ROWS as PAGE, Tsp2LocalScanBinding, Tsp2LocalScanCandidate as Row,
    Tsp2LocalScanOrder, Tsp2LocalScanPage,
};
use super::{
    Tsp2ServedNote, Tsp2WalletAccount, Tsp2WalletAnchor, Tsp2WalletError, Tsp2WalletNotes,
};
use crate::tsp2::note_tree::Tsp2NoteTreeState;
use crate::tsp2::{Tsp2NullifierKeyRootCheck, Tsp2PrivateNoteLogEntryBytes};
use crate::tsp2::{
    capsule::TSP2_CAPSULE_BYTES, private_note_log::TSP2_PRIVATE_NOTE_LOG_ENTRY_BYTES,
};
use rand_core::{CryptoRng, RngCore};
use std::collections::VecDeque;
use tenrai_primitives::Hash384;

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Tsp2HistoricalRequest {
    Notes {
        from: u64,
    },
    Keys {
        at_height: u64,
        after: Option<Hash384>,
    },
    Read(Tsp2LocalScanPage),
    Write(Tsp2LocalScanPage),
    Inventory,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Phase {
    Gather,
    SortKeys,
    Join,
    SortLeaves,
    Replay,
    Complete,
}

pub struct Tsp2HistoricalRecovery {
    binding: Tsp2LocalScanBinding,
    height: u64,
    target: Tsp2NoteTreeState,
    count: u64,
    first: Tsp2NoteTreeState,
    candidates: Vec<Row>,
    written: u64,
    ciphertext: Option<Vec<u8>>,
    sort: Option<Tsp2LocalCandidateSort>,
    join: Option<Tsp2LocalCandidateJoin>,
    survivors: Option<CandidateStream>,
    notes: Option<Tsp2WalletNotes>,
    phase: Phase,
    pending: Option<Tsp2HistoricalRequest>,
    pending_notes: VecDeque<Tsp2ServedNote>,
    paged: Option<Tsp2PagedInventory>,
    replay_tree: Tsp2NoteTreeState,
    replay_rows: Vec<Tsp2ServedNote>,
    retained: Vec<u64>,
    change: Option<Tsp2InventoryChange>,
    spends_verified: bool,
}

impl Tsp2HistoricalRecovery {
    pub fn new(
        anchor: &Tsp2WalletAnchor,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<Self, Tsp2WalletError> {
        Ok(Self {
            binding: Tsp2LocalScanBinding::new(anchor, rng),
            height: anchor.height(),
            target: anchor.note_tree_state().clone(),
            count: u64::try_from(anchor.note_count())
                .map_err(|_| Tsp2WalletError::MalformedState)?,
            first: Tsp2NoteTreeState::empty(),
            candidates: Vec::with_capacity(PAGE),
            written: 0,
            ciphertext: None,
            sort: None,
            join: None,
            survivors: None,
            notes: None,
            phase: Phase::Gather,
            pending: None,
            pending_notes: VecDeque::new(),
            paged: None,
            replay_tree: Tsp2NoteTreeState::empty(),
            replay_rows: Vec::new(),
            retained: Vec::new(),
            change: None,
            spends_verified: false,
        })
    }

    pub fn new_paged(
        anchor: &Tsp2WalletAnchor,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<Self, Tsp2WalletError> {
        let mut recovery = Self::new(anchor, rng)?;
        recovery.paged = Some(Tsp2PagedInventory::empty(rng));
        Ok(recovery)
    }

    pub const fn generation(&self) -> Hash384 {
        self.binding.generation()
    }

    pub fn next(
        &mut self,
        account: &Tsp2WalletAccount,
    ) -> Result<Option<Tsp2HistoricalRequest>, Tsp2WalletError> {
        if let Some(request) = self.pending {
            return Ok(Some(request));
        }
        loop {
            if !self.pending_notes.is_empty() {
                self.consume_notes(account)?;
            }
            if self.paged.is_some()
                && self.phase == Phase::Replay
                && self.pending_notes.is_empty()
                && !self.replay_rows.is_empty()
            {
                self.change = Some(Tsp2InventoryChange::append_page(
                    self.paged.as_ref().ok_or(Tsp2WalletError::OutOfTurn)?,
                    account,
                    &self.replay_rows,
                    Some(&self.retained),
                )?);
                self.pending = Some(Tsp2HistoricalRequest::Inventory);
                return Ok(self.pending);
            }
            let request = match self.phase {
                Phase::Gather => {
                    let at = u64::try_from(self.first.next_leaf_index())
                        .map_err(|_| Tsp2WalletError::MalformedState)?;
                    if self.candidates.len() == PAGE
                        || (at == self.count && !self.candidates.is_empty())
                    {
                        Some(Tsp2HistoricalRequest::Write(Tsp2LocalScanPage {
                            order: Tsp2LocalScanOrder::Nullifier,
                            pass: 0,
                            index: self.written / PAGE as u64,
                        }))
                    } else if at < self.count {
                        Some(Tsp2HistoricalRequest::Notes { from: at })
                    } else {
                        if self.first != self.target {
                            return Err(Tsp2WalletError::AnchorMismatch);
                        }
                        self.sort = Some(Tsp2LocalCandidateSort::new(
                            self.binding,
                            Tsp2LocalScanOrder::Nullifier,
                            self.written,
                        ));
                        self.phase = Phase::SortKeys;
                        None
                    }
                }
                Phase::SortKeys | Phase::SortLeaves => {
                    let sorting = self.sort.as_mut().ok_or(Tsp2WalletError::OutOfTurn)?;
                    match sorting.next()? {
                        Some(Tsp2LocalSortRequest::Read(page)) => {
                            Some(Tsp2HistoricalRequest::Read(page))
                        }
                        Some(Tsp2LocalSortRequest::Write(page)) => {
                            Some(Tsp2HistoricalRequest::Write(page))
                        }
                        None => {
                            let pass = sorting.final_pass().ok_or(Tsp2WalletError::OutOfTurn)?;
                            if self.phase == Phase::SortKeys {
                                self.join = Some(Tsp2LocalCandidateJoin::new(
                                    self.binding,
                                    self.height,
                                    pass,
                                    self.written,
                                ));
                                self.phase = Phase::Join;
                            } else {
                                self.survivors = Some(CandidateStream::new(
                                    self.binding,
                                    Tsp2LocalScanOrder::Leaf,
                                    pass,
                                    self.written,
                                ));
                                if self.paged.is_none() {
                                    self.notes = Some(Tsp2WalletNotes::empty());
                                }
                                self.phase = Phase::Replay;
                            }
                            self.sort = None;
                            None
                        }
                    }
                }
                Phase::Join => {
                    let joining = self.join.as_mut().ok_or(Tsp2WalletError::OutOfTurn)?;
                    match joining.next()? {
                        Some(Tsp2LocalJoinRequest::Read(page)) => {
                            Some(Tsp2HistoricalRequest::Read(page))
                        }
                        Some(Tsp2LocalJoinRequest::Write(page)) => {
                            Some(Tsp2HistoricalRequest::Write(page))
                        }
                        Some(Tsp2LocalJoinRequest::Keys { at_height, after }) => {
                            Some(Tsp2HistoricalRequest::Keys { at_height, after })
                        }
                        None => {
                            self.written = joining.complete().ok_or(Tsp2WalletError::OutOfTurn)?;
                            self.spends_verified = true;
                            self.sort = Some(Tsp2LocalCandidateSort::new(
                                self.binding,
                                Tsp2LocalScanOrder::Leaf,
                                self.written,
                            ));
                            self.join = None;
                            self.phase = Phase::SortLeaves;
                            None
                        }
                    }
                }
                Phase::Replay => {
                    let survivors = self.survivors.as_ref().ok_or(Tsp2WalletError::OutOfTurn)?;
                    if let Some(page) = survivors.read() {
                        Some(Tsp2HistoricalRequest::Read(page))
                    } else {
                        let current = if self.paged.is_some() {
                            &self.replay_tree
                        } else {
                            self.notes
                                .as_ref()
                                .ok_or(Tsp2WalletError::OutOfTurn)?
                                .tracker()
                                .state()
                        };
                        let at = u64::try_from(current.next_leaf_index())
                            .map_err(|_| Tsp2WalletError::MalformedState)?;
                        if at < self.count {
                            Some(Tsp2HistoricalRequest::Notes { from: at })
                        } else {
                            if !survivors.done() || *current != self.target {
                                return Err(Tsp2WalletError::AnchorMismatch);
                            }
                            self.phase = Phase::Complete;
                            None
                        }
                    }
                }
                Phase::Complete => return Ok(None),
            };
            if let Some(request) = request {
                self.pending = Some(request);
                return Ok(Some(request));
            }
        }
    }

    pub fn take_notes(&mut self, rows: &[Tsp2ServedNote]) -> Result<(), Tsp2WalletError> {
        let Some(Tsp2HistoricalRequest::Notes { mut from }) = self.pending else {
            return Err(Tsp2WalletError::OutOfTurn);
        };
        if !self.pending_notes.is_empty()
            || rows.len() > 512
            || rows.first().is_none_or(|row| row.leaf_index != from)
        {
            return Err(Tsp2WalletError::Served(
                "the node omitted a recovery note page".to_owned(),
            ));
        }
        let mut pending = VecDeque::with_capacity(rows.len());
        for row in rows.iter().take_while(|row| row.leaf_index < self.count) {
            if row.leaf_index != from
                || row.entry.len() != TSP2_PRIVATE_NOTE_LOG_ENTRY_BYTES
                || row.capsule.len() != TSP2_CAPSULE_BYTES
            {
                return Err(Tsp2WalletError::MalformedEntry);
            }
            pending.push_back(Tsp2ServedNote {
                leaf_index: row.leaf_index,
                entry: row.entry.clone(),
                capsule: row.capsule.clone(),
            });
            from = from.checked_add(1).ok_or(Tsp2WalletError::MalformedState)?;
        }
        self.pending_notes = pending;
        self.pending = None;
        Ok(())
    }

    /// Local encrypted I/O may pause a received public page, but the next remote cursor
    /// advances only after every row of that page has been consumed, independent of ownership.
    fn consume_notes(&mut self, account: &Tsp2WalletAccount) -> Result<(), Tsp2WalletError> {
        while !self.pending_notes.is_empty() {
            match self.phase {
                Phase::Gather if self.candidates.len() == PAGE => return Ok(()),
                Phase::Replay
                    if self
                        .survivors
                        .as_ref()
                        .ok_or(Tsp2WalletError::OutOfTurn)?
                        .read()
                        .is_some() =>
                {
                    return Ok(());
                }
                Phase::Gather | Phase::Replay => {}
                _ => return Err(Tsp2WalletError::OutOfTurn),
            }
            let row = self
                .pending_notes
                .pop_front()
                .ok_or(Tsp2WalletError::OutOfTurn)?;
            let entry = Tsp2PrivateNoteLogEntryBytes::from_canonical_bytes(&row.entry)
                .map_err(|_| Tsp2WalletError::MalformedEntry)?;
            match self.phase {
                Phase::Gather => {
                    let from = u64::try_from(self.first.next_leaf_index())
                        .map_err(|_| Tsp2WalletError::MalformedState)?;
                    if from != row.leaf_index {
                        return Err(Tsp2WalletError::AnchorMismatch);
                    }
                    if let Some(note) = account.open_note(from, &entry, &row.capsule)? {
                        self.candidates.push(Row {
                            key: Tsp2NullifierKeyRootCheck::key_of(note.nullifier()),
                            leaf: from,
                        });
                    }
                    let log = entry.entry();
                    self.first
                        .append(
                            log.note_commitment(),
                            log.capsule_digest(),
                            log.creation_lineage().commitment(),
                        )
                        .map_err(|error| Tsp2WalletError::NoteTree(error.to_string()))?;
                }
                Phase::Replay => {
                    let from = u64::try_from(if self.paged.is_some() {
                        self.replay_tree.next_leaf_index()
                    } else {
                        self.notes
                            .as_ref()
                            .ok_or(Tsp2WalletError::OutOfTurn)?
                            .next_leaf_index()
                    })
                    .map_err(|_| Tsp2WalletError::MalformedState)?;
                    if from != row.leaf_index {
                        return Err(Tsp2WalletError::AnchorMismatch);
                    }
                    let survivors = self.survivors.as_mut().ok_or(Tsp2WalletError::OutOfTurn)?;
                    let selected = survivors.peek();
                    if selected.is_some_and(|candidate| candidate.leaf < from) {
                        return Err(Tsp2WalletError::SealedState);
                    }
                    let selected = selected.filter(|candidate| candidate.leaf == from);
                    if self.paged.is_some() {
                        if let Some(candidate) = selected {
                            let note = account
                                .open_note(from, &entry, &row.capsule)?
                                .ok_or(Tsp2WalletError::SealedState)?;
                            if Tsp2NullifierKeyRootCheck::key_of(note.nullifier()) != candidate.key
                            {
                                return Err(Tsp2WalletError::SealedState);
                            }
                            self.retained.push(from);
                        }
                        let body = entry.entry();
                        self.replay_tree
                            .append(
                                body.note_commitment(),
                                body.capsule_digest(),
                                body.creation_lineage().commitment(),
                            )
                            .map_err(|error| Tsp2WalletError::NoteTree(error.to_string()))?;
                        if self.replay_rows.len() >= 512 {
                            return Err(Tsp2WalletError::MalformedState);
                        }
                        self.replay_rows.push(row);
                    } else {
                        self.notes
                            .as_mut()
                            .ok_or(Tsp2WalletError::OutOfTurn)?
                            .scan_selected(
                                account,
                                &entry,
                                &row.capsule,
                                selected.map(|row| row.key),
                            )?;
                    }
                    if selected.is_some() {
                        survivors.pop()?;
                    }
                }
                _ => return Err(Tsp2WalletError::OutOfTurn),
            }
        }
        Ok(())
    }

    pub fn take_read(
        &mut self,
        account: &Tsp2WalletAccount,
        sealed: &[u8],
    ) -> Result<(), Tsp2WalletError> {
        if !matches!(self.pending, Some(Tsp2HistoricalRequest::Read(_))) {
            return Err(Tsp2WalletError::OutOfTurn);
        }
        match self.phase {
            Phase::SortKeys | Phase::SortLeaves => self
                .sort
                .as_mut()
                .ok_or(Tsp2WalletError::OutOfTurn)?
                .take_read(account, sealed)?,
            Phase::Join => self
                .join
                .as_mut()
                .ok_or(Tsp2WalletError::OutOfTurn)?
                .take_read(account, sealed)?,
            Phase::Replay => self
                .survivors
                .as_mut()
                .ok_or(Tsp2WalletError::OutOfTurn)?
                .take_read(account, sealed)?,
            _ => return Err(Tsp2WalletError::OutOfTurn),
        }
        self.pending = None;
        Ok(())
    }

    pub fn take_keys(
        &mut self,
        height: u64,
        keys: &[Hash384],
        next: Option<Hash384>,
    ) -> Result<(), Tsp2WalletError> {
        if !matches!(self.pending, Some(Tsp2HistoricalRequest::Keys { .. })) {
            return Err(Tsp2WalletError::OutOfTurn);
        }
        self.join
            .as_mut()
            .ok_or(Tsp2WalletError::OutOfTurn)?
            .take_keys(height, keys, next)?;
        self.pending = None;
        Ok(())
    }

    pub fn write_bytes(
        &mut self,
        account: &Tsp2WalletAccount,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<&[u8], Tsp2WalletError> {
        let Some(Tsp2HistoricalRequest::Write(page)) = self.pending else {
            return Err(Tsp2WalletError::OutOfTurn);
        };
        match self.phase {
            Phase::Gather => {
                if self.ciphertext.is_none() {
                    self.candidates
                        .sort_by(|left, right| left.compare(*right, Tsp2LocalScanOrder::Nullifier));
                    self.ciphertext = Some(local_pages::seal(
                        self.binding,
                        account,
                        page,
                        &self.candidates,
                        rng,
                    )?);
                }
                Ok(self
                    .ciphertext
                    .as_deref()
                    .expect("pending initial candidate run"))
            }
            Phase::SortKeys | Phase::SortLeaves => self
                .sort
                .as_mut()
                .ok_or(Tsp2WalletError::OutOfTurn)?
                .write_bytes(account, rng),
            Phase::Join => self
                .join
                .as_mut()
                .ok_or(Tsp2WalletError::OutOfTurn)?
                .write_bytes(account, rng),
            _ => Err(Tsp2WalletError::OutOfTurn),
        }
    }

    pub fn written(&mut self) -> Result<(), Tsp2WalletError> {
        if !matches!(self.pending, Some(Tsp2HistoricalRequest::Write(_))) {
            return Err(Tsp2WalletError::OutOfTurn);
        }
        match self.phase {
            Phase::Gather => {
                self.written = self
                    .written
                    .checked_add(self.candidates.len() as u64)
                    .ok_or(Tsp2WalletError::MalformedState)?;
                self.candidates.clear();
                self.ciphertext = None;
            }
            Phase::SortKeys | Phase::SortLeaves => self
                .sort
                .as_mut()
                .ok_or(Tsp2WalletError::OutOfTurn)?
                .written()?,
            Phase::Join => self
                .join
                .as_mut()
                .ok_or(Tsp2WalletError::OutOfTurn)?
                .written()?,
            _ => return Err(Tsp2WalletError::OutOfTurn),
        }
        self.pending = None;
        Ok(())
    }

    pub fn inventory_next(
        &mut self,
        account: &Tsp2WalletAccount,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<Option<Tsp2InventoryRequest>, Tsp2WalletError> {
        if self.pending != Some(Tsp2HistoricalRequest::Inventory) {
            return Err(Tsp2WalletError::OutOfTurn);
        }
        if let Some(request) = self
            .change
            .as_mut()
            .ok_or(Tsp2WalletError::OutOfTurn)?
            .next(account, rng)?
        {
            return Ok(Some(request));
        }
        let state = self
            .change
            .take()
            .ok_or(Tsp2WalletError::OutOfTurn)?
            .finish()?;
        if state.tree != self.replay_tree {
            return Err(Tsp2WalletError::AnchorMismatch);
        }
        self.paged = Some(state);
        self.replay_rows.clear();
        self.retained.clear();
        self.pending = None;
        Ok(None)
    }
    pub fn inventory_read(
        &mut self,
        account: &Tsp2WalletAccount,
        id: Hash384,
        bytes: &[u8],
    ) -> Result<(), Tsp2WalletError> {
        self.change
            .as_mut()
            .ok_or(Tsp2WalletError::OutOfTurn)?
            .take_read(account, id, bytes)
    }
    pub fn inventory_write_bytes(&self, id: Hash384) -> Result<&[u8], Tsp2WalletError> {
        self.change
            .as_ref()
            .ok_or(Tsp2WalletError::OutOfTurn)?
            .write_bytes(id)
    }
    pub fn inventory_written(&mut self, id: Hash384) -> Result<(), Tsp2WalletError> {
        self.change
            .as_mut()
            .ok_or(Tsp2WalletError::OutOfTurn)?
            .written(id)
    }
    pub fn into_inventory(
        mut self,
        anchor: &Tsp2WalletAnchor,
    ) -> Result<Tsp2PagedInventory, Tsp2WalletError> {
        if self.phase != Phase::Complete
            || !self.spends_verified
            || self.change.is_some()
            || !self.pending_notes.is_empty()
            || !self.replay_rows.is_empty()
            || !self.retained.is_empty()
        {
            return Err(Tsp2WalletError::OutOfTurn);
        }
        let mut inventory = self.paged.take().ok_or(Tsp2WalletError::OutOfTurn)?;
        inventory.finish_proven_spends(anchor, self.binding.nullifier_root)?;
        Ok(inventory)
    }
    pub fn into_notes(self) -> Result<Tsp2WalletNotes, Tsp2WalletError> {
        if self.phase != Phase::Complete {
            return Err(Tsp2WalletError::OutOfTurn);
        }
        self.notes.ok_or(Tsp2WalletError::OutOfTurn)
    }
}

#[cfg(test)]
mod tests;

mod checkpoint;
