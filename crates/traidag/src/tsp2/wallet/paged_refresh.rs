//! One bounded private refresh shared by native and browser wallet adapters.
use super::historical_recovery::{Tsp2HistoricalRecovery, Tsp2HistoricalRequest};
use super::inventory_change::Tsp2InventoryChange;
use super::inventory_delta::{Tsp2InventoryDeltaRequest, Tsp2InventorySpendDelta};
use super::inventory_io::Tsp2InventoryRequest;
use super::inventory_spends::{Tsp2InventorySpendRequest, Tsp2InventorySpendScan};
use super::inventory_state::Tsp2PagedInventory;
use super::local_pages::Tsp2LocalScanPage;
use super::{
    Tsp2ServedNote, Tsp2WalletAccount, Tsp2WalletAnchor, Tsp2WalletError, Tsp2WalletRecords,
};
use rand_core::{CryptoRng, RngCore};
use tenrai_primitives::Hash384;

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Tsp2PagedRequest {
    Notes {
        from: u64,
    },
    Keys {
        at_height: u64,
        after: Option<Hash384>,
    },
    Proof {
        from_height: u64,
        at_height: u64,
        root: Hash384,
    },
    ScratchRead {
        generation: Hash384,
        page: Tsp2LocalScanPage,
    },
    ScratchWrite {
        generation: Hash384,
        page: Tsp2LocalScanPage,
    },
    Local(Tsp2InventoryRequest),
    Checkpoint,
}
#[expect(
    clippy::large_enum_variant,
    reason = "one phase a refresh, replaced as it goes on"
)]
pub(super) enum Phase {
    Historical(Box<Tsp2HistoricalRecovery>),
    Notes {
        state: Tsp2PagedInventory,
        change: Option<Tsp2InventoryChange>,
    },
    Delta(Box<Tsp2InventorySpendDelta>),
    Full(Box<Tsp2InventorySpendScan>),
    Done,
}
pub struct Tsp2PagedRefresh {
    pub(super) anchor: Tsp2WalletAnchor,
    pub(super) committed: Tsp2PagedInventory,
    pub(super) phase: Phase,
    pub(super) checkpoint_due: bool,
    checkpoint_requested: bool,
    pub(super) result: Option<Tsp2PagedInventory>,
    failed: bool,
}
impl Tsp2PagedRefresh {
    pub fn start(
        anchor: Tsp2WalletAnchor,
        committed: &Tsp2PagedInventory,
        rescan: bool,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<Self, Tsp2WalletError> {
        if anchor.height() < committed.verified_height()
            || anchor.note_count() < committed.next_leaf_index()
        {
            return Err(Tsp2WalletError::AnchorMismatch);
        }
        let phase = if rescan || committed.verified_height() == 0 {
            Phase::Historical(Box::new(Tsp2HistoricalRecovery::new_paged(&anchor, rng)?))
        } else {
            Phase::Notes {
                state: committed.clone(),
                change: None,
            }
        };
        Ok(Self {
            anchor,
            committed: committed.clone(),
            phase,
            checkpoint_due: true,
            checkpoint_requested: false,
            result: None,
            failed: false,
        })
    }
    pub fn anchor(&self) -> &Tsp2WalletAnchor {
        &self.anchor
    }
    pub fn is_complete(&self) -> bool {
        matches!(self.phase, Phase::Done) && self.result.is_some() && !self.failed
    }
    pub fn scratch_generation(&self) -> Option<Hash384> {
        match &self.phase {
            Phase::Historical(recovery) => Some(recovery.generation()),
            _ => None,
        }
    }
    pub fn working_inventory(&self) -> &Tsp2PagedInventory {
        match &self.phase {
            Phase::Historical(recovery) => recovery.working_inventory().unwrap_or(&self.committed),
            Phase::Notes { state, .. } => state,
            Phase::Delta(scan) => scan.inventory(),
            Phase::Full(scan) => scan.inventory(),
            Phase::Done => self.result.as_ref().unwrap_or(&self.committed),
        }
    }
    pub fn proof_base(&self) -> Option<&Tsp2PagedInventory> {
        match &self.phase {
            Phase::Delta(scan) => Some(scan.base()),
            _ => None,
        }
    }
    pub fn next(
        &mut self,
        account: &Tsp2WalletAccount,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<Option<Tsp2PagedRequest>, Tsp2WalletError> {
        if self.failed {
            return Err(Tsp2WalletError::SealedState);
        }
        if self.checkpoint_requested {
            return Ok(Some(Tsp2PagedRequest::Checkpoint));
        }
        let result = self.poll(account, rng);
        if result.is_err() {
            self.failed = true;
        }
        result
    }
    fn poll(
        &mut self,
        account: &Tsp2WalletAccount,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<Option<Tsp2PagedRequest>, Tsp2WalletError> {
        loop {
            let request = match &mut self.phase {
                Phase::Historical(recovery) => {
                    // Persist the acknowledged output before advancing the sort.
                    // The first write of a new pass can reclaim the old input.
                    if self.checkpoint_due && recovery.checkpoint_ready() {
                        self.checkpoint_requested = true;
                        return Ok(Some(Tsp2PagedRequest::Checkpoint));
                    }
                    let request = recovery.next(account)?;
                    if request == Some(Tsp2HistoricalRequest::Inventory) {
                        if let Some(request) = recovery.inventory_next(account, rng)? {
                            return Ok(Some(Tsp2PagedRequest::Local(request)));
                        }
                        self.checkpoint_due = true;
                        continue;
                    }
                    if self.checkpoint_due && recovery.checkpoint_ready() {
                        self.checkpoint_requested = true;
                        return Ok(Some(Tsp2PagedRequest::Checkpoint));
                    }
                    match request {
                        Some(Tsp2HistoricalRequest::Notes { from }) => {
                            Some(Tsp2PagedRequest::Notes { from })
                        }
                        Some(Tsp2HistoricalRequest::Keys { at_height, after }) => {
                            Some(Tsp2PagedRequest::Keys { at_height, after })
                        }
                        Some(Tsp2HistoricalRequest::Read(page)) => {
                            Some(Tsp2PagedRequest::ScratchRead {
                                generation: recovery.generation(),
                                page,
                            })
                        }
                        Some(Tsp2HistoricalRequest::Write(page)) => {
                            Some(Tsp2PagedRequest::ScratchWrite {
                                generation: recovery.generation(),
                                page,
                            })
                        }
                        Some(Tsp2HistoricalRequest::Inventory) => {
                            return Err(Tsp2WalletError::OutOfTurn);
                        }
                        None => {
                            let Phase::Historical(recovery) =
                                std::mem::replace(&mut self.phase, Phase::Done)
                            else {
                                return Err(Tsp2WalletError::OutOfTurn);
                            };
                            self.result = Some(recovery.into_inventory(&self.anchor)?);
                            None
                        }
                    }
                }
                Phase::Notes { state, change } => {
                    if let Some(change) = change {
                        if let Some(request) = change.next(account, rng)? {
                            return Ok(Some(Tsp2PagedRequest::Local(request)));
                        }
                        let Phase::Notes { state, change } = &mut self.phase else {
                            return Err(Tsp2WalletError::OutOfTurn);
                        };
                        *state = change.take().ok_or(Tsp2WalletError::OutOfTurn)?.finish()?;
                        self.checkpoint_due = true;
                        continue;
                    }
                    if self.checkpoint_due {
                        self.checkpoint_requested = true;
                        return Ok(Some(Tsp2PagedRequest::Checkpoint));
                    }
                    if state.next_leaf_index() < self.anchor.note_count() {
                        let from = u64::try_from(state.next_leaf_index())
                            .map_err(|_| Tsp2WalletError::MalformedState)?;
                        Some(Tsp2PagedRequest::Notes { from })
                    } else {
                        if state.tree != *self.anchor.note_tree_state() {
                            return Err(Tsp2WalletError::AnchorMismatch);
                        }
                        self.phase = Phase::Delta(Box::new(Tsp2InventorySpendDelta::new(
                            state,
                            &self.anchor,
                        )?));
                        continue;
                    }
                }
                Phase::Delta(scan) => match scan.next(account, rng)? {
                    Some(Tsp2InventoryDeltaRequest::Proof {
                        from_height,
                        at_height,
                        root,
                    }) => Some(Tsp2PagedRequest::Proof {
                        from_height,
                        at_height,
                        root,
                    }),
                    Some(Tsp2InventoryDeltaRequest::Local(request)) => {
                        Some(Tsp2PagedRequest::Local(request))
                    }
                    Some(Tsp2InventoryDeltaRequest::Checkpoint) => {
                        self.checkpoint_requested = true;
                        Some(Tsp2PagedRequest::Checkpoint)
                    }
                    None => {
                        let Phase::Delta(scan) = std::mem::replace(&mut self.phase, Phase::Done)
                        else {
                            return Err(Tsp2WalletError::OutOfTurn);
                        };
                        self.result = Some(scan.finish(&self.anchor)?);
                        None
                    }
                },
                Phase::Full(scan) => match scan.next(account, rng)? {
                    Some(Tsp2InventorySpendRequest::Keys { at_height, after }) => {
                        Some(Tsp2PagedRequest::Keys { at_height, after })
                    }
                    Some(Tsp2InventorySpendRequest::Local(request)) => {
                        Some(Tsp2PagedRequest::Local(request))
                    }
                    Some(Tsp2InventorySpendRequest::Checkpoint) => {
                        self.checkpoint_requested = true;
                        Some(Tsp2PagedRequest::Checkpoint)
                    }
                    None => {
                        let Phase::Full(scan) = std::mem::replace(&mut self.phase, Phase::Done)
                        else {
                            return Err(Tsp2WalletError::OutOfTurn);
                        };
                        self.result = Some(scan.finish(&self.anchor)?);
                        None
                    }
                },
                Phase::Done => return Ok(None),
            };
            return Ok(request);
        }
    }
    pub fn take_notes(
        &mut self,
        account: &Tsp2WalletAccount,
        rows: &[Tsp2ServedNote],
    ) -> Result<(), Tsp2WalletError> {
        if self.checkpoint_requested {
            return Err(Tsp2WalletError::OutOfTurn);
        }
        match &mut self.phase {
            Phase::Historical(recovery) => recovery.take_notes(rows)?,
            Phase::Notes { state, change } => {
                if change.is_some()
                    || rows.is_empty()
                    || rows.len() > 512
                    || u128::from(rows[0].leaf_index) != state.next_leaf_index()
                {
                    return Err(Tsp2WalletError::OutOfTurn);
                }
                let end = rows
                    .iter()
                    .position(|row| u128::from(row.leaf_index) >= self.anchor.note_count())
                    .unwrap_or(rows.len());
                if end == 0 {
                    return Err(Tsp2WalletError::OutOfTurn);
                }
                *change = Some(Tsp2InventoryChange::append_page(
                    state,
                    account,
                    &rows[..end],
                    None,
                )?);
            }
            _ => return Err(Tsp2WalletError::OutOfTurn),
        }
        self.checkpoint_due = true;
        Ok(())
    }
    pub fn take_keys(
        &mut self,
        height: u64,
        keys: &[Hash384],
        next: Option<Hash384>,
    ) -> Result<(), Tsp2WalletError> {
        if self.checkpoint_requested {
            return Err(Tsp2WalletError::OutOfTurn);
        }
        match &mut self.phase {
            Phase::Historical(recovery) => recovery.take_keys(height, keys, next)?,
            Phase::Full(scan) => scan.take_keys(height, keys, next)?,
            _ => return Err(Tsp2WalletError::OutOfTurn),
        }
        self.checkpoint_due = true;
        Ok(())
    }
    pub fn take_proof(&mut self, bytes: &[u8], next: Option<u64>) -> Result<(), Tsp2WalletError> {
        if self.checkpoint_requested {
            return Err(Tsp2WalletError::OutOfTurn);
        }
        let Phase::Delta(scan) = &mut self.phase else {
            return Err(Tsp2WalletError::OutOfTurn);
        };
        scan.take_proof(bytes, next)
    }
    pub fn proof_unavailable(&mut self) -> Result<(), Tsp2WalletError> {
        if self.checkpoint_requested {
            return Err(Tsp2WalletError::OutOfTurn);
        }
        if !matches!(self.phase, Phase::Delta(_)) {
            return Err(Tsp2WalletError::OutOfTurn);
        }
        let Phase::Delta(scan) = std::mem::replace(&mut self.phase, Phase::Done) else {
            return Err(Tsp2WalletError::OutOfTurn);
        };
        self.phase = Phase::Full(Box::new(Tsp2InventorySpendScan::new(
            &scan.fallback_base(),
            &self.anchor,
        )?));
        self.checkpoint_due = true;
        Ok(())
    }
    pub fn take_scratch_read(
        &mut self,
        account: &Tsp2WalletAccount,
        bytes: &[u8],
    ) -> Result<(), Tsp2WalletError> {
        let Phase::Historical(recovery) = &mut self.phase else {
            return Err(Tsp2WalletError::OutOfTurn);
        };
        recovery.take_read(account, bytes)
    }
    pub fn scratch_write_bytes(
        &mut self,
        account: &Tsp2WalletAccount,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<&[u8], Tsp2WalletError> {
        let Phase::Historical(recovery) = &mut self.phase else {
            return Err(Tsp2WalletError::OutOfTurn);
        };
        recovery.write_bytes(account, rng)
    }
    pub fn scratch_written(&mut self) -> Result<(), Tsp2WalletError> {
        let Phase::Historical(recovery) = &mut self.phase else {
            return Err(Tsp2WalletError::OutOfTurn);
        };
        recovery.written()?;
        self.checkpoint_due = true;
        Ok(())
    }
    pub fn take_read(
        &mut self,
        account: &Tsp2WalletAccount,
        id: Hash384,
        bytes: &[u8],
    ) -> Result<(), Tsp2WalletError> {
        match &mut self.phase {
            Phase::Historical(recovery) => recovery.inventory_read(account, id, bytes),
            Phase::Notes {
                change: Some(change),
                ..
            } => change.take_read(account, id, bytes),
            Phase::Delta(scan) => scan.take_read(account, id, bytes),
            Phase::Full(scan) => scan.take_read(account, id, bytes),
            _ => Err(Tsp2WalletError::OutOfTurn),
        }
    }
    pub fn write_bytes(&self, id: Hash384) -> Result<&[u8], Tsp2WalletError> {
        match &self.phase {
            Phase::Historical(recovery) => recovery.inventory_write_bytes(id),
            Phase::Notes {
                change: Some(change),
                ..
            } => change.write_bytes(id),
            Phase::Delta(scan) => scan.write_bytes(id),
            Phase::Full(scan) => scan.write_bytes(id),
            _ => Err(Tsp2WalletError::OutOfTurn),
        }
    }
    pub fn written(&mut self, id: Hash384) -> Result<(), Tsp2WalletError> {
        match &mut self.phase {
            Phase::Historical(recovery) => recovery.inventory_written(id),
            Phase::Notes {
                change: Some(change),
                ..
            } => change.written(id),
            Phase::Delta(scan) => scan.written(id),
            Phase::Full(scan) => scan.written(id),
            _ => Err(Tsp2WalletError::OutOfTurn),
        }
    }
    pub fn checkpoint_written(&mut self) -> Result<(), Tsp2WalletError> {
        if !self.checkpoint_requested {
            return Err(Tsp2WalletError::OutOfTurn);
        }
        match &mut self.phase {
            Phase::Delta(scan) => scan.checkpoint_written()?,
            Phase::Full(scan) => scan.checkpoint_written()?,
            _ => {}
        }
        self.checkpoint_requested = false;
        self.checkpoint_due = false;
        Ok(())
    }
    pub fn unpublished(
        &mut self,
        account: &Tsp2WalletAccount,
        records: &Tsp2WalletRecords,
    ) -> Result<(), Tsp2WalletError> {
        if self.committed.note_count() != 0 || records.holds(account.owner(), &self.anchor)? {
            return Err(Tsp2WalletError::NotesUnavailable(0));
        }
        let mut state = self.committed.clone();
        state.tree = self.anchor.note_tree_state().clone();
        state.finish_proven_spends(&self.anchor, self.anchor.permanent_nullifier_root())?;
        self.phase = Phase::Done;
        self.result = Some(state);
        self.failed = false;
        self.checkpoint_requested = false;
        Ok(())
    }
    pub fn finish(self) -> Result<(Tsp2WalletAnchor, Tsp2PagedInventory), Tsp2WalletError> {
        if !self.is_complete() {
            return Err(Tsp2WalletError::OutOfTurn);
        }
        Ok((self.anchor, self.result.ok_or(Tsp2WalletError::OutOfTurn)?))
    }
}

mod checkpoint;
pub use checkpoint::TSP2_PAGED_REFRESH_MAX_CHECKPOINT;

#[cfg(test)]
mod tests;
