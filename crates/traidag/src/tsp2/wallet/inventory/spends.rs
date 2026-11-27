//! Merge the complete public sorted nullifier stream with the local encrypted live-key index.
use super::inventory_change::Tsp2InventoryChange;
use super::inventory_io::{
    Tsp2InventoryCommand as Command, Tsp2InventoryOperation as Operation, Tsp2InventoryRequest,
};
use super::inventory_pages::{Tsp2InventoryCell, Tsp2InventoryTree};
use super::inventory_state::Tsp2PagedInventory;
use super::{Tsp2WalletAccount, Tsp2WalletAnchor, Tsp2WalletError};
use crate::tsp2::Tsp2NullifierKeyRootCheck;
use crate::{Decoder, Encoder};
use rand_core::{CryptoRng, RngCore};
use std::collections::VecDeque;
use tenrai_primitives::Hash384;

const CHECKPOINT_LIMIT: usize = 40_960;
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Tsp2InventorySpendRequest {
    Keys {
        at_height: u64,
        after: Option<Hash384>,
    },
    Local(Tsp2InventoryRequest),
    Checkpoint,
}
pub struct Tsp2InventorySpendScan {
    state: Tsp2PagedInventory,
    height: u64,
    target_root: Hash384,
    check: Tsp2NullifierKeyRootCheck,
    remote_after: Option<Hash384>,
    remote_end: bool,
    remote_pending: bool,
    needs_checkpoint: bool,
    keys: VecDeque<Hash384>,
    owned_after: Option<Hash384>,
    owned: VecDeque<Tsp2InventoryCell>,
    owned_end: bool,
    range: Option<Operation>,
    change: Option<Tsp2InventoryChange>,
    complete: bool,
    failed: bool,
}
impl Tsp2InventorySpendScan {
    pub fn new(
        state: &Tsp2PagedInventory,
        anchor: &Tsp2WalletAnchor,
    ) -> Result<Self, Tsp2WalletError> {
        if &state.tree != anchor.note_tree_state() || state.verified_height > anchor.height() {
            return Err(Tsp2WalletError::AnchorMismatch);
        }
        Ok(Self {
            state: state.clone(),
            height: anchor.height(),
            target_root: anchor.permanent_nullifier_root(),
            check: Tsp2NullifierKeyRootCheck::default(),
            remote_after: None,
            remote_end: false,
            remote_pending: false,
            needs_checkpoint: false,
            keys: VecDeque::new(),
            owned_after: None,
            owned: VecDeque::new(),
            owned_end: false,
            range: None,
            change: None,
            complete: false,
            failed: false,
        })
    }
    pub fn next(
        &mut self,
        account: &Tsp2WalletAccount,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<Option<Tsp2InventorySpendRequest>, Tsp2WalletError> {
        if self.failed {
            return Err(Tsp2WalletError::SealedState);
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
    ) -> Result<Option<Tsp2InventorySpendRequest>, Tsp2WalletError> {
        if self.complete {
            return Ok(None);
        }
        loop {
            if let Some(change) = &mut self.change {
                if let Some(request) = change.next(account, rng)? {
                    return Ok(Some(Tsp2InventorySpendRequest::Local(request)));
                }
                self.state = self
                    .change
                    .take()
                    .ok_or(Tsp2WalletError::OutOfTurn)?
                    .finish()?;
            }
            if let Some(range) = &mut self.range {
                if let Some(request) = range.next(account, rng)? {
                    return Ok(Some(Tsp2InventorySpendRequest::Local(request)));
                }
                let cells = self
                    .range
                    .take()
                    .ok_or(Tsp2WalletError::OutOfTurn)?
                    .finish()?
                    .cells;
                if cells.len() < 128 {
                    self.owned_end = true;
                }
                for cell in &cells {
                    if cell.key.len() != 48 || cell.value.len() != 8 {
                        return Err(Tsp2WalletError::SealedState);
                    }
                }
                self.owned = cells.into();
            }
            if self.remote_pending {
                return Ok(Some(Tsp2InventorySpendRequest::Keys {
                    at_height: self.height,
                    after: self.remote_after,
                }));
            }
            if self.keys.is_empty() {
                if self.needs_checkpoint {
                    return Ok(Some(Tsp2InventorySpendRequest::Checkpoint));
                }
                if self.remote_end {
                    if self
                        .check
                        .root()
                        .map_err(|e| Tsp2WalletError::Nullifiers(e.to_string()))?
                        != self.target_root
                    {
                        return Err(Tsp2WalletError::AnchorMismatch);
                    }
                    self.complete = true;
                    return Ok(None);
                }
                self.remote_pending = true;
                return Ok(Some(Tsp2InventorySpendRequest::Keys {
                    at_height: self.height,
                    after: self.remote_after,
                }));
            }
            if self.owned.is_empty() && !self.owned_end {
                self.range = Some(Operation::new(
                    self.state.binding,
                    Tsp2InventoryTree::Nullifiers,
                    self.state.root(Tsp2InventoryTree::Nullifiers),
                    Command::Range {
                        after: self.owned_after.map(|key| key.as_bytes().to_vec()),
                        reverse: false,
                        limit: 128,
                    },
                )?);
                continue;
            }
            let public = *self.keys.front().ok_or(Tsp2WalletError::OutOfTurn)?;
            let local = self.owned.front().map(|cell| {
                Hash384(
                    cell.key
                        .as_slice()
                        .try_into()
                        .expect("local key length checked when the page was opened"),
                )
            });
            match local.map(|key| key.cmp(&public)) {
                None | Some(std::cmp::Ordering::Greater) => {
                    self.keys.pop_front();
                }
                Some(std::cmp::Ordering::Less) => {
                    self.owned.pop_front();
                    self.owned_after = local;
                }
                Some(std::cmp::Ordering::Equal) => {
                    self.keys.pop_front();
                    self.owned.pop_front();
                    self.owned_after = local;
                    self.change = Some(Tsp2InventoryChange::spend_key(&self.state, public));
                }
            }
        }
    }
    pub fn take_keys(
        &mut self,
        height: u64,
        keys: &[Hash384],
        next: Option<Hash384>,
    ) -> Result<(), Tsp2WalletError> {
        if !self.remote_pending
            || self.remote_end
            || !self.keys.is_empty()
            || height != self.height
            || self.needs_checkpoint
            || keys.len() > 512
            || keys.windows(2).any(|pair| pair[0] >= pair[1])
            || keys
                .first()
                .is_some_and(|key| self.remote_after.is_some_and(|after| *key <= after))
            || next.is_some_and(|cursor| {
                self.remote_after.is_some_and(|after| cursor <= after)
                    || keys.last().is_some_and(|key| cursor < *key)
            })
        {
            return Err(Tsp2WalletError::OutOfTurn);
        }
        let mut check = self.check.clone();
        check
            .insert_keys(keys)
            .map_err(|e| Tsp2WalletError::Nullifiers(e.to_string()))?;
        self.check = check;
        self.keys = keys.iter().copied().collect();
        self.remote_after = next;
        self.remote_end = next.is_none();
        self.remote_pending = false;
        self.needs_checkpoint = true;
        Ok(())
    }
    pub fn take_read(
        &mut self,
        account: &Tsp2WalletAccount,
        id: Hash384,
        sealed: &[u8],
    ) -> Result<(), Tsp2WalletError> {
        if let Some(change) = &mut self.change {
            return change.take_read(account, id, sealed);
        }
        self.range
            .as_mut()
            .ok_or(Tsp2WalletError::OutOfTurn)?
            .take_read(account, id, sealed)
    }
    pub fn write_bytes(&self, id: Hash384) -> Result<&[u8], Tsp2WalletError> {
        self.change
            .as_ref()
            .ok_or(Tsp2WalletError::OutOfTurn)?
            .write_bytes(id)
    }
    pub fn written(&mut self, id: Hash384) -> Result<(), Tsp2WalletError> {
        self.change
            .as_mut()
            .ok_or(Tsp2WalletError::OutOfTurn)?
            .written(id)
    }
    pub fn checkpoint_written(&mut self) -> Result<(), Tsp2WalletError> {
        if !self.needs_checkpoint
            || !self.keys.is_empty()
            || self.change.is_some()
            || self.range.is_some()
            || self.remote_pending
        {
            return Err(Tsp2WalletError::OutOfTurn);
        }
        self.needs_checkpoint = false;
        Ok(())
    }
    /// This plaintext is included only inside the account-authenticated checkpoint envelope.
    pub(super) fn checkpoint(&self) -> Result<Vec<u8>, Tsp2WalletError> {
        if self.failed
            || !self.keys.is_empty()
            || self.change.is_some()
            || self.range.is_some()
            || self.remote_pending
        {
            return Err(Tsp2WalletError::OutOfTurn);
        }
        let mut out = Encoder::default();
        out.u16(1);
        out.u64(self.height);
        out.hash384(self.target_root);
        let state = self.state.encode();
        out.u32(state.len() as u32);
        out.bytes(&state);
        let check = self.check.checkpoint();
        out.u32(check.len() as u32);
        out.bytes(&check);
        for cursor in [self.remote_after, self.owned_after] {
            out.u8(u8::from(cursor.is_some()));
            if let Some(cursor) = cursor {
                out.hash384(cursor);
            }
        }
        out.u8(u8::from(self.remote_end));
        let bytes = out.finish();
        if bytes.len() > CHECKPOINT_LIMIT {
            return Err(Tsp2WalletError::MalformedState);
        }
        Ok(bytes)
    }
    pub(super) fn resume(anchor: &Tsp2WalletAnchor, bytes: &[u8]) -> Result<Self, Tsp2WalletError> {
        if bytes.len() > CHECKPOINT_LIMIT {
            return Err(Tsp2WalletError::SealedState);
        }
        let bad = |_| Tsp2WalletError::SealedState;
        let mut input = Decoder::new(bytes);
        if input.u16().map_err(bad)? != 1
            || input.u64().map_err(bad)? != anchor.height()
            || input.hash384().map_err(bad)? != anchor.permanent_nullifier_root()
        {
            return Err(Tsp2WalletError::SealedState);
        }
        let count =
            usize::try_from(input.u32().map_err(bad)?).map_err(|_| Tsp2WalletError::SealedState)?;
        if count > 8192 {
            return Err(Tsp2WalletError::SealedState);
        }
        let state = Tsp2PagedInventory::decode(input.bytes(count).map_err(bad)?)?;
        let count =
            usize::try_from(input.u32().map_err(bad)?).map_err(|_| Tsp2WalletError::SealedState)?;
        if count > 32_768 {
            return Err(Tsp2WalletError::SealedState);
        }
        let check = Tsp2NullifierKeyRootCheck::from_checkpoint(input.bytes(count).map_err(bad)?)
            .map_err(|_| Tsp2WalletError::SealedState)?;
        let mut cursors = [None; 2];
        for cursor in &mut cursors {
            *cursor = match input.u8().map_err(bad)? {
                0 => None,
                1 => Some(input.hash384().map_err(bad)?),
                _ => return Err(Tsp2WalletError::SealedState),
            };
        }
        let end = match input.u8().map_err(bad)? {
            0 => false,
            1 => true,
            _ => return Err(Tsp2WalletError::SealedState),
        };
        input.ensure_finished().map_err(bad)?;
        if (!end
            && check
                .previous()
                .is_some_and(|key| cursors[0].is_none_or(|after| key > after)))
            || (end && cursors[0].is_some())
            || cursors[1].is_some_and(|owned| check.previous().is_none_or(|public| owned > public))
        {
            return Err(Tsp2WalletError::SealedState);
        }
        let mut scan = Self::new(&state, anchor)?;
        scan.check = check;
        scan.remote_after = cursors[0];
        scan.owned_after = cursors[1];
        scan.remote_end = end;
        Ok(scan)
    }
    pub(super) fn inventory(&self) -> &Tsp2PagedInventory {
        &self.state
    }
    pub fn finish(
        mut self,
        anchor: &Tsp2WalletAnchor,
    ) -> Result<Tsp2PagedInventory, Tsp2WalletError> {
        if !self.complete || self.failed || self.height != anchor.height() {
            return Err(Tsp2WalletError::OutOfTurn);
        }
        self.state.finish_full_scan(anchor, &self.check)?;
        Ok(self.state)
    }
}

#[cfg(test)]
#[path = "tests/spends.rs"]
pub(crate) mod tests;
