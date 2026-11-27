//! Bounded live spend-proof application with a retained pre-proof fallback root.
use super::inventory_change::Tsp2InventoryChange;
use super::inventory_io::Tsp2InventoryRequest;
use super::inventory_state::Tsp2PagedInventory;
use super::{Tsp2WalletAccount, Tsp2WalletAnchor, Tsp2WalletError};
use crate::tsp2::{Tsp2NullifierKeyRootCheck, Tsp2NullifierUpdateProof};
use crate::{Decoder, Encoder};
use rand_core::{CryptoRng, RngCore};
use std::collections::VecDeque;
use tenrai_primitives::Hash384;

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Tsp2InventoryDeltaRequest {
    Proof {
        from_height: u64,
        at_height: u64,
        root: Hash384,
    },
    Local(Tsp2InventoryRequest),
    Checkpoint,
}
pub struct Tsp2InventorySpendDelta {
    base: Tsp2PagedInventory,
    state: Tsp2PagedInventory,
    height: u64,
    target_root: Hash384,
    root: Hash384,
    next_height: u64,
    keys: VecDeque<Hash384>,
    change: Option<Tsp2InventoryChange>,
    requested: bool,
    checkpoint: bool,
    complete: bool,
    failed: bool,
}
impl Tsp2InventorySpendDelta {
    pub fn new(
        state: &Tsp2PagedInventory,
        anchor: &Tsp2WalletAnchor,
    ) -> Result<Self, Tsp2WalletError> {
        if &state.tree != anchor.note_tree_state()
            || state.verified_height > anchor.height()
            || anchor.height() == u64::MAX
        {
            return Err(Tsp2WalletError::AnchorMismatch);
        }
        let next_height = state
            .verified_height
            .checked_add(1)
            .ok_or(Tsp2WalletError::MalformedState)?;
        Ok(Self {
            base: state.clone(),
            state: state.clone(),
            height: anchor.height(),
            target_root: anchor.permanent_nullifier_root(),
            root: state.nullifier_root,
            next_height,
            keys: VecDeque::new(),
            change: None,
            requested: false,
            checkpoint: false,
            complete: false,
            failed: false,
        })
    }
    pub fn next(
        &mut self,
        account: &Tsp2WalletAccount,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<Option<Tsp2InventoryDeltaRequest>, Tsp2WalletError> {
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
    ) -> Result<Option<Tsp2InventoryDeltaRequest>, Tsp2WalletError> {
        if self.complete {
            return Ok(None);
        }
        loop {
            if let Some(change) = &mut self.change {
                if let Some(request) = change.next(account, rng)? {
                    return Ok(Some(Tsp2InventoryDeltaRequest::Local(request)));
                }
                self.state = self
                    .change
                    .take()
                    .ok_or(Tsp2WalletError::OutOfTurn)?
                    .finish()?;
            }
            if let Some(key) = self.keys.pop_front() {
                self.change = Some(Tsp2InventoryChange::spend_key(&self.state, key));
                continue;
            }
            if self.checkpoint {
                return Ok(Some(Tsp2InventoryDeltaRequest::Checkpoint));
            }
            if self.next_height > self.height {
                if self.root != self.target_root {
                    return Err(Tsp2WalletError::AnchorMismatch);
                }
                self.complete = true;
                return Ok(None);
            }
            self.requested = true;
            return Ok(Some(Tsp2InventoryDeltaRequest::Proof {
                from_height: self.next_height,
                at_height: self.height,
                root: self.root,
            }));
        }
    }
    pub fn take_proof(&mut self, proof: &[u8], next: Option<u64>) -> Result<(), Tsp2WalletError> {
        if !self.requested
            || self.checkpoint
            || !self.keys.is_empty()
            || self.change.is_some()
            || proof.len() > 8 * 1024 * 1024
        {
            return Err(Tsp2WalletError::OutOfTurn);
        }
        let after = self
            .height
            .checked_add(1)
            .ok_or(Tsp2WalletError::MalformedState)?;
        let next = next.unwrap_or(after);
        if next <= self.next_height || next > after {
            return Err(Tsp2WalletError::OutOfTurn);
        }
        let proof = Tsp2NullifierUpdateProof::decode(proof)
            .map_err(|error| Tsp2WalletError::Nullifiers(error.to_string()))?;
        let root = proof
            .apply(self.root)
            .map_err(|error| Tsp2WalletError::Nullifiers(error.to_string()))?;
        self.keys = proof
            .nullifiers()
            .iter()
            .copied()
            .map(Tsp2NullifierKeyRootCheck::key_of)
            .collect();
        self.root = root;
        self.next_height = next;
        self.requested = false;
        self.checkpoint = true;
        Ok(())
    }
    pub fn take_read(
        &mut self,
        account: &Tsp2WalletAccount,
        id: Hash384,
        sealed: &[u8],
    ) -> Result<(), Tsp2WalletError> {
        self.change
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
        if !self.checkpoint || self.requested || !self.keys.is_empty() || self.change.is_some() {
            return Err(Tsp2WalletError::OutOfTurn);
        }
        self.checkpoint = false;
        Ok(())
    }
    pub(super) fn checkpoint(&self) -> Result<Vec<u8>, Tsp2WalletError> {
        if self.failed || self.requested || !self.keys.is_empty() || self.change.is_some() {
            return Err(Tsp2WalletError::OutOfTurn);
        }
        let mut out = Encoder::default();
        out.u16(1);
        out.u64(self.height);
        out.hash384(self.target_root);
        for state in [&self.base, &self.state] {
            let bytes = state.encode();
            out.u32(bytes.len() as u32);
            out.bytes(&bytes);
        }
        out.hash384(self.root);
        out.u64(self.next_height);
        Ok(out.finish())
    }
    pub(super) fn resume(anchor: &Tsp2WalletAnchor, bytes: &[u8]) -> Result<Self, Tsp2WalletError> {
        if bytes.len() > 20_480 {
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
        let mut states = Vec::new();
        for _ in 0..2 {
            let count = input.u32().map_err(bad)? as usize;
            if count > 8192 {
                return Err(Tsp2WalletError::SealedState);
            }
            states.push(Tsp2PagedInventory::decode(
                input.bytes(count).map_err(bad)?,
            )?);
        }
        let state = states.pop().ok_or(Tsp2WalletError::SealedState)?;
        let base = states.pop().ok_or(Tsp2WalletError::SealedState)?;
        let root = input.hash384().map_err(bad)?;
        let next_height = input.u64().map_err(bad)?;
        input.ensure_finished().map_err(bad)?;
        if state.binding != base.binding
            || state.tree != base.tree
            || state.verified_height != base.verified_height
            || state.nullifier_root != base.nullifier_root
            || state.notes > base.notes
            || state.balance > base.balance
            || next_height <= base.verified_height
            || next_height > anchor.height().saturating_add(1)
        {
            return Err(Tsp2WalletError::SealedState);
        }
        let mut delta = Self::new(&base, anchor)?;
        delta.state = state;
        delta.root = root;
        delta.next_height = next_height;
        Ok(delta)
    }
    pub fn fallback_base(self) -> Tsp2PagedInventory {
        self.base
    }
    pub(super) fn base(&self) -> &Tsp2PagedInventory {
        &self.base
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
        self.state.finish_proven_spends(anchor, self.root)?;
        Ok(self.state)
    }
}
