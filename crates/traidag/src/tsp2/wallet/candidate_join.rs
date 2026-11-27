//! Merge account-local candidates against the complete certified public nullifier-key stream.
//! Survivor files remain provisional until the root matches and every output write is durable.

use super::candidate_stream::CandidateStream;
use super::local_pages::{
    self, TSP2_LOCAL_SCAN_PAGE_ROWS as PAGE, Tsp2LocalScanBinding, Tsp2LocalScanCandidate as Row,
    Tsp2LocalScanOrder, Tsp2LocalScanPage,
};
use super::{Tsp2WalletAccount, Tsp2WalletError};
use crate::tsp2::{TSP2_NULLIFIER_UPDATE_MAX_ROWS, Tsp2NullifierKeyRootCheck};
use rand_core::{CryptoRng, RngCore};
use std::collections::VecDeque;
use tenrai_primitives::Hash384;

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Tsp2LocalJoinRequest {
    Read(Tsp2LocalScanPage),
    Keys {
        at_height: u64,
        after: Option<Hash384>,
    },
    Write(Tsp2LocalScanPage),
}

pub struct Tsp2LocalCandidateJoin {
    binding: Tsp2LocalScanBinding,
    height: u64,
    candidates: CandidateStream,
    keys: VecDeque<Hash384>,
    cursor: Option<Hash384>,
    ended: bool,
    verified: bool,
    root: Tsp2NullifierKeyRootCheck,
    output: Vec<Row>,
    written: u64,
    pending: Option<Tsp2LocalJoinRequest>,
    ciphertext: Option<Vec<u8>>,
    done: bool,
}

impl Tsp2LocalCandidateJoin {
    pub fn new(
        binding: Tsp2LocalScanBinding,
        height: u64,
        candidate_pass: u16,
        candidates: u64,
    ) -> Self {
        Self {
            binding,
            height,
            candidates: CandidateStream::new(
                binding,
                Tsp2LocalScanOrder::Nullifier,
                candidate_pass,
                candidates,
            ),
            keys: VecDeque::new(),
            cursor: None,
            ended: false,
            verified: false,
            root: Tsp2NullifierKeyRootCheck::default(),
            output: Vec::with_capacity(PAGE),
            written: 0,
            pending: None,
            ciphertext: None,
            done: false,
        }
    }

    pub const fn complete(&self) -> Option<u64> {
        if self.done { Some(self.written) } else { None }
    }

    pub fn next(&mut self) -> Result<Option<Tsp2LocalJoinRequest>, Tsp2WalletError> {
        if let Some(request) = self.pending {
            return Ok(Some(request));
        }
        loop {
            if self.done {
                return Ok(None);
            }
            let request = if self.output.len() == PAGE
                || (self.candidates.done()
                    && self.ended
                    && self.keys.is_empty()
                    && !self.output.is_empty())
            {
                Some(Tsp2LocalJoinRequest::Write(Tsp2LocalScanPage {
                    order: Tsp2LocalScanOrder::Leaf,
                    pass: 0,
                    index: self.written / PAGE as u64,
                }))
            } else if let Some(page) = self.candidates.read() {
                Some(Tsp2LocalJoinRequest::Read(page))
            } else if self.keys.is_empty() && !self.ended {
                Some(Tsp2LocalJoinRequest::Keys {
                    at_height: self.height,
                    after: self.cursor,
                })
            } else {
                None
            };
            if let Some(request) = request {
                self.pending = Some(request);
                return Ok(Some(request));
            }
            match (self.candidates.peek(), self.keys.front().copied()) {
                (Some(candidate), Some(key)) => match candidate.key.cmp(&key) {
                    std::cmp::Ordering::Less => self.output.push(self.candidates.pop()?),
                    std::cmp::Ordering::Equal => {
                        self.candidates.pop()?;
                        self.keys.pop_front();
                    }
                    std::cmp::Ordering::Greater => {
                        self.keys.pop_front();
                    }
                },
                (Some(_), None) if self.ended => self.output.push(self.candidates.pop()?),
                (None, Some(_)) if self.candidates.done() => {
                    self.keys.pop_front();
                }
                (None, None) if self.candidates.done() && self.ended && self.verified => {
                    self.done = true;
                    return Ok(None);
                }
                _ => return Err(Tsp2WalletError::OutOfTurn),
            }
        }
    }

    pub fn take_read(
        &mut self,
        account: &Tsp2WalletAccount,
        sealed: &[u8],
    ) -> Result<(), Tsp2WalletError> {
        if !matches!(self.pending, Some(Tsp2LocalJoinRequest::Read(_))) {
            return Err(Tsp2WalletError::OutOfTurn);
        }
        self.candidates.take_read(account, sealed)?;
        self.pending = None;
        Ok(())
    }

    pub fn take_keys(
        &mut self,
        height: u64,
        keys: &[Hash384],
        next: Option<Hash384>,
    ) -> Result<(), Tsp2WalletError> {
        if !matches!(self.pending, Some(Tsp2LocalJoinRequest::Keys { .. })) {
            return Err(Tsp2WalletError::OutOfTurn);
        }
        if height != self.height
            || keys.len() > TSP2_NULLIFIER_UPDATE_MAX_ROWS
            || keys
                .first()
                .is_some_and(|key| self.cursor.is_some_and(|after| *key <= after))
            || next.is_some_and(|next| {
                self.cursor.is_some_and(|after| next <= after)
                    || keys.last().is_some_and(|last| next < *last)
            })
        {
            return Err(Tsp2WalletError::SealedState);
        }
        let mut candidate = self.root.clone();
        candidate
            .insert_keys(keys)
            .map_err(|error| Tsp2WalletError::Nullifiers(error.to_string()))?;
        if next.is_none()
            && candidate
                .root()
                .map_err(|error| Tsp2WalletError::Nullifiers(error.to_string()))?
                != self.binding.nullifier_root
        {
            return Err(Tsp2WalletError::Nullifiers(
                "the sorted key stream does not rebuild the certified anchor".to_owned(),
            ));
        }
        self.root = candidate;
        self.keys = keys.to_vec().into();
        self.cursor = next;
        self.ended = next.is_none();
        self.verified = self.ended;
        self.pending = None;
        Ok(())
    }

    pub fn write_bytes(
        &mut self,
        account: &Tsp2WalletAccount,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<&[u8], Tsp2WalletError> {
        let Some(Tsp2LocalJoinRequest::Write(page)) = self.pending else {
            return Err(Tsp2WalletError::OutOfTurn);
        };
        if self.ciphertext.is_none() {
            self.output
                .sort_by(|left, right| left.compare(*right, Tsp2LocalScanOrder::Leaf));
            self.ciphertext = Some(local_pages::seal(
                self.binding,
                account,
                page,
                &self.output,
                rng,
            )?);
        }
        Ok(self
            .ciphertext
            .as_deref()
            .expect("sealed provisional survivors"))
    }

    pub fn written(&mut self) -> Result<(), Tsp2WalletError> {
        if !matches!(self.pending, Some(Tsp2LocalJoinRequest::Write(_))) {
            return Err(Tsp2WalletError::OutOfTurn);
        }
        self.written = self
            .written
            .checked_add(self.output.len() as u64)
            .ok_or(Tsp2WalletError::MalformedState)?;
        self.output.clear();
        self.ciphertext = None;
        self.pending = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests;

mod checkpoint;
