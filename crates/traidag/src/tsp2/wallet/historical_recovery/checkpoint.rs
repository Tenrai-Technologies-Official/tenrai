//! Account-authenticated bounded restart state. A checkpoint never supplies finality itself.
use super::super::local_pages::checkpoint::{self as codec, Read};
use super::*;
use crate::{Encoder, tsp2::note_tree::TSP2_NOTE_TREE_STATE_BYTES};
use tenrai_auth::{SEALED_STATE_KEY_BYTES, open_state, seal_state};
use tenrai_primitives::sha384_domain_hash;
use zeroize::Zeroizing;

pub const TSP2_HISTORICAL_MAX_CHECKPOINT_BYTES: usize = 128 << 10;
const DOMAIN: &[u8] = b"TRAI/TSP2/WALLET-HISTORICAL-CHECKPOINT/V1";
const KEY_DOMAIN: &[u8] = b"TRAI/TSP2/WALLET-HISTORICAL-CHECKPOINT/KEY/V1";

impl Tsp2HistoricalRecovery {
    /// Only provisional paged roots are exposed for durable provider reachability. They are not
    /// a spendable balance until the controller installs the completed authenticated target.
    pub fn working_inventory(&self) -> Option<&Tsp2PagedInventory> {
        self.paged.as_ref()
    }
    /// A received public page and every started immutable write must finish first. Pending
    /// read-only requests are recomputed on restart and do not advance any remote cursor.
    pub fn checkpoint_ready(&self) -> bool {
        self.pending_notes.is_empty()
            && self.ciphertext.is_none()
            && self.change.is_none()
            && self.replay_rows.is_empty()
            && self.retained.is_empty()
            && self.notes.is_none()
            && !matches!(
                self.pending,
                Some(Tsp2HistoricalRequest::Write(_) | Tsp2HistoricalRequest::Inventory)
            )
            && self
                .sort
                .as_ref()
                .is_none_or(Tsp2LocalCandidateSort::checkpoint_ready)
            && self
                .join
                .as_ref()
                .is_none_or(Tsp2LocalCandidateJoin::checkpoint_ready)
            && (!matches!(self.phase, Phase::Replay | Phase::Complete) || self.paged.is_some())
    }

    pub fn seal_checkpoint(
        &self,
        account: &Tsp2WalletAccount,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<Vec<u8>, Tsp2WalletError> {
        let plain = Zeroizing::new(self.encode_checkpoint()?);
        let sealed = seal_state(
            &key(account),
            context(account, self.binding).as_bytes(),
            &plain,
            rng,
        );
        let mut out = Encoder::default();
        out.u16(1);
        out.hash384(self.binding.generation());
        out.bytes(&sealed);
        let bytes = out.finish();
        if bytes.len() > TSP2_HISTORICAL_MAX_CHECKPOINT_BYTES {
            return Err(Tsp2WalletError::SealedState);
        }
        Ok(bytes)
    }

    /// `anchor` must come from the wallet's independently authenticated checkpoint or verified
    /// chain view. A remote response, the local payload or its height alone cannot establish it.
    pub fn from_checkpoint(
        account: &Tsp2WalletAccount,
        anchor: &Tsp2WalletAnchor,
        sealed: &[u8],
    ) -> Result<Self, Tsp2WalletError> {
        if anchor.record.chain_id() != account.chain_id || sealed.len() < 2 + 48 + 40 {
            return Err(Tsp2WalletError::SealedState);
        }
        let mut envelope = Read::new(sealed, TSP2_HISTORICAL_MAX_CHECKPOINT_BYTES)?;
        if envelope.u16()? != 1 {
            return Err(Tsp2WalletError::SealedState);
        }
        let binding = Tsp2LocalScanBinding::at_generation(anchor, envelope.hash()?);
        let bytes = envelope.fixed(sealed.len() - 50)?;
        envelope.end()?;
        let plain = open_state(&key(account), context(account, binding).as_bytes(), bytes)
            .ok_or(Tsp2WalletError::SealedState)?;
        let value = Self::decode_checkpoint(binding, &plain)?;
        if value.height != anchor.height()
            || &value.target != anchor.note_tree_state()
            || u128::from(value.count) != anchor.note_count()
        {
            return Err(Tsp2WalletError::AnchorMismatch);
        }
        Ok(value)
    }

    fn encode_checkpoint(&self) -> Result<Vec<u8>, Tsp2WalletError> {
        self.require_checkpoint()?;
        let mut out = Encoder::default();
        out.u16(1);
        codec::binding(&mut out, self.binding);
        out.u8(match self.phase {
            Phase::Gather => 0,
            Phase::SortKeys => 1,
            Phase::Join => 2,
            Phase::SortLeaves => 3,
            Phase::Replay => 4,
            Phase::Complete => 5,
        });
        out.u64(self.height);
        out.u64(self.count);
        out.u64(self.written);
        out.bytes(&self.target.canonical_bytes());
        out.bytes(&self.first.canonical_bytes());
        codec::rows(&mut out, &self.candidates)?;
        out.u8(u8::from(self.sort.is_some()));
        if let Some(sort) = &self.sort {
            out.length_prefixed(&sort.encode_checkpoint()?);
        }
        out.u8(u8::from(self.join.is_some()));
        if let Some(join) = &self.join {
            out.length_prefixed(&join.encode_checkpoint()?);
        }
        out.u8(u8::from(self.survivors.is_some()));
        if let Some(stream) = &self.survivors {
            out.length_prefixed(&stream.encode_checkpoint()?);
        }
        out.u8(u8::from(self.paged.is_some()));
        if let Some(paged) = &self.paged {
            out.length_prefixed(&paged.encode());
        }
        out.bytes(&self.replay_tree.canonical_bytes());
        out.u8(u8::from(self.spends_verified));
        let bytes = out.finish();
        if bytes.len() > TSP2_HISTORICAL_MAX_CHECKPOINT_BYTES - 90 {
            return Err(Tsp2WalletError::SealedState);
        }
        Ok(bytes)
    }

    fn decode_checkpoint(
        binding: Tsp2LocalScanBinding,
        bytes: &[u8],
    ) -> Result<Self, Tsp2WalletError> {
        let mut input = Read::new(bytes, TSP2_HISTORICAL_MAX_CHECKPOINT_BYTES - 90)?;
        if input.u16()? != 1 || input.binding()? != binding {
            return Err(Tsp2WalletError::SealedState);
        }
        let phase = match input.u8()? {
            0 => Phase::Gather,
            1 => Phase::SortKeys,
            2 => Phase::Join,
            3 => Phase::SortLeaves,
            4 => Phase::Replay,
            5 => Phase::Complete,
            _ => return Err(Tsp2WalletError::SealedState),
        };
        let height = input.u64()?;
        let count = input.u64()?;
        let written = input.u64()?;
        let target = tree(&mut input)?;
        let first = tree(&mut input)?;
        let candidates = input.rows(PAGE)?;
        let sort = if input.flag()? {
            Some(Tsp2LocalCandidateSort::from_checkpoint(
                binding,
                input.bytes(codec::MAX_SORT)?,
            )?)
        } else {
            None
        };
        let join = if input.flag()? {
            Some(Tsp2LocalCandidateJoin::from_checkpoint(
                binding,
                input.bytes(codec::MAX_JOIN)?,
            )?)
        } else {
            None
        };
        let survivors = if input.flag()? {
            Some(CandidateStream::from_checkpoint(
                binding,
                input.bytes(codec::MAX_STREAM)?,
            )?)
        } else {
            None
        };
        let paged = if input.flag()? {
            Some(Tsp2PagedInventory::decode(input.bytes(
                super::super::inventory_state::TSP2_INVENTORY_MAX_STATE,
            )?)?)
        } else {
            None
        };
        let replay_tree = tree(&mut input)?;
        let spends_verified = input.flag()?;
        input.end()?;
        let value = Self {
            binding,
            height,
            target,
            count,
            first,
            candidates,
            written,
            ciphertext: None,
            sort,
            join,
            survivors,
            notes: None,
            phase,
            pending: None,
            pending_notes: VecDeque::new(),
            paged,
            replay_tree,
            replay_rows: Vec::new(),
            retained: Vec::new(),
            change: None,
            spends_verified,
        };
        value.require_checkpoint()?;
        if value.encode_checkpoint()? != bytes {
            return Err(Tsp2WalletError::SealedState);
        }
        Ok(value)
    }

    fn require_checkpoint(&self) -> Result<(), Tsp2WalletError> {
        if !self.checkpoint_ready()
            || self.target.next_leaf_index() != u128::from(self.count)
            || self.binding.note_root != self.target.tree_root()
            || self.written > self.count
            || self.first.next_leaf_index() > u128::from(self.count)
            || self.candidates.len() > PAGE
            || !codec::sorted(&self.candidates, Tsp2LocalScanOrder::Leaf)
            || self
                .candidates
                .iter()
                .any(|row| u128::from(row.leaf) >= self.first.next_leaf_index())
            || self
                .written
                .checked_add(self.candidates.len() as u64)
                .is_none_or(|owned| u128::from(owned) > self.first.next_leaf_index())
        {
            return Err(Tsp2WalletError::SealedState);
        }
        let gathered = self.first == self.target && self.candidates.is_empty();
        let empty_replay = self.replay_tree == Tsp2NoteTreeState::empty();
        let no_helpers = self.sort.is_none() && self.join.is_none() && self.survivors.is_none();
        match self.phase {
            Phase::Gather => {
                if !no_helpers
                    || self.spends_verified
                    || !empty_replay
                    || (!self.written.is_multiple_of(PAGE as u64)
                        && (self.first != self.target || !self.candidates.is_empty()))
                {
                    return Err(Tsp2WalletError::SealedState);
                }
            }
            Phase::SortKeys | Phase::SortLeaves => {
                let order = if self.phase == Phase::SortKeys {
                    Tsp2LocalScanOrder::Nullifier
                } else {
                    Tsp2LocalScanOrder::Leaf
                };
                if !gathered
                    || self.join.is_some()
                    || self.survivors.is_some()
                    || !empty_replay
                    || self.spends_verified != (self.phase == Phase::SortLeaves)
                {
                    return Err(Tsp2WalletError::SealedState);
                }
                self.sort
                    .as_ref()
                    .ok_or(Tsp2WalletError::SealedState)?
                    .require_checkpoint(self.binding, order, self.written)?;
            }
            Phase::Join => {
                if !gathered
                    || self.sort.is_some()
                    || self.survivors.is_some()
                    || self.spends_verified
                    || !empty_replay
                {
                    return Err(Tsp2WalletError::SealedState);
                }
                self.join
                    .as_ref()
                    .ok_or(Tsp2WalletError::SealedState)?
                    .require_checkpoint(self.binding, self.height, self.written)?;
            }
            Phase::Replay | Phase::Complete => {
                let paged = self.paged.as_ref().ok_or(Tsp2WalletError::SealedState)?;
                let stream = self
                    .survivors
                    .as_ref()
                    .ok_or(Tsp2WalletError::SealedState)?;
                stream.require_checkpoint(self.binding, Tsp2LocalScanOrder::Leaf, self.written)?;
                if !gathered
                    || self.sort.is_some()
                    || self.join.is_some()
                    || !self.spends_verified
                    || paged.tree != self.replay_tree
                    || paged.note_count() != stream.at_for_checkpoint()
                    || self.replay_tree.next_leaf_index() > u128::from(self.count)
                    || stream.peek().is_some_and(|row| {
                        u128::from(row.leaf) < self.replay_tree.next_leaf_index()
                    })
                    || (self.phase == Phase::Complete
                        && (!stream.done() || self.replay_tree != self.target))
                {
                    return Err(Tsp2WalletError::SealedState);
                }
            }
        }
        if !matches!(self.phase, Phase::Replay | Phase::Complete)
            && let Some(paged) = &self.paged
            && (paged.tree != Tsp2NoteTreeState::empty()
                || paged.note_count() != 0
                || paged.balance_atoms() != 0
                || paged.object_roots().next().is_some())
        {
            return Err(Tsp2WalletError::SealedState);
        }
        Ok(())
    }
}

fn tree(input: &mut Read<'_>) -> Result<Tsp2NoteTreeState, Tsp2WalletError> {
    Tsp2NoteTreeState::from_canonical_bytes(input.fixed(TSP2_NOTE_TREE_STATE_BYTES)?)
        .map_err(|_| Tsp2WalletError::SealedState)
}
fn context(account: &Tsp2WalletAccount, binding: Tsp2LocalScanBinding) -> Hash384 {
    sha384_domain_hash(
        DOMAIN,
        &[
            account.chain_id.as_bytes(),
            &account.account.to_be_bytes(),
            account.owner.as_bytes(),
            binding.anchor.as_bytes(),
            binding.note_root.as_bytes(),
            binding.nullifier_root.as_bytes(),
            binding.generation.as_bytes(),
        ],
    )
}
fn key(account: &Tsp2WalletAccount) -> Zeroizing<[u8; SEALED_STATE_KEY_BYTES]> {
    let digest = Zeroizing::new(
        sha384_domain_hash(
            KEY_DOMAIN,
            &[
                account.chain_id.as_bytes(),
                &account.account.to_be_bytes(),
                account.owner_secret.as_bytes(),
            ],
        )
        .0,
    );
    let mut key = Zeroizing::new([0; SEALED_STATE_KEY_BYTES]);
    key.copy_from_slice(&digest[..SEALED_STATE_KEY_BYTES]);
    key
}

#[cfg(test)]
mod tests;
