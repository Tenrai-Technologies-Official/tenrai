use super::super::local_pages::checkpoint::{self as codec, Read};
use super::*;
use crate::Encoder;

impl Tsp2LocalCandidateJoin {
    pub(in crate::tsp2::wallet) fn checkpoint_ready(&self) -> bool {
        self.ciphertext.is_none() && !matches!(self.pending, Some(Tsp2LocalJoinRequest::Write(_)))
    }
    pub(in crate::tsp2::wallet) fn encode_checkpoint(&self) -> Result<Vec<u8>, Tsp2WalletError> {
        self.require_checkpoint(
            self.binding,
            self.height,
            self.candidates.total_for_checkpoint(),
        )?;
        let mut out = Encoder::default();
        out.u16(1);
        out.u64(self.height);
        out.u64(self.written);
        out.u8(u8::from(self.ended));
        out.u8(u8::from(self.verified));
        out.u8(u8::from(self.done));
        out.u8(u8::from(self.cursor.is_some()));
        if let Some(cursor) = self.cursor {
            out.hash384(cursor);
        }
        out.length_prefixed(&self.candidates.encode_checkpoint()?);
        out.length_prefixed(&self.root.checkpoint());
        out.u16(u16::try_from(self.keys.len()).map_err(|_| Tsp2WalletError::SealedState)?);
        for key in &self.keys {
            out.hash384(*key);
        }
        codec::rows(&mut out, &self.output)?;
        Ok(out.finish())
    }
    pub(in crate::tsp2::wallet) fn from_checkpoint(
        binding: Tsp2LocalScanBinding,
        bytes: &[u8],
    ) -> Result<Self, Tsp2WalletError> {
        let mut input = Read::new(bytes, codec::MAX_JOIN)?;
        if input.u16()? != 1 {
            return Err(Tsp2WalletError::SealedState);
        }
        let height = input.u64()?;
        let written = input.u64()?;
        let ended = input.flag()?;
        let verified = input.flag()?;
        let done = input.flag()?;
        let cursor = if input.flag()? {
            Some(input.hash()?)
        } else {
            None
        };
        let candidates =
            CandidateStream::from_checkpoint(binding, input.bytes(codec::MAX_STREAM)?)?;
        let root = Tsp2NullifierKeyRootCheck::from_checkpoint(input.bytes(20 << 10)?)
            .map_err(|_| Tsp2WalletError::SealedState)?;
        let count = usize::from(input.u16()?);
        if count > TSP2_NULLIFIER_UPDATE_MAX_ROWS {
            return Err(Tsp2WalletError::SealedState);
        }
        let keys = (0..count)
            .map(|_| input.hash())
            .collect::<Result<VecDeque<_>, _>>()?;
        let output = input.rows(PAGE)?;
        input.end()?;
        let value = Self {
            binding,
            height,
            candidates,
            keys,
            cursor,
            ended,
            verified,
            root,
            output,
            written,
            pending: None,
            ciphertext: None,
            done,
        };
        value.require_checkpoint(binding, height, value.candidates.total_for_checkpoint())?;
        if value.encode_checkpoint()? != bytes {
            return Err(Tsp2WalletError::SealedState);
        }
        Ok(value)
    }
    pub(in crate::tsp2::wallet) fn require_checkpoint(
        &self,
        binding: Tsp2LocalScanBinding,
        height: u64,
        total: u64,
    ) -> Result<(), Tsp2WalletError> {
        self.candidates
            .require_checkpoint(binding, Tsp2LocalScanOrder::Nullifier, total)?;
        let keys = self.keys.iter().copied().collect::<Vec<_>>();
        if !self.checkpoint_ready()
            || self.binding != binding
            || self.height != height
            || keys.len() > TSP2_NULLIFIER_UPDATE_MAX_ROWS
            || keys.windows(2).any(|p| p[0] >= p[1])
            || self.output.len() > PAGE
            || self.written > total
            || self
                .written
                .checked_add(self.output.len() as u64)
                .is_none_or(|rows| rows > self.candidates.at_for_checkpoint())
            || (self.ended && self.cursor.is_some())
            || self.verified != self.ended
            || (!self.ended
                && self.cursor.is_none()
                && (self.root.count() != 0
                    || !keys.is_empty()
                    || self.written != 0
                    || !self.output.is_empty()
                    || self.candidates.at_for_checkpoint() != 0))
            || !codec::sorted(&self.output, Tsp2LocalScanOrder::Nullifier)
            || keys
                .last()
                .is_some_and(|last| Some(*last) != self.root.previous())
            || self.root.count() < keys.len() as u64
            || self
                .cursor
                .is_some_and(|cursor| self.root.previous().is_some_and(|last| cursor < last))
            || (!self.written.is_multiple_of(PAGE as u64)
                && (!self.candidates.done()
                    || !self.ended
                    || !keys.is_empty()
                    || !self.output.is_empty()))
            || (self.done
                && (!self.verified
                    || !self.candidates.done()
                    || !keys.is_empty()
                    || !self.output.is_empty()))
        {
            return Err(Tsp2WalletError::SealedState);
        }
        if self.verified
            && self.root.root().map_err(|_| Tsp2WalletError::SealedState)? != binding.nullifier_root
        {
            return Err(Tsp2WalletError::SealedState);
        }
        Ok(())
    }
}
