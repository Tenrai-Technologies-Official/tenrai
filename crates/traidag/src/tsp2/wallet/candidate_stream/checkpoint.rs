use super::super::local_pages::checkpoint::{self as codec, Read};
use super::*;
use crate::Encoder;

impl CandidateStream {
    pub(in crate::tsp2::wallet) const fn total_for_checkpoint(&self) -> u64 {
        self.total
    }
    pub(in crate::tsp2::wallet) const fn at_for_checkpoint(&self) -> u64 {
        self.at
    }
    pub(in crate::tsp2::wallet) fn encode_checkpoint(&self) -> Result<Vec<u8>, Tsp2WalletError> {
        self.require_checkpoint(self.binding, self.order, self.total)?;
        let mut out = Encoder::default();
        out.u16(1);
        out.u8(self.order as u8);
        out.u16(self.pass);
        out.u64(self.total);
        out.u64(self.at);
        codec::previous(&mut out, self.previous);
        codec::rows(&mut out, &self.rows.iter().copied().collect::<Vec<_>>())?;
        Ok(out.finish())
    }
    pub(in crate::tsp2::wallet) fn from_checkpoint(
        binding: Tsp2LocalScanBinding,
        bytes: &[u8],
    ) -> Result<Self, Tsp2WalletError> {
        let mut input = Read::new(bytes, codec::MAX_STREAM)?;
        if input.u16()? != 1 {
            return Err(Tsp2WalletError::SealedState);
        }
        let order = input.order()?;
        let pass = input.u16()?;
        let total = input.u64()?;
        let at = input.u64()?;
        let previous = input.previous()?;
        let rows = input.rows(PAGE)?.into();
        input.end()?;
        let value = Self {
            binding,
            order,
            pass,
            total,
            at,
            previous,
            rows,
        };
        value.require_checkpoint(binding, order, total)?;
        if value.encode_checkpoint()? != bytes {
            return Err(Tsp2WalletError::SealedState);
        }
        Ok(value)
    }
    pub(in crate::tsp2::wallet) fn require_checkpoint(
        &self,
        binding: Tsp2LocalScanBinding,
        order: Tsp2LocalScanOrder,
        total: u64,
    ) -> Result<(), Tsp2WalletError> {
        let rows = self.rows.iter().copied().collect::<Vec<_>>();
        if self.binding != binding
            || self.order != order
            || self.total != total
            || self.pass > 56
            || self.at > total
            || self.previous.is_some() != (self.at > 0)
            || rows.len() > PAGE
            || !codec::sorted(&rows, order)
            || (!rows.is_empty()
                && (codec::remaining(self.at, total) != Some(rows.len())
                    || self
                        .previous
                        .is_some_and(|last| !last.compare(rows[0], order).is_lt())))
            || (rows.is_empty() && self.at != total && !self.at.is_multiple_of(PAGE as u64))
        {
            return Err(Tsp2WalletError::SealedState);
        }
        Ok(())
    }
}
