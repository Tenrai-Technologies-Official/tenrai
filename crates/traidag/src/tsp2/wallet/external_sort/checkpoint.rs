use super::super::local_pages::checkpoint::{self as codec, Read};
use super::*;
use crate::Encoder;

impl Tsp2LocalCandidateSort {
    pub(in crate::tsp2::wallet) fn checkpoint_ready(&self) -> bool {
        self.ciphertext.is_none() && !matches!(self.pending, Some(Tsp2LocalSortRequest::Write(_)))
    }
    pub(in crate::tsp2::wallet) fn encode_checkpoint(&self) -> Result<Vec<u8>, Tsp2WalletError> {
        self.require_checkpoint(self.binding, self.order, self.total)?;
        let mut out = Encoder::default();
        out.u16(1);
        out.u8(self.order as u8);
        out.u64(self.total);
        out.u16(self.pass);
        out.u8(u8::from(self.done));
        if !self.done {
            out.u64(self.start);
            out.u64(self.written);
            input_bytes(&mut out, &self.left)?;
            input_bytes(&mut out, &self.right)?;
            codec::rows(&mut out, &self.output)?;
        }
        Ok(out.finish())
    }
    pub(in crate::tsp2::wallet) fn from_checkpoint(
        binding: Tsp2LocalScanBinding,
        bytes: &[u8],
    ) -> Result<Self, Tsp2WalletError> {
        let mut input = Read::new(bytes, codec::MAX_SORT)?;
        if input.u16()? != 1 {
            return Err(Tsp2WalletError::SealedState);
        }
        let order = input.order()?;
        let total = input.u64()?;
        let pass = input.u16()?;
        let done = input.flag()?;
        let mut value = Self::new(binding, order, total);
        value.pass = pass;
        value.done = done;
        if !done {
            value.start = input.u64()?;
            value.written = input.u64()?;
            value.left = read_input(&mut input)?;
            value.right = read_input(&mut input)?;
            value.output = input.rows(PAGE)?;
        }
        input.end()?;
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
        if !self.checkpoint_ready()
            || self.binding != binding
            || self.order != order
            || self.total != total
            || self.pass > 56
        {
            return Err(Tsp2WalletError::SealedState);
        }
        let final_pass = final_pass(total);
        if self.done {
            return if self.pass == final_pass {
                Ok(())
            } else {
                Err(Tsp2WalletError::SealedState)
            };
        }
        if self.pass >= final_pass || self.pass >= 56 || self.start >= total {
            return Err(Tsp2WalletError::SealedState);
        }
        let span = (PAGE as u64)
            .checked_shl(u32::from(self.pass))
            .ok_or(Tsp2WalletError::SealedState)?;
        let pair_span = span.saturating_mul(2);
        let left_end = self.start.saturating_add(span).min(total);
        let right_end = left_end.saturating_add(span).min(total);
        require_input(&self.left, self.start, left_end, order)?;
        require_input(&self.right, left_end, right_end, order)?;
        let consumed = self
            .left
            .at
            .checked_sub(self.start)
            .and_then(|left| left.checked_add(self.right.at.checked_sub(left_end)?))
            .and_then(|used| used.checked_add(self.start))
            .ok_or(Tsp2WalletError::SealedState)?;
        if !self.start.is_multiple_of(pair_span)
            || self.output.len() > PAGE
            || !codec::sorted(&self.output, order)
            || self.written.checked_add(self.output.len() as u64) != Some(consumed)
            || (!self.written.is_multiple_of(PAGE as u64)
                && (self.written != total
                    || !self.output.is_empty()
                    || self.left.at != self.left.end
                    || self.right.at != self.right.end))
        {
            return Err(Tsp2WalletError::SealedState);
        }
        Ok(())
    }
}
fn final_pass(total: u64) -> u16 {
    let mut pass = 0;
    let mut span = PAGE as u64;
    while span < total {
        span = span.saturating_mul(2);
        pass += 1;
    }
    pass
}
fn input_bytes(out: &mut Encoder, value: &Input) -> Result<(), Tsp2WalletError> {
    out.u64(value.end);
    out.u64(value.at);
    codec::previous(out, value.previous);
    codec::rows(out, &value.rows.iter().copied().collect::<Vec<_>>())
}
fn read_input(input: &mut Read<'_>) -> Result<Input, Tsp2WalletError> {
    Ok(Input {
        end: input.u64()?,
        at: input.u64()?,
        previous: input.previous()?,
        rows: input.rows(PAGE)?.into(),
    })
}
fn require_input(
    value: &Input,
    start: u64,
    end: u64,
    order: Tsp2LocalScanOrder,
) -> Result<(), Tsp2WalletError> {
    let rows = value.rows.iter().copied().collect::<Vec<_>>();
    if value.end != end
        || value.at < start
        || value.at > end
        || rows.len() > PAGE
        || value.previous.is_some() != (value.at > start)
        || !codec::sorted(&rows, order)
        || (!rows.is_empty()
            && (codec::remaining(value.at, end) != Some(rows.len())
                || value
                    .previous
                    .is_some_and(|last| !last.compare(rows[0], order).is_lt())))
        || (rows.is_empty() && value.at < end && !value.at.is_multiple_of(PAGE as u64))
    {
        return Err(Tsp2WalletError::SealedState);
    }
    Ok(())
}
