//! Merge sorting of encrypted account-local pages with three bounded plaintext pages.

use super::local_pages::{
    self, TSP2_LOCAL_SCAN_PAGE_ROWS as PAGE, Tsp2LocalScanBinding, Tsp2LocalScanCandidate as Row,
    Tsp2LocalScanOrder, Tsp2LocalScanPage,
};
use super::{Tsp2WalletAccount, Tsp2WalletError};
use rand_core::{CryptoRng, RngCore};
use std::collections::VecDeque;

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Tsp2LocalSortRequest {
    Read(Tsp2LocalScanPage),
    Write(Tsp2LocalScanPage),
}

struct Input {
    end: u64,
    at: u64,
    rows: VecDeque<Row>,
    previous: Option<Row>,
}

impl Input {
    fn new(start: u64, end: u64) -> Self {
        Self {
            end,
            at: start,
            rows: VecDeque::new(),
            previous: None,
        }
    }

    fn peek(&self) -> Option<Row> {
        self.rows.front().copied()
    }

    fn pop(&mut self) -> Row {
        let row = self.rows.pop_front().expect("buffered candidate");
        self.previous = Some(row);
        self.at += 1;
        row
    }

    fn needs_read(&self) -> bool {
        self.at < self.end && self.rows.is_empty()
    }
}

pub struct Tsp2LocalCandidateSort {
    binding: Tsp2LocalScanBinding,
    order: Tsp2LocalScanOrder,
    total: u64,
    pass: u16,
    start: u64,
    left: Input,
    right: Input,
    output: Vec<Row>,
    written: u64,
    pending: Option<Tsp2LocalSortRequest>,
    ciphertext: Option<Vec<u8>>,
    done: bool,
}

impl Tsp2LocalCandidateSort {
    /// Pass zero contains independently sorted pages. Every later pass merges adjacent runs.
    pub fn new(binding: Tsp2LocalScanBinding, order: Tsp2LocalScanOrder, total: u64) -> Self {
        let end = total.min(PAGE as u64);
        let right = total.min(2 * PAGE as u64);
        Self {
            binding,
            order,
            total,
            pass: 0,
            start: 0,
            left: Input::new(0, end),
            right: Input::new(end, right),
            output: Vec::with_capacity(PAGE),
            written: 0,
            pending: None,
            ciphertext: None,
            done: total <= PAGE as u64,
        }
    }

    pub const fn final_pass(&self) -> Option<u16> {
        if self.done { Some(self.pass) } else { None }
    }

    #[cfg(test)]
    pub fn held_rows(&self) -> usize {
        self.left.rows.len() + self.right.rows.len() + self.output.len()
    }

    fn page(&self, pass: u16, index: u64) -> Tsp2LocalScanPage {
        Tsp2LocalScanPage {
            order: self.order,
            pass,
            index,
        }
    }

    fn span(&self) -> Result<u64, Tsp2WalletError> {
        // The last conceptual run can cover the full u64 leaf-index range.
        if self.pass >= 56 {
            return Ok(u64::MAX);
        }
        Ok((PAGE as u64) << self.pass)
    }

    pub fn next(&mut self) -> Result<Option<Tsp2LocalSortRequest>, Tsp2WalletError> {
        if let Some(pending) = self.pending {
            return Ok(Some(pending));
        }
        loop {
            if self.done {
                return Ok(None);
            }
            if self.output.len() == PAGE
                || (self.left.at == self.left.end
                    && self.right.at == self.right.end
                    && !self.output.is_empty())
            {
                let page = self.page(
                    self.pass
                        .checked_add(1)
                        .ok_or(Tsp2WalletError::MalformedState)?,
                    self.written / PAGE as u64,
                );
                let request = Tsp2LocalSortRequest::Write(page);
                self.pending = Some(request);
                return Ok(Some(request));
            }
            let read = if self.left.needs_read() {
                Some(self.page(self.pass, self.left.at / PAGE as u64))
            } else if self.right.needs_read() {
                Some(self.page(self.pass, self.right.at / PAGE as u64))
            } else {
                None
            };
            if let Some(page) = read {
                let request = Tsp2LocalSortRequest::Read(page);
                self.pending = Some(request);
                return Ok(Some(request));
            }
            let selected = match (self.left.peek(), self.right.peek()) {
                (Some(left), Some(right)) => match left.compare(right, self.order) {
                    std::cmp::Ordering::Less => Some(self.left.pop()),
                    std::cmp::Ordering::Greater => Some(self.right.pop()),
                    std::cmp::Ordering::Equal => return Err(Tsp2WalletError::SealedState),
                },
                (Some(_), None) => Some(self.left.pop()),
                (None, Some(_)) => Some(self.right.pop()),
                (None, None) => None,
            };
            if let Some(row) = selected {
                self.output.push(row);
                continue;
            }
            self.advance_pair()?;
        }
    }

    fn advance_pair(&mut self) -> Result<(), Tsp2WalletError> {
        let span = self.span()?;
        self.start = self.start.saturating_add(span.saturating_mul(2));
        if self.start >= self.total {
            self.pass = self
                .pass
                .checked_add(1)
                .ok_or(Tsp2WalletError::MalformedState)?;
            if self.span()? >= self.total {
                self.done = true;
                return Ok(());
            }
            self.start = 0;
            self.written = 0;
        }
        let span = self.span()?;
        let left_end = self.start.saturating_add(span).min(self.total);
        let right_end = left_end.saturating_add(span).min(self.total);
        self.left = Input::new(self.start, left_end);
        self.right = Input::new(left_end, right_end);
        Ok(())
    }

    pub fn take_read(
        &mut self,
        account: &Tsp2WalletAccount,
        sealed: &[u8],
    ) -> Result<(), Tsp2WalletError> {
        let Some(Tsp2LocalSortRequest::Read(page)) = self.pending else {
            return Err(Tsp2WalletError::OutOfTurn);
        };
        let expected = (self.total - page.index * PAGE as u64).min(PAGE as u64) as usize;
        let rows = local_pages::open(self.binding, account, page, sealed, expected)?;
        let input = if self.left.needs_read() {
            &mut self.left
        } else {
            &mut self.right
        };
        if input
            .previous
            .is_some_and(|last| !last.compare(rows[0], self.order).is_lt())
        {
            return Err(Tsp2WalletError::SealedState);
        }
        input.rows = rows.into();
        self.pending = None;
        Ok(())
    }

    /// Stable until acknowledged; resolving the host write must mean durable commit.
    pub fn write_bytes(
        &mut self,
        account: &Tsp2WalletAccount,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<&[u8], Tsp2WalletError> {
        let Some(Tsp2LocalSortRequest::Write(page)) = self.pending else {
            return Err(Tsp2WalletError::OutOfTurn);
        };
        if self.ciphertext.is_none() {
            self.ciphertext = Some(local_pages::seal(
                self.binding,
                account,
                page,
                &self.output,
                rng,
            )?);
        }
        Ok(self.ciphertext.as_deref().expect("sealed pending output"))
    }

    pub fn written(&mut self) -> Result<(), Tsp2WalletError> {
        if !matches!(self.pending, Some(Tsp2LocalSortRequest::Write(_))) {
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
