//! Sequential reads of an authenticated account-local sorted candidate run.

use super::local_pages::{
    self, TSP2_LOCAL_SCAN_PAGE_ROWS as PAGE, Tsp2LocalScanBinding, Tsp2LocalScanCandidate as Row,
    Tsp2LocalScanOrder, Tsp2LocalScanPage,
};
use super::{Tsp2WalletAccount, Tsp2WalletError};
use std::collections::VecDeque;

pub(super) struct CandidateStream {
    binding: Tsp2LocalScanBinding,
    order: Tsp2LocalScanOrder,
    pass: u16,
    total: u64,
    at: u64,
    previous: Option<Row>,
    rows: VecDeque<Row>,
}

impl CandidateStream {
    pub fn new(
        binding: Tsp2LocalScanBinding,
        order: Tsp2LocalScanOrder,
        pass: u16,
        total: u64,
    ) -> Self {
        Self {
            binding,
            order,
            pass,
            total,
            at: 0,
            previous: None,
            rows: VecDeque::new(),
        }
    }

    pub fn read(&self) -> Option<Tsp2LocalScanPage> {
        (self.at < self.total && self.rows.is_empty()).then_some(Tsp2LocalScanPage {
            order: self.order,
            pass: self.pass,
            index: self.at / PAGE as u64,
        })
    }

    pub fn take_read(
        &mut self,
        account: &Tsp2WalletAccount,
        sealed: &[u8],
    ) -> Result<(), Tsp2WalletError> {
        let page = self.read().ok_or(Tsp2WalletError::OutOfTurn)?;
        let expected = (self.total - self.at).min(PAGE as u64) as usize;
        let rows = local_pages::open(self.binding, account, page, sealed, expected)?;
        if self
            .previous
            .is_some_and(|last| !last.compare(rows[0], self.order).is_lt())
        {
            return Err(Tsp2WalletError::SealedState);
        }
        self.rows = rows.into();
        Ok(())
    }

    pub fn peek(&self) -> Option<Row> {
        self.rows.front().copied()
    }

    pub fn pop(&mut self) -> Result<Row, Tsp2WalletError> {
        let row = self.rows.pop_front().ok_or(Tsp2WalletError::OutOfTurn)?;
        self.previous = Some(row);
        self.at += 1;
        Ok(row)
    }

    pub const fn done(&self) -> bool {
        self.at == self.total
    }
}

mod checkpoint;
