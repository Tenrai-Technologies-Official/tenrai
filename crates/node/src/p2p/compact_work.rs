use crate::chain::follow::RawWorkPayload;
use crate::chain::work_pool::CheckedLiveWork;
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    PAYLOAD_COLLECTION_DOMAIN, ParentSet, WireTransaction, WorkBody, WorkBodyError, WorkBodyLimits,
    WorkHeader, collection_root,
};
use thiserror::Error;

/// How a block names one of its transactions. The witness ID covers the signatures too, so a
/// mempool copy of the same transaction with other signatures is never taken for it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct CompactTransaction {
    pub(crate) transaction_id: Hash384,
    pub(crate) witness_id: Hash384,
}

/// A work block without its transactions, which the receiver takes from its own mempool.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct CompactWork {
    pub(crate) header: WorkHeader,
    pub(crate) parents: ParentSet,
    pub(crate) transactions: Vec<CompactTransaction>,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum CompactWorkError {
    #[error("compact work names other parents than its header")]
    Parents,
    #[error("compact work names other transactions than its header")]
    Transactions,
    #[error("a transaction does not match the block position it was sent for")]
    WrongTransaction,
    #[error("the transactions do not answer the positions that were asked for")]
    UnexpectedAnswer,
    #[error(transparent)]
    Body(#[from] WorkBodyError),
}

/// Relayed work waiting for admission.
#[derive(Clone, Debug)]
pub(crate) enum LiveWork {
    Full(RawWorkPayload),
    Compact(CompactWork),
    /// A block whose body and proof of work held, which found the engine busy.
    Checked(Box<CheckedLiveWork>),
}

impl From<RawWorkPayload> for LiveWork {
    fn from(work: RawWorkPayload) -> Self {
        Self::Full(work)
    }
}

impl From<CompactWork> for LiveWork {
    fn from(work: CompactWork) -> Self {
        Self::Compact(work)
    }
}

impl From<CheckedLiveWork> for LiveWork {
    fn from(work: CheckedLiveWork) -> Self {
        Self::Checked(Box::new(work))
    }
}

impl CompactWork {
    pub(crate) fn of(work: &RawWorkPayload) -> Self {
        Self {
            header: work.header.clone(),
            parents: work.body.parents().clone(),
            transactions: work
                .body
                .transactions()
                .iter()
                .map(|transaction| CompactTransaction {
                    transaction_id: transaction.transaction_id(),
                    witness_id: transaction.witness_id(),
                })
                .collect(),
        }
    }

    pub(crate) fn block_id(&self) -> Hash384 {
        self.header.block_id()
    }

    /// A block rebuilt from a list that passes is the block its header was mined for, since the
    /// header commits to every witness ID and each one to its whole transaction.
    pub(crate) fn check(&self) -> Result<(), CompactWorkError> {
        if self.parents.root() != self.header.parents_root() {
            return Err(CompactWorkError::Parents);
        }
        let items: Vec<&[u8]> = self
            .transactions
            .iter()
            .map(|listed| listed.witness_id.as_bytes().as_slice())
            .collect();
        match collection_root(PAYLOAD_COLLECTION_DOMAIN, &items) {
            Ok(root) if root == self.header.payload_root() => Ok(()),
            _ => Err(CompactWorkError::Transactions),
        }
    }

    /// Keeps each candidate that is exactly the listed transaction.
    pub(crate) fn with_candidates(self, candidates: Vec<Option<WireTransaction>>) -> PartialWork {
        let found = self
            .transactions
            .iter()
            .zip(candidates)
            .map(|(listed, candidate)| {
                candidate.filter(|transaction| transaction.witness_id() == listed.witness_id)
            })
            .collect();
        PartialWork {
            compact: self,
            found,
        }
    }
}

/// A compact block and the transactions found for it so far.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct PartialWork {
    compact: CompactWork,
    found: Vec<Option<WireTransaction>>,
}

/// What a partial block turns into.
pub(crate) enum Rebuilt {
    Work(RawWorkPayload),
    Missing(PartialWork),
}

impl PartialWork {
    pub(crate) fn block_id(&self) -> Hash384 {
        self.compact.block_id()
    }

    pub(crate) fn header(&self) -> &WorkHeader {
        &self.compact.header
    }

    pub(crate) fn into_compact(self) -> CompactWork {
        self.compact
    }

    /// Block positions still without a transaction, in ascending order.
    pub(crate) fn missing(&self) -> Vec<u16> {
        self.found
            .iter()
            .enumerate()
            .filter(|(_, found)| found.is_none())
            .filter_map(|(index, _)| u16::try_from(index).ok())
            .collect()
    }

    /// Completes the block with what its sender returned for the missing positions.
    pub(crate) fn complete_with(
        mut self,
        transactions: &[Vec<u8>],
        limits: WorkBodyLimits,
    ) -> Result<RawWorkPayload, CompactWorkError> {
        let decoded = transactions
            .iter()
            .map(|raw| WireTransaction::from_bytes(raw, limits.transaction_limits))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| CompactWorkError::WrongTransaction)?;
        self.fill(decoded)?;
        match self.rebuild(limits)? {
            Rebuilt::Work(work) => Ok(work),
            Rebuilt::Missing(_) => Err(CompactWorkError::UnexpectedAnswer),
        }
    }

    /// Takes the transactions for the missing positions, in order. Each must be the one listed
    /// there; anything else means the sender does not hold the block it announced.
    fn fill(&mut self, transactions: Vec<WireTransaction>) -> Result<(), CompactWorkError> {
        let missing = self.missing();
        if missing.len() != transactions.len() {
            return Err(CompactWorkError::UnexpectedAnswer);
        }
        for (index, transaction) in missing.into_iter().zip(transactions) {
            let index = usize::from(index);
            if transaction.witness_id() != self.compact.transactions[index].witness_id {
                return Err(CompactWorkError::WrongTransaction);
            }
            self.found[index] = Some(transaction);
        }
        Ok(())
    }

    pub(crate) fn rebuild(self, limits: WorkBodyLimits) -> Result<Rebuilt, CompactWorkError> {
        if self.found.iter().any(Option::is_none) {
            return Ok(Rebuilt::Missing(self));
        }
        let transactions = self.found.into_iter().flatten().collect();
        let body = WorkBody::new(self.compact.parents, transactions, limits)?;
        Ok(Rebuilt::Work(RawWorkPayload {
            header: self.compact.header,
            body,
        }))
    }
}

#[cfg(test)]
#[path = "tests/relay/compact_work.rs"]
pub(crate) mod tests;
