use std::{
    collections::VecDeque,
    sync::{Mutex, PoisonError},
};
use tenrai_primitives::Hash384;
use tenrai_traidag::{Vote, transaction::EquivocationEvidence};

/// A validator is slashed once, so one proof per signer of a validator set is enough.
const MAX_PENDING_REPORTS: usize = 64;

/// Double signatures the local finality round saw, kept until a fee key reports them.
#[derive(Debug, Default)]
pub(crate) struct EquivocationReports {
    pending: Mutex<VecDeque<(Signer, EquivocationEvidence)>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Signer {
    validator_set_id: Hash384,
    signer_index: u32,
}

impl Signer {
    fn of(evidence: &EquivocationEvidence) -> Option<Self> {
        let vote = Vote::from_bytes(evidence.first_message()).ok()?;
        Some(Self {
            validator_set_id: vote.body().validator_set_id(),
            signer_index: vote.signer_index(),
        })
    }
}

impl EquivocationReports {
    /// False when this signer already has a proof waiting or the queue is full.
    pub(crate) fn report(&self, evidence: EquivocationEvidence) -> bool {
        let Some(signer) = Signer::of(&evidence) else {
            return false;
        };
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        if pending.len() >= MAX_PENDING_REPORTS || pending.iter().any(|(held, _)| *held == signer) {
            return false;
        }
        pending.push_back((signer, evidence));
        true
    }

    pub(crate) fn next(&self) -> Option<EquivocationEvidence> {
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .front()
            .map(|(_, evidence)| evidence.clone())
    }

    pub(crate) fn settle(&self, evidence: &EquivocationEvidence) {
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|(_, held)| held != evidence);
    }
}

#[cfg(test)]
#[path = "tests/consensus/equivocation_reports.rs"]
mod tests;
