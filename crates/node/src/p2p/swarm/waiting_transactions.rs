use libp2p::PeerId;
use std::collections::VecDeque;
use tenrai_primitives::Hash384;

/// Fetched transactions that found every admission slot taken. They wait here instead of being
/// thrown away and fetched across the network again, and they keep their peer's fetch slot until
/// their admission starts, so what peers sent stays within the bulk reservation.
#[derive(Default)]
pub(super) struct WaitingTransactions {
    batches: VecDeque<WaitingBatch>,
}

pub(super) struct WaitingBatch {
    pub(super) peer: PeerId,
    pub(super) requested: Vec<Hash384>,
    pub(super) transactions: Vec<Vec<u8>>,
}

impl WaitingTransactions {
    pub(super) fn push(&mut self, batch: WaitingBatch) {
        self.batches.push_back(batch);
    }

    pub(super) fn len(&self) -> usize {
        self.batches.len()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.batches.is_empty()
    }

    pub(super) fn for_peer(&self, peer: PeerId) -> usize {
        self.batches
            .iter()
            .filter(|batch| batch.peer == peer)
            .count()
    }

    /// The oldest batch whose peer may start an admission now.
    pub(super) fn take_next(&mut self, can_start: impl Fn(PeerId) -> bool) -> Option<WaitingBatch> {
        let index = self
            .batches
            .iter()
            .position(|batch| can_start(batch.peer))?;
        self.batches.remove(index)
    }

    /// Drops the batches of a peer whose session ended and says how many there were.
    pub(super) fn forget_peer(&mut self, peer: PeerId) -> usize {
        let before = self.batches.len();
        self.batches.retain(|batch| batch.peer != peer);
        before - self.batches.len()
    }
}

#[cfg(test)]
#[path = "tests/work/waiting_transactions.rs"]
mod tests;
