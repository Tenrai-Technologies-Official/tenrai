use std::sync::{
    Mutex,
    atomic::{AtomicU64, Ordering::Relaxed},
};

mod mining;
pub(crate) use mining::{
    CandidateProgress, CandidateValidation, MiningBusyReason, watch_mining_candidates,
};

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Submitted {
    pub accepted: u64,
    pub known: u64,
    pub rejected: u64,
    pub last_rejection: Option<&'static str>,
}

/// Transactions and blocks handed to this node's API, since the last `take` and since the start.
#[derive(Debug, Default)]
pub struct Submissions {
    transactions: Tally,
    blocks: Tally,
    pub(crate) mining: mining::MiningDiagnostics,
}

#[derive(Debug, Default)]
struct Tally {
    window: Mutex<Submitted>,
    accepted: AtomicU64,
    known: AtomicU64,
    rejected: AtomicU64,
}

pub(crate) enum Outcome {
    Accepted,
    Known,
    Rejected(&'static str),
}

impl Submissions {
    pub(crate) fn transaction(&self, outcome: Outcome) {
        record(&self.transactions, outcome);
    }

    pub(crate) fn block(&self, outcome: Outcome) {
        record(&self.blocks, outcome);
    }

    /// Transactions first, then blocks; both start from zero again.
    pub fn take(&self) -> (Submitted, Submitted) {
        (take(&self.transactions), take(&self.blocks))
    }

    /// Transactions first, then blocks, counted since the node started; never reset.
    pub fn totals(&self) -> (Submitted, Submitted) {
        (totals(&self.transactions), totals(&self.blocks))
    }

    pub fn log_mining_busy(&self) {
        self.mining.log_busy();
    }
}

fn record(tally: &Tally, outcome: Outcome) {
    let total = match outcome {
        Outcome::Accepted => &tally.accepted,
        Outcome::Known => &tally.known,
        Outcome::Rejected(_) => &tally.rejected,
    };
    total.fetch_add(1, Relaxed);
    let Ok(mut counts) = tally.window.lock() else {
        return;
    };
    match outcome {
        Outcome::Accepted => counts.accepted += 1,
        Outcome::Known => counts.known += 1,
        Outcome::Rejected(reason) => {
            counts.rejected += 1;
            counts.last_rejection = Some(reason);
        }
    }
}

fn take(tally: &Tally) -> Submitted {
    tally
        .window
        .lock()
        .map(|mut counts| std::mem::take(&mut *counts))
        .unwrap_or_default()
}

fn totals(tally: &Tally) -> Submitted {
    Submitted {
        accepted: tally.accepted.load(Relaxed),
        known: tally.known.load(Relaxed),
        rejected: tally.rejected.load(Relaxed),
        last_rejection: None,
    }
}
