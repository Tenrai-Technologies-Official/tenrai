use super::session::WorkTicket;
use std::collections::HashSet;

/// Bodies asked of a second peer at a time, at most: two full requests, a few megabytes.
const MAX_HEDGED_BODIES: usize = 62;

/// The bodies of the active sync that were asked of a second peer because the request for them
/// was late, see `sync_rate`. Each is asked twice at most; the first answer counts and the
/// other is dropped as stale.
#[derive(Default)]
pub(super) struct SyncHedges {
    hedged: HashSet<WorkTicket>,
}

impl SyncHedges {
    /// Forgets the bodies that are no longer awaited.
    pub(super) fn retain(&mut self, awaited: impl Fn(WorkTicket) -> bool) {
        self.hedged.retain(|ticket| awaited(*ticket));
    }

    /// Of `tickets`, at most `bodies` that were not asked twice yet, within the budget; they
    /// count as asked twice from now on.
    pub(super) fn take(&mut self, tickets: &[WorkTicket], bodies: usize) -> Vec<WorkTicket> {
        let room = MAX_HEDGED_BODIES
            .saturating_sub(self.hedged.len())
            .min(bodies);
        let chosen = tickets
            .iter()
            .filter(|ticket| !self.hedged.contains(ticket))
            .take(room)
            .copied()
            .collect::<Vec<_>>();
        self.hedged.extend(chosen.iter().copied());
        chosen
    }

    /// Bodies whose second request could not go out.
    pub(super) fn release(&mut self, tickets: &[WorkTicket]) {
        for ticket in tickets {
            self.hedged.remove(ticket);
        }
    }
}

#[cfg(test)]
#[path = "../tests/sync/sync_hedge.rs"]
mod tests;
