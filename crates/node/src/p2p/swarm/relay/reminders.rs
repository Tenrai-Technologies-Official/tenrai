use super::*;

/// How often peers hear again of the transactions that stay pooled here.
const TRANSACTION_REMINDER_EVERY: Duration = Duration::from_secs(10);
/// How long relayed transactions wait after the local pool turned one away as full.
const FULL_POOL_PAUSE: Duration = Duration::from_secs(1);

impl RelayState {
    /// The round of a transaction reminder that is due now.
    pub(in crate::p2p::swarm) fn transaction_reminder_due(
        &mut self,
        now: Instant,
    ) -> Option<usize> {
        if now.saturating_duration_since(self.last_transaction_reminder)
            < TRANSACTION_REMINDER_EVERY
        {
            return None;
        }
        self.last_transaction_reminder = now;
        self.transaction_reminder_round = self.transaction_reminder_round.wrapping_add(1);
        Some(self.transaction_reminder_round)
    }

    /// Announces these pooled transactions again to the peers that did not offer them here.
    /// A peer can lose one it heard of once: its pool was full, or a full queue gave it up.
    pub(in crate::p2p::swarm) fn remind_transactions(
        &mut self,
        peers: &[PeerId],
        ids: &[Hash384],
        now: Instant,
    ) {
        for id in ids {
            let object = InventoryId::Transaction(*id);
            for peer in peers {
                if !self.inventory.transaction_announced_by(*id, *peer, now) {
                    self.inventory.cancel_announcement(*peer, object, now);
                }
            }
            self.queue_local_transaction(*id);
        }
    }

    /// The local pool turned a relayed transaction away as full.
    pub(in crate::p2p::swarm) fn pool_full(&mut self, now: Instant) {
        self.transaction_room_at = Some(now + FULL_POOL_PAUSE);
    }

    /// Whether relayed transactions may be fetched; a full pool would throw them away.
    pub(in crate::p2p::swarm) fn has_transaction_room(&mut self, now: Instant) -> bool {
        if self.transaction_room_at.is_some_and(|at| now < at) {
            return false;
        }
        self.transaction_room_at = None;
        true
    }
}

#[cfg(test)]
#[path = "../tests/relay/reminders.rs"]
mod tests;
