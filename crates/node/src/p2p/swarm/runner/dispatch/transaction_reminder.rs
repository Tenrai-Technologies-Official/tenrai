use super::*;

/// A transaction pooled this long may have missed a peer.
const TRANSACTION_REMINDER_AFTER: std::time::Duration = std::time::Duration::from_secs(10);
/// Transactions one reminder names: 96 KiB of IDs at most, whatever waits.
const MAX_TRANSACTIONS_PER_REMINDER: usize = 2_048;

/// Tells peers again of the transactions that wait here. Without it a transaction only this
/// node took stays here until it expires, when no miner works from this node.
pub(in crate::p2p::swarm::runner) fn remind_of_lingering_transactions(
    node: &NodeHost,
    state: &mut RunnerState,
) {
    // New announcements go first; a reminder waits until their queue is short again.
    if state.sessions.is_empty()
        || state.relay.local_transaction_len() > MAX_TRANSACTIONS_PER_REMINDER
    {
        return;
    }
    let now = std::time::Instant::now();
    let Some(round) = state.relay.transaction_reminder_due(now) else {
        return;
    };
    let Ok(lingering) = node.try_lingering_transaction_ids(
        TRANSACTION_REMINDER_AFTER,
        MAX_TRANSACTIONS_PER_REMINDER,
        round,
    ) else {
        return;
    };
    if lingering.is_empty() {
        return;
    }
    let peers = authenticated_peers(&state.sessions);
    state.relay.remind_transactions(&peers, &lingering, now);
    debug!(
        transactions = lingering.len(),
        peers = peers.len(),
        "public swarm reminds peers of pooled transactions"
    );
}
