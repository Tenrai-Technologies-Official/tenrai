use super::*;

impl Mempool {
    /// Transactions pooled for `held_for` or longer, oldest first. Each round starts `limit`
    /// further on, so successive reminders go through all of them.
    pub(crate) fn lingering_transaction_ids(
        &self,
        held_for: Duration,
        limit: usize,
        round: usize,
    ) -> Vec<Hash384> {
        let now = Instant::now();
        let mut lingering = self
            .entries
            .iter()
            .filter(|(_, entry)| now.saturating_duration_since(entry.arrival.at) >= held_for)
            .map(|(id, entry)| (entry.arrival.at, *id))
            .collect::<Vec<_>>();
        lingering.sort_unstable();
        if !lingering.is_empty() {
            let start = round.wrapping_mul(limit) % lingering.len();
            lingering.rotate_left(start);
        }
        lingering.truncate(limit);
        lingering.into_iter().map(|(_, id)| id).collect()
    }
}
