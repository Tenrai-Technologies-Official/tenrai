use super::*;

pub(crate) struct LingeringTransactions(Vec<(Instant, Hash384)>);

impl Mempool {
    pub(crate) fn lingering_transactions(&self, held_for: Duration) -> LingeringTransactions {
        let now = Instant::now();
        let entries = self
            .entries
            .iter()
            .filter(|(_, entry)| now.saturating_duration_since(entry.arrival.at) >= held_for)
            .map(|(id, entry)| (entry.arrival.at, *id))
            .collect();
        LingeringTransactions(entries)
    }
}

impl LingeringTransactions {
    /// Oldest first, advancing one batch per round and wrapping at the end.
    pub(crate) fn into_ids(mut self, limit: usize, round: usize) -> Vec<Hash384> {
        if self.0.is_empty() || limit == 0 {
            return Vec::new();
        }
        self.0.sort_unstable();
        let start = round.wrapping_mul(limit) % self.0.len();
        let (before, after) = self.0.split_at(start);
        after
            .iter()
            .chain(before)
            .take(limit)
            .map(|(_, id)| *id)
            .collect()
    }
}
