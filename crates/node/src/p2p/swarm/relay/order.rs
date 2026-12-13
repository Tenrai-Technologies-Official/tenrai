use super::*;
use std::hash::BuildHasher;

impl RelayState {
    /// Each sender ranks a batch independently. Retries keep their order until the next reminder.
    pub(in crate::p2p::swarm) fn ranked_peers(
        &self,
        mut peers: Vec<PeerId>,
        object: Hash384,
        round: usize,
        fanout: usize,
    ) -> Vec<PeerId> {
        let count = peers.len();
        if count > fanout {
            peers.sort_by_cached_key(|peer| self.ranking.hash_one((object, peer)));
            peers.rotate_left((round % count) * fanout % count);
        }
        peers
    }

    pub(in crate::p2p::swarm) fn transaction_round(&self) -> usize {
        self.transaction_reminder_round
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reminders_cover_the_other_peers_without_increasing_fanout() {
        let relay = RelayState::new();
        let peers = (0..17).map(|_| PeerId::random()).collect::<Vec<_>>();
        let rank = |round| {
            relay
                .ranked_peers(peers.clone(), Hash384([3; 48]), round, 6)
                .into_iter()
        };
        let all = rank(0).collect::<Vec<_>>();
        assert_eq!(all, rank(0).collect::<Vec<_>>());
        assert_eq!(&all[6..12], rank(1).take(6).collect::<Vec<_>>());
        assert_eq!(
            (0..3)
                .flat_map(|round| rank(round).take(6))
                .collect::<HashSet<_>>()
                .len(),
            peers.len()
        );
        assert_eq!(
            relay
                .ranked_peers(peers.clone(), Hash384([1; 48]), usize::MAX, usize::MAX)
                .len(),
            17
        );
    }
}
