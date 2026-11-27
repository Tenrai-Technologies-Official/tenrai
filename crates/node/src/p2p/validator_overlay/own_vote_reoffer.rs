use super::*;
use crate::p2p::host::{OwnReplayItem, OwnVoteSnapshot};

pub(in crate::p2p::validator_overlay) const OWN_VOTE_REOFFER: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Offer {
    Queued,
    Held,
    Full,
}

impl ConsensusRelay {
    pub(in crate::p2p::validator_overlay) fn reoffer_forwarded_vote(
        &mut self,
        id: Hash384,
        from: Option<usize>,
        committee: &tenrai_traidag::ActiveCommittee,
        now: Instant,
    ) -> bool {
        let retained = self
            .forwarded
            .reoffer(id, now, OWN_VOTE_REOFFER, from, |message| {
                matches!(
                    message,
                    ConsensusMessage::Vote(_) | ConsensusMessage::HandoffVote(_)
                ) && super::super::super::forwarding::consensus_signed(message, committee)
            });
        if !retained {
            self.seen.forget(id);
        }
        retained
    }

    pub(in crate::p2p::validator_overlay) fn observe_own_round(
        &mut self,
        round: crate::p2p::host::OwnVoteRound,
    ) {
        if self.seen_round != Some(round) {
            // Deferred admission can reduce a buffered future packet to a view hint.
            // An acknowledgement confirms delivery, but the peer may no longer hold the packet.
            self.seen.clear();
            self.seen_round = Some(round);
        }
    }

    // Replay durable votes independently of cursors from hints and expired sessions.
    fn reoffer_one(&mut self, peer: PeerId, item: &OwnReplayItem, now: Instant) -> Offer {
        if self.outbound.contains_queued(peer, item.id)
            || self
                .requests
                .values()
                .any(|request| request.peer == peer && request.queued.id() == item.id)
        {
            return Offer::Held;
        }
        let expires_at = now.checked_add(RETAINED_MESSAGE_TTL).unwrap_or(now);
        if self.outbound.push(
            peer,
            item.id,
            Arc::clone(&item.message),
            item.bytes,
            expires_at,
            now,
        ) {
            Offer::Queued
        } else {
            Offer::Full
        }
    }

    pub(in crate::p2p::validator_overlay) fn reoffer_own_votes(
        &mut self,
        peers: &[PeerId],
        snapshot: &OwnVoteSnapshot,
        now: Instant,
    ) {
        self.observe_own_round(snapshot.round);
        let mut pairs = peers
            .iter()
            .flat_map(|peer| {
                snapshot
                    .votes
                    .iter()
                    .enumerate()
                    .filter_map(move |(slot, item)| {
                        (item.is_some() && (slot != 2 || snapshot.needs_handoff))
                            .then_some((*peer, slot))
                    })
            })
            .collect::<Vec<_>>();
        pairs.sort_unstable();
        pairs.dedup();
        if pairs.is_empty() {
            return;
        }
        let start = self
            .last_own_vote
            .map_or(0, |last| match pairs.binary_search(&last) {
                Ok(index) => (index + 1) % pairs.len(),
                Err(index) => index % pairs.len(),
            });
        pairs.rotate_left(start);
        for (peer, slot) in pairs {
            let Some(item) = snapshot.votes[slot].as_ref() else {
                continue;
            };
            if self.reoffer_one(peer, item, now) == Offer::Queued {
                self.last_own_vote = Some((peer, slot));
            }
        }
    }

    pub(in crate::p2p::validator_overlay) fn answer_handoff(
        &mut self,
        peer: PeerId,
        item: &OwnReplayItem,
        now: Instant,
    ) {
        if self
            .handoff_replies
            .get(&peer)
            .is_some_and(|last| now.saturating_duration_since(*last) < OWN_VOTE_REOFFER)
        {
            return;
        }
        if self.reoffer_one(peer, item, now) == Offer::Queued {
            // Only authenticated committee members call this method. A committee has a fixed
            // bounded membership, and reset_for_authority_change clears this index.
            self.handoff_replies.insert(peer, now);
        }
    }
}

#[cfg(test)]
#[path = "tests/own_vote_reoffer.rs"]
mod tests;
