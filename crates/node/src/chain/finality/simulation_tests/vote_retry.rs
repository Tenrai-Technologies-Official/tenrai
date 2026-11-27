//! The simulator's counterpart of the overlay's five-second exact current-vote reoffer.

use super::*;

const RETRY: Duration = Duration::from_secs(5);
type VoteRound = (RoundContext, Hash384, u64, u32);

/// At most one already signed prevote and precommit, with one in-flight copy per peer.
#[derive(Default)]
pub(super) struct VoteRetry {
    round: Option<VoteRound>,
    votes: [Option<Vote>; 2],
    in_flight: [BTreeSet<u32>; 2],
    next: Duration,
}

impl VoteRetry {
    pub(super) fn follow(&mut self, round: &RoundState, signer: u32, now: Duration) {
        let current = (
            round.context(),
            round.validator_set_id(),
            round.view(),
            signer,
        );
        if self.round != Some(current) {
            *self = Self {
                round: Some(current),
                next: now.saturating_add(RETRY),
                ..Self::default()
            };
        }
    }

    /// Called only after the normal signing action was confirmed and admitted locally.
    pub(super) fn pin(&mut self, vote: Vote) {
        let body = vote.body();
        let current = (
            RoundContext::new(body.chain_id(), body.protocol_version(), body.height()),
            body.validator_set_id(),
            body.view(),
            vote.signer_index(),
        );
        assert_eq!(self.round, Some(current));
        let slot = match body.phase() {
            VotePhase::Prevote => 0,
            VotePhase::Precommit => 1,
            VotePhase::Handoff => unreachable!("the round emits ordinary votes only"),
        };
        if let Some(first) = &self.votes[slot] {
            assert_eq!(first, &vote, "a retry must preserve the first signature");
        } else {
            self.votes[slot] = Some(vote);
        }
    }

    fn due(&mut self, now: Duration) -> Vec<Vote> {
        if now < self.next {
            return Vec::new();
        }
        self.next = now.saturating_add(RETRY);
        self.votes.iter().flatten().cloned().collect()
    }

    fn slot(&self, vote: &Vote) -> Option<usize> {
        self.votes
            .iter()
            .position(|first| first.as_ref() == Some(vote))
    }

    pub(super) fn held(&self, peer: u32, vote: &Vote) -> bool {
        self.slot(vote)
            .is_some_and(|slot| self.in_flight[slot].contains(&peer))
    }

    pub(super) fn sent(&mut self, peer: u32, vote: &Vote) {
        if let Some(slot) = self.slot(vote) {
            self.in_flight[slot].insert(peer);
        }
    }

    /// Delivery, including loss at an offline receiver, frees the transport copy for a retry.
    pub(super) fn delivered(&mut self, peer: u32, vote: &Vote) {
        if let Some(slot) = self.slot(vote) {
            self.in_flight[slot].remove(&peer);
        }
    }
}

impl Sim {
    pub(super) fn retry_votes(&mut self, node: u32) {
        let state = &mut self.nodes[node as usize];
        if !state.up
            || state.round.finalized().is_some()
            || state
                .finalized
                .contains_key(&state.round.context().height())
        {
            return;
        }
        // Clone the first signed envelopes; no new signing or local vote action runs here.
        let votes = state.vote_retry.due(self.now);
        for vote in votes {
            self.broadcast(node, &Message::Vote(Box::new(vote)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Isolate vote delivery from proposal/availability events in this focused model fixture.
    fn isolated() -> Sim {
        let mut sim = Sim::new(4, 2, Flow::Targeted, Faults::default(), 73);
        sim.queue.clear();
        sim.events.clear();
        sim
    }

    fn prevote(sim: &mut Sim, node: u32) {
        sim.nodes[node as usize]
            .round
            .on_proposal_timeout()
            .unwrap();
        sim.drive(node);
    }

    fn take_votes(sim: &mut Sim) -> Vec<(u32, u32, Vote)> {
        sim.queue.clear();
        std::mem::take(&mut sim.events)
            .into_values()
            .filter_map(|event| match event {
                Event::Deliver {
                    to,
                    from,
                    message: Message::Vote(vote),
                } => Some((to, from, *vote)),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn exact_vote_retries_restore_a_quorum_missing_while_a_member_was_down() {
        let mut sim = isolated();
        sim.nodes[3].up = false;
        for node in 0..3 {
            prevote(&mut sim, node);
        }
        let first = take_votes(&mut sim);
        assert_eq!(first.len(), 9);
        let originals = first
            .iter()
            .map(|(_, from, vote)| (*from, vote.encode()))
            .collect::<BTreeMap<_, _>>();
        for (to, from, vote) in first {
            if to == 3 {
                sim.deliver(to, from, Message::Vote(Box::new(vote)));
            } else {
                // These other first packets are lost, so no live member gets a quorum either.
                sim.nodes[from as usize].vote_retry.delivered(to, &vote);
            }
        }
        assert!(
            !sim.nodes[3]
                .round
                .has_quorum_any(VotePhase::Prevote)
                .unwrap()
        );
        sim.nodes[3].up = true;
        prevote(&mut sim, 3);
        for (to, from, vote) in take_votes(&mut sim) {
            sim.nodes[from as usize].vote_retry.delivered(to, &vote);
        }
        sim.now = RETRY - Duration::from_nanos(1);
        for node in 0..3 {
            sim.retry_votes(node);
        }
        assert!(
            take_votes(&mut sim).is_empty(),
            "no retry before five seconds"
        );
        sim.now = RETRY;
        for node in 0..3 {
            sim.retry_votes(node);
        }
        let retries = take_votes(&mut sim);
        assert_eq!(retries.len(), 9);
        for (to, from, vote) in retries {
            assert_eq!(
                vote.encode(),
                originals[&from],
                "retry changed signed bytes"
            );
            vote.verify(&sim.committee).unwrap();
            if to == 3 {
                sim.deliver(to, from, Message::Vote(Box::new(vote)));
            }
        }
        assert!(
            sim.nodes[3]
                .round
                .has_quorum_any(VotePhase::Prevote)
                .unwrap()
        );
        assert!(sim.nodes[3].round.has_local_vote(VotePhase::Precommit));
        assert_eq!(sim.nodes[3].vote_retry.votes.iter().flatten().count(), 2);
        assert!(sim.nodes.iter().all(|node| node.finalized.is_empty()));
    }

    #[test]
    fn repeated_vote_retries_keep_one_exact_inflight_copy_per_peer() {
        let mut sim = isolated();
        prevote(&mut sim, 0);
        let first = take_votes(&mut sim);
        assert_eq!(first.len(), 3);
        let vote = first[0].2.clone();
        for attempt in 1..=10_000 {
            sim.now = RETRY * attempt;
            sim.retry_votes(0);
            assert!(sim.events.is_empty(), "in-flight copies must coalesce");
            assert_eq!(sim.nodes[0].vote_retry.in_flight[0].len(), 3);
            assert_eq!(sim.nodes[0].vote_retry.votes.iter().flatten().count(), 1);
            assert_eq!(sim.nodes[0].vote_retry.votes[0].as_ref(), Some(&vote));
        }
        sim.deliver(1, 0, Message::Vote(Box::new(vote.clone())));
        sim.now += RETRY;
        sim.retry_votes(0);
        let retried = take_votes(&mut sim);
        assert_eq!(retried.len(), 1, "only the completed peer copy becomes due");
        assert_eq!(retried[0].0, 1);
        assert_eq!(retried[0].2, vote);
    }

    #[test]
    fn a_new_view_or_height_retires_the_ordinary_vote_retry_slots() {
        let mut sim = isolated();
        prevote(&mut sim, 0);
        let first = take_votes(&mut sim)[0].2.clone();
        let same = sim.round(0, 1);
        sim.nodes[0].vote_retry.follow(&same, 0, RETRY);
        assert_eq!(sim.nodes[0].vote_retry.votes[0].as_ref(), Some(&first));
        sim.nodes[0].round.join_view(1).unwrap();
        sim.enter_view(0);
        assert!(sim.nodes[0].vote_retry.votes.iter().all(Option::is_none));
        assert!(
            sim.nodes[0]
                .vote_retry
                .in_flight
                .iter()
                .all(BTreeSet::is_empty)
        );
        assert!(sim.nodes[0].vote_retry.due(RETRY * 2).is_empty());
        prevote(&mut sim, 0);
        assert_eq!(
            sim.nodes[0].vote_retry.votes[0]
                .as_ref()
                .unwrap()
                .body()
                .view(),
            1
        );
        sim.open(0, 2);
        assert!(sim.nodes[0].vote_retry.votes.iter().all(Option::is_none));
        assert!(
            sim.nodes[0]
                .vote_retry
                .in_flight
                .iter()
                .all(BTreeSet::is_empty)
        );
        assert!(sim.nodes[0].vote_retry.due(RETRY * 3).is_empty());
    }
}
