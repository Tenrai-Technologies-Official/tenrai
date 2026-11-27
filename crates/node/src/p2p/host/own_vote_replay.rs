//! Exact, already durable local signatures needed while the current height is undecided.

use super::*;
use tenrai_traidag::{RoundContext, VotePhase};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct OwnVoteRound {
    pub(crate) context: RoundContext,
    pub(crate) validator_set: Hash384,
    pub(crate) view: u64,
    pub(crate) signer: u32,
}

impl OwnVoteRound {
    fn same_height(self, other: Self) -> bool {
        self.context == other.context
            && self.validator_set == other.validator_set
            && self.signer == other.signer
    }

    fn matches(self, vote: &tenrai_traidag::Vote, handoff: bool) -> bool {
        let body = vote.body();
        body.chain_id() == self.context.chain_id()
            && body.protocol_version() == self.context.protocol_version()
            && body.height() == self.context.height()
            && body.validator_set_id() == self.validator_set
            && vote.signer_index() == self.signer
            && body.view() == if handoff { 0 } else { self.view }
    }
}

#[derive(Clone)]
pub(crate) struct OwnReplayItem {
    pub(crate) id: Hash384,
    pub(crate) bytes: usize,
    pub(crate) message: Arc<ConsensusMessage>,
}

impl OwnReplayItem {
    fn new(message: ConsensusMessage) -> Result<Self, HostError> {
        let id = message.id().map_err(|_| HostError::OwnVoteReplayState)?;
        let bytes = message
            .encoded_len()
            .map_err(|_| HostError::OwnVoteReplayState)?;
        Ok(Self {
            id,
            bytes,
            message: Arc::new(message),
        })
    }
}

#[derive(Default)]
pub(super) struct OwnVoteReplay {
    round: Option<OwnVoteRound>,
    needs_handoff: bool,
    votes: [Option<OwnReplayItem>; 3],
    handoff: Option<OwnReplayItem>,
}

#[derive(Clone)]
pub(crate) struct OwnVoteSnapshot {
    pub(crate) round: OwnVoteRound,
    pub(crate) needs_handoff: bool,
    pub(crate) votes: [Option<OwnReplayItem>; 3],
    pub(crate) handoff: Option<OwnReplayItem>,
}

impl OwnVoteReplay {
    fn follow(&mut self, round: Option<OwnVoteRound>, needs_handoff: bool) {
        if self.round != round {
            let same_height = self
                .round
                .zip(round)
                .is_some_and(|(old, new)| old.same_height(new));
            self.votes[0] = None;
            self.votes[1] = None;
            if !same_height {
                self.votes[2] = None;
                self.handoff = None;
            }
            self.round = round;
        }
        self.needs_handoff = needs_handoff;
    }

    fn pin(&mut self, message: ConsensusMessage) -> Result<(), HostError> {
        let Some(round) = self.round else {
            return Ok(());
        };
        let slot = match &message {
            ConsensusMessage::Vote(vote) if round.matches(vote, false) => match vote.body().phase()
            {
                VotePhase::Prevote => 0,
                VotePhase::Precommit => 1,
                VotePhase::Handoff => return Err(HostError::OwnVoteReplayState),
            },
            ConsensusMessage::HandoffVote(vote)
                if round.matches(vote, true) && vote.body().phase() == VotePhase::Handoff =>
            {
                2
            }
            ConsensusMessage::HandoffCertificate(proof) => {
                let body = proof.certificate().body();
                if body.chain_id() != round.context.chain_id()
                    || body.protocol_version() != round.context.protocol_version()
                    || body.height() != round.context.height()
                    || body.validator_set_id() != round.validator_set
                {
                    return Ok(());
                }
                if let Some(old) = &self.handoff {
                    let ConsensusMessage::HandoffCertificate(held) = old.message.as_ref() else {
                        return Err(HostError::OwnVoteReplayState);
                    };
                    if held.descriptor() != proof.descriptor() {
                        return Err(HostError::OwnVoteReplayState);
                    }
                    return Ok(());
                }
                self.handoff = Some(OwnReplayItem::new(message)?);
                return Ok(());
            }
            _ => return Ok(()),
        };
        if let Some(old) = &self.votes[slot] {
            if old.message.as_ref() != &message {
                return Err(HostError::OwnVoteReplayState);
            }
            return Ok(());
        }
        self.votes[slot] = Some(OwnReplayItem::new(message)?);
        Ok(())
    }

    fn snapshot(&self) -> Option<OwnVoteSnapshot> {
        Some(OwnVoteSnapshot {
            round: self.round?,
            needs_handoff: self.needs_handoff,
            votes: self.votes.clone(),
            handoff: self.handoff.clone(),
        })
    }
}

impl NodeHost {
    /// Called by finality even when no new message is queued.
    pub(crate) fn follow_own_vote_round(
        &self,
        round: Option<OwnVoteRound>,
        needs_handoff: bool,
    ) -> Result<(), HostError> {
        self.own_votes
            .lock()
            .map_err(|_| HostError::Poisoned)?
            .follow(round, needs_handoff);
        Ok(())
    }

    /// Only the finality flush, after its durability barrier, pins locally published bytes.
    pub(crate) fn pin_durable_own_message(
        &self,
        message: ConsensusMessage,
    ) -> Result<(), HostError> {
        self.own_votes
            .lock()
            .map_err(|_| HostError::Poisoned)?
            .pin(message)
    }

    pub(crate) fn own_vote_snapshot(&self) -> Result<Option<OwnVoteSnapshot>, HostError> {
        Ok(self
            .own_votes
            .lock()
            .map_err(|_| HostError::Poisoned)?
            .snapshot())
    }
}

#[cfg(test)]
mod tests;
