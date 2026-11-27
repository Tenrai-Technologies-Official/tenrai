use super::super::authority::ValidatorOverlayAuthority;
use super::*;
use crate::p2p::host::OwnReplayItem;
use crate::p2p::host::{HostError, OwnVoteSnapshot};

fn eligible(node: &NodeHost, state: &RunnerState) -> Result<Option<OwnVoteSnapshot>, HostError> {
    let Some(snapshot) = node.own_vote_snapshot()? else {
        return Ok(None);
    };
    let Some(authority) = state.authority.as_ref() else {
        return Ok(None);
    };
    if state.local_validator.is_none()
        || snapshot.round.validator_set != authority.validator_set_id()
        || authority
            .committee()
            .active()
            .get(snapshot.round.signer as usize)
            .is_none_or(|member| Some(member.validator_id) != state.local_validator)
    {
        return Ok(None);
    }
    let head = node.try_head()?;
    if head.height().checked_add(1) != Some(snapshot.round.context.height()) {
        return Ok(None);
    }
    Ok(Some(snapshot))
}

/// A busy local store leaves the caller's cadence due, so the next 100ms tick retries it.
pub(in crate::p2p::validator_overlay) fn reoffer_current_votes(
    node: &NodeHost,
    state: &mut RunnerState,
    now: Instant,
) -> bool {
    match eligible(node, state) {
        Ok(Some(snapshot)) => {
            let peers = state.sessions.keys().copied().collect::<Vec<_>>();
            state.consensus.reoffer_own_votes(&peers, &snapshot, now);
            true
        }
        Ok(None) => true,
        Err(_) => false,
    }
}

pub(in crate::p2p::validator_overlay) fn reoffer_new_session(
    node: &NodeHost,
    state: &mut RunnerState,
    peer: PeerId,
    now: Instant,
) {
    if state.sessions.contains_key(&peer)
        && let Ok(Some(snapshot)) = eligible(node, state)
    {
        state.consensus.reoffer_own_votes(&[peer], &snapshot, now);
    }
}

/// An authorized member answers a repeated, authenticated and fully verified handoff vote
/// with the exact certificate it already made durable. This also runs for Seen/Known votes.
pub(super) fn answer_handoff(
    node: &NodeHost,
    state: &mut RunnerState,
    peer: PeerId,
    message: &ConsensusMessage,
    now: Instant,
) -> bool {
    if !matches!(message, ConsensusMessage::HandoffVote(_)) {
        return false;
    }
    let Ok(Some(snapshot)) = eligible(node, state) else {
        return false;
    };
    let Some(authority) = state.authority.as_ref() else {
        return false;
    };
    if !state.sessions.contains_key(&peer) {
        return false;
    }
    let Some(item) = matching_handoff_reply(&snapshot, authority, peer, message) else {
        return false;
    };
    state.consensus.answer_handoff(peer, item, now);
    true
}

fn matching_handoff_reply<'a>(
    snapshot: &'a OwnVoteSnapshot,
    authority: &ValidatorOverlayAuthority,
    peer: PeerId,
    message: &ConsensusMessage,
) -> Option<&'a OwnReplayItem> {
    if snapshot.needs_handoff {
        return None;
    }
    let ConsensusMessage::HandoffVote(vote) = message else {
        return None;
    };
    let item = snapshot.handoff.as_ref()?;
    let ConsensusMessage::HandoffCertificate(proof) = item.message.as_ref() else {
        return None;
    };
    (authority.index_of(&peer).is_some()
        && vote.body() == proof.certificate().body()
        && vote.verify(authority.committee()).is_ok())
    .then_some(item)
}

/// Returns true only when an expired transport-only dedup entry must go through normal
/// application admission again. A retained packet is replayed from its verified first Arc.
pub(super) fn readmit_known_vote(
    node: &NodeHost,
    state: &mut RunnerState,
    peer: PeerId,
    id: tenrai_primitives::Hash384,
    message: &ConsensusMessage,
    now: Instant,
) -> bool {
    let (ConsensusMessage::Vote(vote) | ConsensusMessage::HandoffVote(vote)) = message else {
        return false;
    };
    let Ok(Some(snapshot)) = eligible(node, state) else {
        return false;
    };
    let body = vote.body();
    if body.chain_id() != snapshot.round.context.chain_id()
        || body.protocol_version() != snapshot.round.context.protocol_version()
        || body.height() != snapshot.round.context.height()
        || body.validator_set_id() != snapshot.round.validator_set
        || vote.signer_index() == snapshot.round.signer
    {
        return false;
    }
    let current = match message {
        ConsensusMessage::Vote(_) => body.view() == snapshot.round.view
            && matches!(body.phase(), tenrai_traidag::VotePhase::Prevote | tenrai_traidag::VotePhase::Precommit),
        ConsensusMessage::HandoffVote(_) => snapshot.votes[2].as_ref().is_some_and(|item| {
            matches!(item.message.as_ref(), ConsensusMessage::HandoffVote(own) if own.body() == body)
        }),
        _ => false,
    };
    if !current {
        return false;
    }
    let Some(authority) = state.authority.as_ref() else {
        return false;
    };
    !state.consensus.reoffer_forwarded_vote(
        id,
        authority.index_of(&peer),
        authority.committee(),
        now,
    )
}

#[cfg(test)]
#[path = "tests/current_vote_replay.rs"]
mod tests;
