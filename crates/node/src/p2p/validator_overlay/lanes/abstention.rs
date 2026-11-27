use super::{
    behaviour::Behaviour,
    runner::{REJECT_BUSY, REJECT_PROTOCOL, RunnerState},
};
use crate::p2p::{
    abstention::{MAX_ABSTENTION_HEIGHTS, ProposerAbstention},
    codec::{ConsensusRequest, ConsensusResponse},
    host::NodeHost,
};
use libp2p::{
    PeerId, Swarm,
    request_response::{self, OutboundRequestId},
};
use std::{
    cmp::Reverse,
    collections::{HashMap, HashSet},
    ops::RangeInclusive,
    time::{Duration, Instant},
};
use tenrai_traidag::ActiveCommittee;
use tracing::debug;

/// A changed range goes out at most this often, an unchanged one again after the longer wait.
const RESEND_AFTER: Duration = Duration::from_millis(500);
const RESEND_UNCHANGED: Duration = Duration::from_secs(5);
/// Abstentions one member may send within a second; more are answered busy.
const MAX_ABSTENTIONS_PER_SECOND: u32 = 10;

/// While this validator is too far behind to propose, it tells every member so, signed, for
/// the heights it cannot reach in time: those it could only propose at after installing at least
/// three more cuts. It keeps to that itself, and the members end the wait for its proposal there
/// at once.
#[derive(Default)]
pub(super) struct AbstentionLane {
    /// The highest height each member's own messages, over its own session, were for.
    member_heights: HashMap<usize, u64>,
    sent: Option<(RangeInclusive<u64>, Instant)>,
    in_flight: HashSet<OutboundRequestId>,
    received: HashMap<PeerId, (Instant, u32)>,
}

impl AbstentionLane {
    pub(super) fn saw_member_height(&mut self, member: usize, height: u64) {
        let seen = self.member_heights.entry(member).or_default();
        *seen = (*seen).max(height);
    }

    /// The height members of more than a third of the weight reached, so that at least one
    /// honest member is there; one member alone cannot make this node think it fell behind.
    fn network_height(&self, committee: &ActiveCommittee) -> u64 {
        let mut heights = committee
            .active()
            .iter()
            .enumerate()
            .filter_map(|(index, validator)| {
                Some((*self.member_heights.get(&index)?, validator.weight))
            })
            .collect::<Vec<_>>();
        heights.sort_unstable_by_key(|(height, _)| Reverse(*height));
        let needed = committee
            .total_eligible_weight()
            .saturating_sub(committee.quorum_weight())
            .saturating_add(1);
        let mut weight = 0_u128;
        for (height, member_weight) in heights {
            weight = weight.saturating_add(member_weight);
            if weight >= needed {
                return height;
            }
        }
        0
    }

    pub(super) fn answered(&mut self, request_id: OutboundRequestId) -> bool {
        self.in_flight.remove(&request_id)
    }

    /// The heights to abstain at with `finalized` installed here: from the first that needs
    /// three more cuts to the one after the members' height.
    fn heights(&self, finalized: u64, network_height: u64) -> Option<RangeInclusive<u64>> {
        let from = finalized.checked_add(4)?;
        let to = network_height
            .checked_add(1)?
            .min(from.saturating_add(MAX_ABSTENTION_HEIGHTS - 1));
        (from <= to).then_some(from..=to)
    }

    fn admit(&mut self, peer: PeerId, now: Instant) -> bool {
        let (since, count) = self.received.entry(peer).or_insert((now, 0));
        if now.saturating_duration_since(*since) >= Duration::from_secs(1) {
            (*since, *count) = (now, 0);
        }
        *count += 1;
        *count <= MAX_ABSTENTIONS_PER_SECOND
    }
}

pub(super) fn disconnected(state: &mut RunnerState, peer: PeerId) {
    state.abstentions.received.remove(&peer);
}

/// A member's own message over its own session shows how far it got.
pub(super) fn saw(state: &mut RunnerState, peer: PeerId, height: u64) {
    if let Some(member) = state
        .authority
        .as_ref()
        .and_then(|authority| authority.index_of(&peer))
    {
        state.abstentions.saw_member_height(member, height);
    }
}

/// Signs and sends the abstention once this node fell three cuts behind, again when its range
/// moved.
pub(super) fn flush(node: &NodeHost, swarm: &mut Swarm<Behaviour>, state: &mut RunnerState) {
    let (Ok(head), Some(authority)) = (node.try_head(), state.authority.as_ref()) else {
        return;
    };
    let network_height = state.abstentions.network_height(authority.committee());
    let Some(heights) = state.abstentions.heights(head.height(), network_height) else {
        return;
    };
    let now = Instant::now();
    let due = state.abstentions.sent.as_ref().is_none_or(|(sent, at)| {
        let waited = now.saturating_duration_since(*at);
        waited >= RESEND_AFTER && (*sent != heights || waited >= RESEND_UNCHANGED)
    });
    if !due {
        return;
    }
    let Some(abstention) = node.sign_abstention(authority.committee(), heights.clone()) else {
        return;
    };
    debug!(
        from = heights.start(),
        to = heights.end(),
        "this validator abstains from proposing"
    );
    let members = state
        .sessions
        .keys()
        .filter(|peer| authority.index_of(peer).is_some())
        .copied()
        .collect::<Vec<_>>();
    for peer in members {
        let request_id = swarm.behaviour_mut().consensus.send_request(
            &peer,
            ConsensusRequest::Abstention(Box::new(abstention.clone())),
        );
        state.abstentions.in_flight.insert(request_id);
    }
    state.abstentions.sent = Some((heights, now));
}

/// Takes an abstention only from the member that signed it, over its own session.
pub(super) fn answer(
    node: &NodeHost,
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    peer: PeerId,
    abstention: ProposerAbstention,
    channel: request_response::ResponseChannel<ConsensusResponse>,
) {
    let response = match accept(node, state, peer, &abstention) {
        Ok(()) => ConsensusResponse::Ack,
        Err(code) => ConsensusResponse::Reject(code),
    };
    if swarm
        .behaviour_mut()
        .consensus
        .send_response(channel, response)
        .is_err()
    {
        debug!("validator overlay abstention response channel was already closed");
    }
}

fn accept(
    node: &NodeHost,
    state: &mut RunnerState,
    peer: PeerId,
    abstention: &ProposerAbstention,
) -> Result<(), u8> {
    if !state.sessions.contains_key(&peer) {
        return Err(REJECT_PROTOCOL);
    }
    if !state.abstentions.admit(peer, Instant::now()) {
        return Err(REJECT_BUSY);
    }
    let authority = state.authority.as_ref().ok_or(REJECT_PROTOCOL)?;
    let sender = authority.index_of(&peer).ok_or(REJECT_PROTOCOL)?;
    let member = authority.endpoint(&peer).ok_or(REJECT_PROTOCOL)?;
    let signed_by_sender =
        usize::try_from(abstention.signer_index()).is_ok_and(|signer| signer == sender);
    if !signed_by_sender
        || abstention.chain_id() != node.chain_id().map_err(|_| REJECT_PROTOCOL)?
        || abstention.verify(authority.committee()).is_err()
    {
        return Err(REJECT_PROTOCOL);
    }
    node.note_abstention(
        authority.validator_set_id(),
        member.validator_id(),
        abstention.heights(),
    );
    Ok(())
}

#[cfg(test)]
#[path = "../tests/abstention_lane.rs"]
mod tests;
