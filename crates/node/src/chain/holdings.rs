use libp2p::PeerId;
use std::{
    cmp::Reverse,
    collections::{BTreeSet, HashMap, VecDeque},
    time::{Duration, Instant},
};
use tenrai_primitives::Hash384;
use tenrai_traidag::ActiveCommittee;

/// A member that reported nothing for this long may have lost its link, so its holdings stop
/// counting for a quorum. Members report at least every second.
const REPORT_FRESHNESS: Duration = Duration::from_secs(3);
/// Blocks are registered, or gone from every pool, long before this.
const HELD_LIFETIME: Duration = Duration::from_secs(300);
/// More than a work pool holds.
const MAX_HELD_PER_MEMBER: usize = 16_384;
/// A member a local proposal waited for in vain is chosen last this long. Failing again within
/// twice that doubles it, up to the longest.
const CHOSEN_LAST_FIRST: Duration = Duration::from_secs(30);
const CHOSEN_LAST_LONGEST: Duration = Duration::from_secs(3_600);

/// The pending blocks each committee member said it holds, by validator ID. A report counts only
/// when it came over the member's own authenticated overlay session.
#[derive(Default)]
pub(crate) struct HoldingsBook {
    members: HashMap<Hash384, MemberHoldings>,
    /// The heights this node signed it will not propose at; it keeps to that.
    abstained: Option<std::ops::RangeInclusive<u64>>,
}

#[derive(Default)]
struct MemberHoldings {
    held: HashMap<Hash384, Instant>,
    order: VecDeque<(Instant, Hash384)>,
    reported: Option<Instant>,
    finalized_height: u64,
    swarm_peer: Option<PeerId>,
}

impl MemberHoldings {
    /// `true` when the report names a higher finalized height than the one before.
    fn note(
        &mut self,
        finalized_height: u64,
        swarm_peer: Option<PeerId>,
        ids: &[Hash384],
        now: Instant,
    ) -> bool {
        let rose = finalized_height > self.finalized_height;
        self.reported = Some(now);
        self.finalized_height = finalized_height;
        self.swarm_peer = swarm_peer.or(self.swarm_peer);
        for id in ids {
            self.held.insert(*id, now);
            self.order.push_back((now, *id));
        }
        while let Some(&(at, id)) = self.order.front() {
            if now.saturating_duration_since(at) < HELD_LIFETIME
                && self.order.len() <= MAX_HELD_PER_MEMBER
            {
                break;
            }
            self.order.pop_front();
            if self.held.get(&id) == Some(&at) {
                self.held.remove(&id);
            }
        }
        rose
    }

    fn holds(&self, id: &Hash384) -> bool {
        self.held.contains_key(id)
    }
}

impl HoldingsBook {
    /// `true` when the member reports a higher finalized height than before.
    pub(crate) fn note(
        &mut self,
        member: Hash384,
        finalized_height: u64,
        swarm_peer: Option<PeerId>,
        ids: &[Hash384],
        now: Instant,
    ) -> bool {
        // Keep a disconnected member's blocks until they expire,
        // even when its heartbeat goes stale. After expiry, require a
        // fresh report before counting its holdings. This also lets
        // the node reclaim the cache of a retired member.
        self.members.retain(|_, holdings| {
            holdings
                .reported
                .is_some_and(|at| now.saturating_duration_since(at) < HELD_LIFETIME)
        });
        if crate::block_trace::on() {
            let hex = member.to_hex();
            let holder = crate::block_trace::short(&hex);
            for id in ids {
                crate::block_trace::note(
                    id,
                    crate::block_trace::Stage::HeldBy,
                    format_args!("{holder}"),
                );
            }
        }
        self.members
            .entry(member)
            .or_default()
            .note(finalized_height, swarm_peer, ids, now)
    }

    /// Count fresh reports of an installed head by authenticated validator ID.
    /// Require quorum weight and at least 2f + 1 distinct peers besides the local node.
    pub(crate) fn quorum_finalized(
        &self,
        committee: &ActiveCommittee,
        local: u32,
        height: u64,
        now: Instant,
    ) -> bool {
        let (weight, members) = committee
            .active()
            .iter()
            .zip(0_u32..)
            .filter(|(validator, index)| {
                *index != local
                    && self
                        .fresh(&validator.validator_id, now)
                        .is_some_and(|holdings| holdings.finalized_height >= height)
            })
            .fold((0_u128, 0_usize), |(weight, members), (validator, _)| {
                (weight.saturating_add(validator.weight), members + 1)
            });
        let faulty = committee.active().len().saturating_sub(1) / 3;
        weight >= committee.quorum_weight() && members > 2 * faulty
    }

    /// The swarm peers that `members` named in their reports.
    pub(crate) fn swarm_peers(&self, members: impl IntoIterator<Item = Hash384>) -> Vec<PeerId> {
        members
            .into_iter()
            .filter_map(|member| self.members.get(&member)?.swarm_peer)
            .collect()
    }

    pub(crate) fn abstain(&mut self, heights: std::ops::RangeInclusive<u64>) {
        self.abstained = Some(heights);
    }

    pub(crate) fn abstains_at(&self, height: u64) -> bool {
        self.abstained
            .as_ref()
            .is_some_and(|heights| heights.contains(&height))
    }

    fn fresh(&self, member: &Hash384, now: Instant) -> Option<&MemberHoldings> {
        self.members.get(member).filter(|holdings| {
            holdings
                .reported
                .is_some_and(|at| now.saturating_duration_since(at) < REPORT_FRESHNESS)
        })
    }

    /// Select work held by a quorum, putting peers that stalled recent proposals last.
    /// Return `None` when reports are insufficient. The proposer then uses work that
    /// has had time to relay.
    pub(crate) fn quorum_held(
        &self,
        committee: &ActiveCommittee,
        local: u32,
        candidates: &[Hash384],
        can_vote: impl Fn(u32, u64) -> bool,
        silent: &SilentMembers,
        now: Instant,
    ) -> Option<QuorumHeld> {
        let mut weight = committee.validator(local)?.weight;
        let mut members = committee
            .active()
            .iter()
            .zip(0_u32..)
            .filter(|(_, index)| *index != local)
            .filter_map(|(validator, index)| {
                let holdings = self
                    .fresh(&validator.validator_id, now)
                    .filter(|holdings| can_vote(index, holdings.finalized_height))?;
                let coverage = candidates.iter().filter(|id| holdings.holds(id)).count();
                let last = silent.chosen_last(index, now);
                Some((last, coverage, index, validator.weight, holdings))
            })
            .collect::<Vec<_>>();
        members.sort_by_key(|(last, coverage, index, ..)| (*last, Reverse(*coverage), *index));
        let mut quorum = Vec::new();
        for (_, _, index, member_weight, holdings) in members {
            if weight >= committee.quorum_weight() {
                break;
            }
            weight = weight.saturating_add(member_weight);
            quorum.push((index, holdings));
        }
        if weight < committee.quorum_weight() {
            let fresh = committee
                .active()
                .iter()
                .filter(|validator| self.fresh(&validator.validator_id, now).is_some())
                .count();
            tracing::debug!(
                fresh,
                able_to_vote = quorum.len(),
                "too few members that can vote report their blocks; the proposal names settled blocks"
            );
            return None;
        }
        Some(QuorumHeld {
            blocks: candidates
                .iter()
                .filter(|id| quorum.iter().all(|(_, holdings)| holdings.holds(id)))
                .copied()
                .collect(),
            members: quorum.iter().map(|(index, _)| *index).collect(),
        })
    }
}

/// What one quorum holds and which members besides this node it is.
#[derive(Debug)]
pub(crate) struct QuorumHeld {
    pub(crate) blocks: BTreeSet<Hash384>,
    pub(crate) members: BTreeSet<u32>,
}

/// Deprioritize peers that stalled a proposal, with a longer penalty for repeats.
/// They still count when needed for a quorum.
#[derive(Default)]
pub(crate) struct SilentMembers {
    members: HashMap<u32, (Instant, Duration)>,
}

impl SilentMembers {
    /// A local proposal ended its view without a receipt and these members of its quorum had
    /// not voted.
    pub(crate) fn failed(&mut self, members: impl IntoIterator<Item = u32>, now: Instant) {
        for member in members {
            let period = match self.members.get(&member) {
                Some(&(at, period))
                    if now.saturating_duration_since(at) < period.saturating_mul(2) =>
                {
                    period.saturating_mul(2).min(CHOSEN_LAST_LONGEST)
                }
                _ => CHOSEN_LAST_FIRST,
            };
            self.members.insert(member, (now, period));
        }
    }

    pub(crate) fn chosen_last(&self, member: u32, now: Instant) -> bool {
        self.members
            .get(&member)
            .is_some_and(|&(at, period)| now.saturating_duration_since(at) < period)
    }
}

#[cfg(test)]
#[path = "tests/holdings.rs"]
mod tests;
