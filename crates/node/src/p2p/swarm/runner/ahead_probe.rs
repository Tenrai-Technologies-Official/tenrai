use super::*;
use crate::{chain::follow::CutAnnouncement, p2p::host::AheadCut};
use libp2p::request_response::OutboundRequestId;
use tenrai_primitives::params::node::SYNC_GRACE_CUTS;
use tokio::sync::OwnedSemaphorePermit;

const AHEAD_PROBE_EVERY: Duration = Duration::from_secs(10);
/// Longer than the sync request timeout, which normally ends an unanswered probe.
const AHEAD_PROBE_TIMEOUT: Duration = Duration::from_secs(45);
const AHEAD_LOG_EVERY: Duration = Duration::from_secs(60);

#[derive(Debug, Default)]
enum Stage {
    #[default]
    Idle,
    Asked {
        peer: PeerId,
        request: OutboundRequestId,
        height: u64,
        previous: Hash384,
        since: Instant,
    },
    Checking {
        probe: u64,
        since: Instant,
    },
}

#[derive(Debug)]
pub(in crate::p2p::swarm) struct AheadProbe {
    stage: Stage,
    probes: u64,
    next_at: Option<Instant>,
    turn: usize,
    logged_at: Option<Instant>,
    /// Held by the check worker until its check ends, also one the probe gave up.
    checks: Arc<Semaphore>,
}

impl Default for AheadProbe {
    fn default() -> Self {
        Self {
            stage: Stage::Idle,
            probes: 0,
            next_at: None,
            turn: 0,
            logged_at: None,
            checks: Arc::new(Semaphore::new(1)),
        }
    }
}

#[derive(Debug)]
enum Answer {
    Unasked,
    Nothing,
    Check {
        probe: u64,
        cut: Box<CutAnnouncement>,
    },
    Mismatch,
}

impl AheadProbe {
    fn idle(&self) -> bool {
        matches!(self.stage, Stage::Idle)
    }

    fn ready(&self, now: Instant) -> bool {
        self.idle()
            && self.checks.available_permits() > 0
            && self.next_at.is_none_or(|at| now >= at)
    }

    fn check_permit(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.checks).try_acquire_owned().ok()
    }

    /// Frees a probe whose request is gone or too old; one still tracked is returned to be dropped.
    fn release_stale(
        &mut self,
        tracked: impl Fn(OutboundRequestId) -> bool,
        now: Instant,
    ) -> Option<OutboundRequestId> {
        match self.stage {
            Stage::Idle => None,
            Stage::Asked { request, since, .. } => {
                let open = tracked(request);
                if open && now.saturating_duration_since(since) < AHEAD_PROBE_TIMEOUT {
                    return None;
                }
                self.stage = Stage::Idle;
                open.then_some(request)
            }
            Stage::Checking { since, .. } => {
                if now.saturating_duration_since(since) >= AHEAD_PROBE_TIMEOUT {
                    self.stage = Stage::Idle;
                }
                None
            }
        }
    }

    fn asked(
        &mut self,
        peer: PeerId,
        request: OutboundRequestId,
        height: u64,
        previous: Hash384,
        now: Instant,
    ) {
        self.stage = Stage::Asked {
            peer,
            request,
            height,
            previous,
            since: now,
        };
    }

    fn answer(
        &mut self,
        peer: PeerId,
        request: OutboundRequestId,
        response: PeerMessage,
        now: Instant,
    ) -> Answer {
        let Stage::Asked {
            peer: asked,
            request: open,
            height,
            previous,
            ..
        } = self.stage
        else {
            return Answer::Unasked;
        };
        if asked != peer || open != request {
            return Answer::Unasked;
        }
        self.stage = Stage::Idle;
        let cuts = match response {
            PeerMessage::Cuts { cuts } => cuts,
            PeerMessage::Reject(_) => return Answer::Nothing,
            _ => return Answer::Mismatch,
        };
        if cuts.len() > 1 {
            return Answer::Mismatch;
        }
        let Some(cut) = cuts.into_iter().next() else {
            return Answer::Nothing;
        };
        let commitment = cut.candidate.commitment();
        if commitment.height() != height || commitment.previous_cut_id() != previous {
            return Answer::Mismatch;
        }
        self.probes = self.probes.wrapping_add(1);
        self.stage = Stage::Checking {
            probe: self.probes,
            since: now,
        };
        Answer::Check {
            probe: self.probes,
            cut: Box::new(cut),
        }
    }

    fn failed(&mut self, request: OutboundRequestId) {
        if matches!(self.stage, Stage::Asked { request: open, .. } if open == request) {
            self.stage = Stage::Idle;
        }
    }

    fn checked(&mut self, probe: u64) -> bool {
        if matches!(self.stage, Stage::Checking { probe: open, .. } if open == probe) {
            self.stage = Stage::Idle;
            return true;
        }
        false
    }
}

fn probe_target(
    local: u64,
    verified: u64,
    mut remotes: Vec<(PeerId, u64, Hash384)>,
    turn: usize,
) -> Option<(PeerId, u64, Hash384)> {
    let floor = local.max(verified).saturating_add(SYNC_GRACE_CUTS);
    remotes.retain(|(_, height, _)| *height > floor);
    remotes.sort_unstable_by_key(|(peer, ..)| *peer);
    (!remotes.is_empty()).then(|| remotes[turn % remotes.len()])
}

pub(super) fn dispatch_ahead_probe(
    node: &NodeHost,
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
) {
    let now = Instant::now();
    let requests = &state.requests;
    if let Some(request) = state
        .ahead_probe
        .release_stale(|request| requests.tracks(ProtocolLane::Sync, request), now)
    {
        state.requests.remove(ProtocolLane::Sync, request);
    }
    if !state.ahead_probe.ready(now) {
        return;
    }
    let Ok(head) = node.try_head() else {
        return;
    };
    let remotes = state
        .sessions
        .iter()
        // A probe takes the peer's one control slot, which the sync source and range peers need.
        .filter(|(peer, session)| {
            session.node_authenticated()
                && state.active_sync_peer != Some(**peer)
                && !session.awaiting_cuts()
        })
        .filter_map(|(peer, session)| {
            session
                .remote_head()
                .map(|(height, tip)| (*peer, height, tip))
        })
        .collect();
    let verified = node.verified_sync_height().unwrap_or(0);
    let Some((peer, height, tip)) =
        probe_target(head.height(), verified, remotes, state.ahead_probe.turn)
    else {
        return;
    };
    state.ahead_probe.next_at = Some(now + AHEAD_PROBE_EVERY);
    state.ahead_probe.turn = state.ahead_probe.turn.wrapping_add(1);
    let Some(from_height) = height.checked_add(1) else {
        return;
    };
    let pending = PendingRequest::ahead_probe(peer);
    if !state
        .requests
        .can_insert_request(ProtocolLane::Sync, &pending)
    {
        return;
    }
    let request = swarm.behaviour_mut().sync.send_request(
        &peer,
        WireRequest::from(PeerMessage::GetCuts {
            from_height,
            from_cut_id: tip,
            maximum: 1,
        }),
    );
    assert!(state.requests.insert(ProtocolLane::Sync, request, pending));
    state
        .ahead_probe
        .asked(peer, request, from_height, tip, now);
}

pub(in crate::p2p::swarm) fn ahead_probe_answered(
    node: &NodeHost,
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    work: &WorkQueues,
    peer: PeerId,
    request: OutboundRequestId,
    response: PeerMessage,
) {
    match state
        .ahead_probe
        .answer(peer, request, response, Instant::now())
    {
        Answer::Unasked => {
            debug!(peer = %peer, "dropped an ahead probe answer no probe waits for");
        }
        Answer::Nothing => {}
        Answer::Check { probe, cut } => {
            let Some(permit) = state.ahead_probe.check_permit() else {
                // A check given up earlier still runs; this cut waits for a later probe.
                state.ahead_probe.checked(probe);
                debug!(peer = %peer, "an earlier ahead check still runs; the answer is not checked");
                return;
            };
            start_work(
                node.clone(),
                Work::AheadCheck { peer, probe, cut },
                permit,
                work.completions.clone(),
            );
        }
        Answer::Mismatch => protocol_violation(
            swarm,
            state,
            peer,
            invalid_data("an ahead probe answer is not the cut it asked for"),
        ),
    }
}

pub(in crate::p2p::swarm) fn ahead_probe_failed(
    state: &mut RunnerState,
    request: OutboundRequestId,
) {
    state.ahead_probe.failed(request);
}

pub(super) fn ahead_checked(
    node: &NodeHost,
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    peer: PeerId,
    probe: u64,
    result: Result<AheadCut, HostError>,
) {
    if !state.ahead_probe.checked(probe) {
        return;
    }
    match result {
        Ok(AheadCut::Verified(height)) => {
            let now = Instant::now();
            if state
                .ahead_probe
                .logged_at
                .is_none_or(|at| now.saturating_duration_since(at) >= AHEAD_LOG_EVERY)
            {
                state.ahead_probe.logged_at = Some(now);
                let local = node.try_head().map_or(0, |head| head.height());
                info!(
                    height,
                    behind = height.saturating_sub(local),
                    "a certified cut from a peer shows how far the chain is ahead"
                );
            }
        }
        // Another committee certified it; only the epoch-end bridges can show that set.
        Ok(AheadCut::OtherSet) => super::bridges::request_recovery_probe(state),
        Ok(AheadCut::Unchecked) => {}
        Ok(AheadCut::Refused) => protocol_violation(
            swarm,
            state,
            peer,
            invalid_data("invalid ahead cut certificate"),
        ),
        Err(error) => debug!(peer = %peer, %error, "ahead check unavailable"),
    }
}

#[cfg(test)]
#[path = "ahead_probe_tests.rs"]
mod tests;
