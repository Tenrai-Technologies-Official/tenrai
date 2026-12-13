//! Snapshot bridges on the relay protocol. The committee's signatures of each epoch end spread
//! from peer to peer, every node passing on only those it checked itself, until each node holds
//! a quorum; a node that missed them asks a peer for the finished bridge and checks it.

use super::super::{
    behaviour::Behaviour,
    request_tracker::{PendingRequest, RelaySlot},
    work::{Work, start_work},
};
use super::{
    RunnerState, WorkQueues, dispatch::relay_order, protocol_violation, send_relay_request,
};
use crate::chain::snapshot_bridges::is_bridge_target;
use crate::p2p::{
    host::NodeHost,
    metrics::MessageClass,
    snapshot_bridge_relay::{BridgeStep, MissingBridge, SnapshotBridgeRelayError},
    wire::PeerMessage,
};
use libp2p::{PeerId, Swarm};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::io;
use std::time::{Duration, Instant};
use tenrai_traidag::{
    FinalizedHead, RuleSchedule, SnapshotBridgeBody, SnapshotBridgeCertificate,
    SnapshotBridgeSignature,
};
use tracing::{debug, warn};

/// How often a node looks for a bridge it lacks and sends its own signatures again.
#[cfg(not(test))]
const CHECK_INTERVAL: Duration = Duration::from_secs(30);
#[cfg(test)]
const CHECK_INTERVAL: Duration = Duration::from_secs(2);
/// The committee gathers the newest epoch end this long before anyone asks a peer for it.
#[cfg(not(test))]
const GATHER_GRACE: Duration = Duration::from_secs(20);
#[cfg(test)]
const GATHER_GRACE: Duration = Duration::from_secs(2);
/// A peer that lacked the bridge is not asked again for this long.
#[cfg(not(test))]
const LACKING_RETRY: Duration = Duration::from_secs(60);
#[cfg(test)]
const LACKING_RETRY: Duration = Duration::from_secs(3);
/// Signatures waiting for the bridge worker; more are dropped, and the bridge is pulled later.
const QUEUED_SIGNATURES: usize = 512;
/// Ranges whose signatures still go out; an older one is dropped.
const OUTGOING_RANGES: usize = 2;
/// A range nothing new arrived for this long has gathered; a node that missed it pulls it.
const OUTGOING_LINGER: Duration = Duration::from_secs(120);

/// Checked signatures of one range, sent on to the peers it spreads to.
struct Outgoing {
    body: SnapshotBridgeBody,
    signatures: BTreeMap<u32, SnapshotBridgeSignature>,
    /// The signers each peer sent this node or was sent.
    known: HashMap<PeerId, BTreeSet<u32>>,
    /// The peers this node passes the range on to, at most the relay fanout.
    chosen: HashSet<PeerId>,
    changed: Instant,
}

pub(in crate::p2p::swarm) struct BridgeLane {
    queued: VecDeque<(PeerId, Box<SnapshotBridgeCertificate>)>,
    queued_signatures: usize,
    /// A served bridge waiting for the worker.
    pulled: Option<(PeerId, FinalizedHead, Vec<u8>)>,
    outgoing: BTreeMap<u64, Outgoing>,
    check_at: Instant,
    recovery_probe_due: bool,
    recovery_probe_after: Instant,
    /// The bridge this node lacks and since when.
    missing: Option<(MissingBridge, Instant)>,
    pulling: Option<PeerId>,
    pull_cursor: Option<PeerId>,
    lacking: HashMap<PeerId, Instant>,
    /// The stored frontier whose package reload was already requested during this run.
    notified_path_height: u64,
}

impl BridgeLane {
    pub(in crate::p2p::swarm) fn new() -> Self {
        Self {
            queued: VecDeque::new(),
            queued_signatures: 0,
            pulled: None,
            outgoing: BTreeMap::new(),
            check_at: Instant::now(),
            recovery_probe_due: false,
            recovery_probe_after: Instant::now(),
            missing: None,
            pulling: None,
            pull_cursor: None,
            lacking: HashMap::new(),
            notified_path_height: 0,
        }
    }
}

/// A bounded hint only: the existing physical bridge worker authenticates its answer.
pub(in crate::p2p::swarm) fn request_recovery_probe(state: &mut RunnerState) {
    let lane = &mut state.bridges;
    let now = Instant::now();
    if now >= lane.recovery_probe_after {
        lane.recovery_probe_due = true;
    }
}

/// Signatures a peer sent; they wait for the bridge worker.
pub(in crate::p2p::swarm) fn offered(
    node: &NodeHost,
    state: &mut RunnerState,
    work: &WorkQueues,
    peer: PeerId,
    votes: Box<SnapshotBridgeCertificate>,
) {
    if node.snapshot_bridges().is_none() {
        return;
    }
    let lane = &mut state.bridges;
    let signatures = votes.signatures().len();
    if lane.queued_signatures + signatures > QUEUED_SIGNATURES {
        state.metrics.record_deferred(MessageClass::SnapshotBridge);
        return;
    }
    lane.queued_signatures += signatures;
    lane.queued.push_back((peer, votes));
    dispatch(node, state, work);
}

/// An installed epoch end starts the bridge check at once.
pub(in crate::p2p::swarm) fn cut_installed(
    state: &mut RunnerState,
    rules: RuleSchedule,
    height: u64,
) {
    if is_bridge_target(rules, height) {
        state.bridges.check_at = Instant::now();
    }
}

/// Sends checked signatures on, starts due work and asks a peer for the bridge this node lacks.
pub(in crate::p2p::swarm) fn tick(
    node: &NodeHost,
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    work: &WorkQueues,
) {
    if node.snapshot_bridges().is_none() {
        return;
    }
    flush(swarm, state);
    dispatch(node, state, work);
    pull(swarm, state);
}

/// A peer answered the pull for `source`.
pub(in crate::p2p::swarm) fn answered(
    node: &NodeHost,
    state: &mut RunnerState,
    work: &WorkQueues,
    peer: PeerId,
    source: FinalizedHead,
    answer: Option<Vec<u8>>,
) {
    let lane = &mut state.bridges;
    if lane.pulling == Some(peer) {
        lane.pulling = None;
    }
    match answer {
        None => {
            lane.lacking.insert(peer, Instant::now());
        }
        Some(bytes) => {
            lane.pulled = Some((peer, source, bytes));
            dispatch(node, state, work);
        }
    }
}

/// The pull to `peer` failed or was refused.
pub(in crate::p2p::swarm) fn unanswered(state: &mut RunnerState, peer: PeerId) {
    let lane = &mut state.bridges;
    if lane.pulling == Some(peer) {
        lane.pulling = None;
    }
    lane.lacking.insert(peer, Instant::now());
}

/// A bridge job finished; `peer` sent what it worked on.
pub(in crate::p2p::swarm) fn completed(
    node: &NodeHost,
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    work: &WorkQueues,
    peer: Option<PeerId>,
    result: Result<BridgeStep, SnapshotBridgeRelayError>,
) {
    match result {
        Ok(step) => {
            if let Some(tip) = step.verified_tip {
                node.note_verified_sync_height(tip.height());
            }
            let stored_path_advanced = step.stored_path_height > state.bridges.notified_path_height;
            if stored_path_advanced {
                state.bridges.notified_path_height = step.stored_path_height;
            }
            forward(state, peer, step.forward);
            let now = Instant::now();
            let lane = &mut state.bridges;
            let same = |missing: MissingBridge, known: MissingBridge| {
                (missing.source, missing.target) == (known.source, known.target)
            };
            let previous = lane.missing;
            lane.missing = match (step.missing, previous) {
                (Some(mut missing), Some((known, since))) if same(missing, known) => {
                    missing.recovery_probe |= known.recovery_probe;
                    Some((missing, since))
                }
                (Some(missing), known) => {
                    lane.lacking.clear();
                    if known.is_some() {
                        lane.check_at = now;
                    }
                    Some((missing, now))
                }
                (None, Some((known, since)))
                    if known.recovery_probe
                        && step.verified_tip.is_none()
                        && node
                            .try_head()
                            .is_ok_and(|head| head.height() < known.target) =>
                {
                    Some((known, since))
                }
                (None, _) => None,
            };
            let stored = stored_path_advanced
                || previous.is_some_and(|(known, _)| {
                    lane.missing
                        .is_none_or(|(missing, _)| !same(missing, known))
                });
            if stored {
                state.packages.bridge_stored();
            }
        }
        Err(error) if error.is_peer_fault() => {
            if let Some(peer) = peer {
                debug!(peer = %peer, %error, "peer sent a bad snapshot bridge");
                protocol_violation(
                    swarm,
                    state,
                    peer,
                    io::Error::new(io::ErrorKind::InvalidData, error.to_string()),
                );
            }
        }
        Err(error) => {
            warn!(%error, "snapshot bridge work failed");
            // Apply the missing-bridge cooldown to unusable responses.
            if let Some(peer) = peer {
                state.bridges.lacking.insert(peer, Instant::now());
            }
        }
    }
    dispatch(node, state, work);
}

/// Starts one bridge job. A due periodic check cannot be starved by a continuous vote queue.
fn dispatch(node: &NodeHost, state: &mut RunnerState, work: &WorkQueues) {
    let now = Instant::now();
    let lane = &mut state.bridges;
    if lane.pulled.is_none()
        && lane.queued.is_empty()
        && !lane.recovery_probe_due
        && now < lane.check_at
    {
        return;
    }
    let Ok(permit) = work.bridges.clone().try_acquire_owned() else {
        return;
    };
    let Some(job) = next_job(lane, now) else {
        return;
    };
    start_work(node.clone(), job, permit, work.completions.clone());
}

/// The same physical worker serves all classes; periodic work takes one turn per interval.
fn next_job(lane: &mut BridgeLane, now: Instant) -> Option<Work> {
    if let Some((peer, source, bytes)) = lane.pulled.take() {
        Some(Work::PulledSnapshotBridge {
            peer,
            source,
            bytes,
        })
    } else if lane.recovery_probe_due {
        lane.recovery_probe_due = false;
        lane.recovery_probe_after = now + CHECK_INTERVAL;
        Some(Work::SnapshotBridgeProbe)
    } else if now >= lane.check_at {
        lane.check_at = now + CHECK_INTERVAL;
        Some(Work::SnapshotBridgeCheck)
    } else if let Some((peer, votes)) = lane.queued.pop_front() {
        lane.queued_signatures = lane
            .queued_signatures
            .saturating_sub(votes.signatures().len());
        Some(Work::SnapshotBridgeVotes { peer, votes })
    } else {
        None
    }
}

/// Adds checked signatures to what goes out; the peer that sent them has them already.
fn forward(
    state: &mut RunnerState,
    origin: Option<PeerId>,
    certificates: Vec<SnapshotBridgeCertificate>,
) {
    let now = Instant::now();
    let outgoing = &mut state.bridges.outgoing;
    for certificate in certificates {
        let body = certificate.body();
        let range = outgoing
            .entry(body.target_head().height())
            .or_insert_with(|| Outgoing {
                body,
                signatures: BTreeMap::new(),
                known: HashMap::new(),
                chosen: HashSet::new(),
                changed: now,
            });
        if range.body != body {
            continue;
        }
        for signature in certificate.signatures() {
            range
                .signatures
                .insert(signature.signer_index(), signature.clone());
            if let Some(origin) = origin {
                range
                    .known
                    .entry(origin)
                    .or_default()
                    .insert(signature.signer_index());
            }
        }
        range.changed = now;
        while outgoing.len() > OUTGOING_RANGES {
            outgoing.pop_first();
        }
    }
}

/// Sends the peers a range spreads to the checked signatures they lack, one message per range
/// and tick while a peer has a free relay slot. Peers that hold them all take no place among
/// the fanout, so the sender of a range never keeps it from going on.
fn flush(swarm: &mut Swarm<Behaviour>, state: &mut RunnerState) {
    let now = Instant::now();
    state
        .bridges
        .outgoing
        .retain(|_, range| now.saturating_duration_since(range.changed) < OUTGOING_LINGER);
    // A chosen peer that left frees its place for the next one.
    let sessions = &state.sessions;
    for range in state.bridges.outgoing.values_mut() {
        // Repeated own signatures keep this range alive while the chain is stalled. Historical
        // session identities must not accumulate; a reconnected peer can safely hear it again.
        range.known.retain(|peer, _| {
            sessions
                .get(peer)
                .is_some_and(|session| session.is_authenticated())
        });
        range.chosen.retain(|peer| {
            sessions
                .get(peer)
                .is_some_and(|session| session.is_authenticated())
        });
    }
    let ranges = state
        .bridges
        .outgoing
        .iter()
        .map(|(height, range)| (*height, range.body.commitment()))
        .collect::<Vec<_>>();
    let fanout = state.relay_fanout;
    for (height, commitment) in ranges {
        for peer in relay_order(state, commitment, 0) {
            let Some(range) = state.bridges.outgoing.get(&height) else {
                break;
            };
            if !range.chosen.contains(&peer) && range.chosen.len() >= fanout {
                continue;
            }
            if !state.requests.has_relay_slot(RelaySlot::Other, peer) {
                continue;
            }
            let known = range.known.get(&peer);
            let lacking = range
                .signatures
                .iter()
                .filter(|(signer, _)| !known.is_some_and(|known| known.contains(signer)))
                .map(|(_, signature)| signature.clone())
                .collect::<Vec<_>>();
            if lacking.is_empty() {
                continue;
            }
            let signers = lacking
                .iter()
                .map(SnapshotBridgeSignature::signer_index)
                .collect::<Vec<_>>();
            let Ok(votes) = SnapshotBridgeCertificate::new(range.body, lacking) else {
                continue;
            };
            let message = PeerMessage::SnapshotBridgeVotes(Box::new(votes));
            let pending = PendingRequest::snapshot_bridge_votes(peer);
            match send_relay_request(swarm, state, peer, message, pending) {
                Ok(()) => {
                    if let Some(range) = state.bridges.outgoing.get_mut(&height) {
                        range.known.entry(peer).or_default().extend(signers);
                        range.chosen.insert(peer);
                    }
                }
                Err(error) => {
                    debug!(peer = %peer, %error, "snapshot bridge signatures were not sent");
                }
            }
        }
    }
}

/// Asks one peer that finalized the range's end for the bridge this node lacks; the newest
/// epoch end is left to the committee's gathering for a while first.
fn pull(swarm: &mut Swarm<Behaviour>, state: &mut RunnerState) {
    let now = Instant::now();
    let lane = &mut state.bridges;
    lane.lacking
        .retain(|_, since| now.saturating_duration_since(*since) < LACKING_RETRY);
    let Some((missing, since)) = lane.missing else {
        return;
    };
    if lane.pulling.is_some()
        || lane.pulled.is_some()
        || (missing.latest && now.saturating_duration_since(since) < GATHER_GRACE)
    {
        return;
    }
    let mut peers = state
        .sessions
        .iter()
        .filter(|(peer, session)| {
            session.is_authenticated()
                && session
                    .remote_height()
                    .is_some_and(|height| height >= missing.target)
                && !state.bridges.lacking.contains_key(*peer)
        })
        .map(|(peer, _)| *peer)
        .collect::<Vec<_>>();
    peers.sort_unstable_by_key(|peer| peer.to_bytes());
    if let Some(cursor) = state.bridges.pull_cursor {
        let start = peers
            .iter()
            .position(|peer| peer.to_bytes() > cursor.to_bytes())
            .unwrap_or(0);
        peers.rotate_left(start);
    }
    let Some(peer) = peers
        .into_iter()
        .find(|peer| state.requests.has_relay_slot(RelaySlot::Other, *peer))
    else {
        return;
    };
    let message = PeerMessage::GetSnapshotBridge {
        source: missing.source,
    };
    let pending = PendingRequest::snapshot_bridge_fetch(peer, missing.source);
    if send_relay_request(swarm, state, peer, message, pending).is_ok() {
        state.bridges.pulling = Some(peer);
        state.bridges.pull_cursor = Some(peer);
    }
}

#[cfg(test)]
#[path = "bridge_tests.rs"]
mod tests;
