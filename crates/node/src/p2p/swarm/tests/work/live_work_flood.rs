use super::*;
use crate::chain::follow::RawWorkPayload;
use tenrai_traidag::{ParentSet, RewardLock, WorkBody, WorkBodyLimits, WorkHeader};

const STEP: Duration = Duration::from_millis(10);
const STEPS: u32 = 6_000;
const HONEST_PEERS: usize = 8;
const HONEST_BODY_BYTES: u32 = 8 * 1_024;
/// A full-mode TenQ check, and a rejection before it.
const CHECK: Duration = Duration::from_micros(2_500);
const REJECTION: Duration = Duration::from_micros(100);
/// After every cut the node turns valid blocks away for a while, as for an anchor it does not hold yet.
const CUT_STEPS: u32 = 250;
const BEHIND_STEPS: u32 = 20;
/// Inbound connections a node accepts by default.
const INBOUND_SLOTS: usize = 24;
/// Honest peer 0 drops here and comes back as a stranger.
const REJOIN_STEP: u32 = 3_000;

pub(super) fn profile_limits() -> LiveWorkLimits {
    let manifest = crate::genesis::manifest::GenesisManifest::from_json(include_bytes!(
        "../../../../../../../config/development.traidag.json"
    ))
    .expect("the manifest parses");
    LiveWorkLimits::for_rules(manifest.build().expect("it builds").0)
}

/// Only the header's length field describes the body here.
pub(super) fn work(serial: u64, payload_length: u32) -> (Hash384, RawWorkPayload) {
    let limits = WorkBodyLimits {
        max_body_bytes: 1_024,
        max_transactions: 0,
        max_authorizations: 0,
        max_transparent_payload_bytes: 0,
        transaction_limits: tenrai_traidag::TransactionLimits {
            max_wire_bytes: 1_024,
            max_inputs: 1,
            max_outputs: 1,
            max_operation_bytes: 1,
            max_witnesses: 1,
            max_signature_checks: 1,
        },
    };
    let body = WorkBody::new(ParentSet::new(Vec::new()).unwrap(), Vec::new(), limits).unwrap();
    let mut nonce = [0_u8; 32];
    nonce[..8].copy_from_slice(&serial.to_le_bytes());
    let header = WorkHeader::new(
        Hash384([1; 48]),
        Hash384([2; 48]),
        body.parents_root(),
        body.payload_root(),
        payload_length,
        0,
        RewardLock::key_mldsa65([3; 40]).unwrap(),
        nonce,
        [0; 32],
    )
    .unwrap();
    (header.block_id(), RawWorkPayload { header, body })
}

#[derive(Clone, Copy)]
enum Junk {
    /// Peers that stay and keep sending small blocks the node rejects before TenQ.
    Cheap { peers: usize, per_step: usize },
    /// A new identity whenever an inbound slot is free, whose one block fails TenQ and gets it cut off.
    Identities,
}

#[derive(Default)]
struct Outcome {
    offered: u64,
    served: u64,
    /// Refused, pushed out or dropped with a connection; the relay asks for these again.
    deferred: u64,
    junk_served: u64,
    longest_wait: Duration,
    /// Among the blocks that arrived after the first ten seconds, other than the returning peer's.
    longest_late_wait: Duration,
    /// From its return to the first block of the returning peer the node accepted.
    recovered: Option<Duration>,
}

/// Honest peers relay 50 blocks a second for a minute; the junk starts at `junk_from`. One lane
/// serves what the queue hands out and settles it, as the runner does.
fn flood(junk: Junk, junk_from: u32, rejoin: bool) -> Outcome {
    let mut queue = LiveWorkQueue::new(profile_limits());
    let mut honest: Vec<PeerId> = (0..HONEST_PEERS).map(|_| PeerId::random()).collect();
    let stayers: Vec<PeerId> = match junk {
        Junk::Cheap { peers, .. } => (0..peers).map(|_| PeerId::random()).collect(),
        Junk::Identities => Vec::new(),
    };
    // Ahead of the clock the queue stamps new work with.
    let start = Instant::now() + Duration::from_secs(3_600);
    let mut waiting = HashMap::new();
    let mut returned = None;
    let mut connected = 0;
    let mut outcome = Outcome::default();
    let mut serial = 0_u64;
    for step in 0..STEPS {
        let now = start + STEP * step;
        if rejoin && step == REJOIN_STEP {
            let gone = honest[0];
            queue.remove_peer(gone);
            let before = waiting.len();
            waiting.retain(|_, (_, owner)| *owner != gone);
            outcome.deferred += (before - waiting.len()) as u64;
            honest[0] = PeerId::random();
            returned = Some(honest[0]);
        }
        let mut offers = Vec::new();
        match junk {
            _ if step < junk_from => {}
            Junk::Cheap { per_step, .. } => {
                for peer in &stayers {
                    offers.extend(std::iter::repeat_n((*peer, 16, false), per_step));
                }
            }
            Junk::Identities if connected < INBOUND_SLOTS => {
                connected += 1;
                offers.push((PeerId::random(), 16, false));
            }
            Junk::Identities => {}
        }
        if step % 2 == 0 {
            offers.push((
                honest[(step / 2) as usize % HONEST_PEERS],
                HONEST_BODY_BYTES,
                true,
            ));
        }
        for (peer, bytes, is_honest) in offers {
            serial += 1;
            let (id, raw) = work(serial, bytes);
            outcome.offered += u64::from(is_honest);
            let queued = match queue.enqueue(peer, id, raw, |_| false) {
                Enqueued::Queued => true,
                Enqueued::Displaced { expected_id, .. } => {
                    outcome.deferred += u64::from(waiting.remove(&expected_id).is_some());
                    true
                }
                Enqueued::Refused => false,
            };
            if is_honest && queued {
                waiting.insert(id, (step, peer));
            } else if is_honest {
                outcome.deferred += 1;
            }
        }
        let mut lane = STEP;
        while lane > Duration::ZERO {
            let LiveWorkTake::Ready(taken) = queue.take_ready(now, |_| false) else {
                break;
            };
            let Some((entered, _)) = waiting.remove(&taken.expected_id) else {
                queue.settle(
                    taken.peer,
                    taken.expected_id,
                    LiveWorkOutcome::Rejected,
                    now,
                );
                outcome.junk_served += 1;
                if matches!(junk, Junk::Identities) {
                    queue.remove_peer(taken.peer);
                    connected -= 1;
                    lane = lane.saturating_sub(CHECK);
                } else {
                    lane = lane.saturating_sub(REJECTION);
                }
                continue;
            };
            let waited = STEP * (step - entered);
            outcome.served += 1;
            outcome.longest_wait = outcome.longest_wait.max(waited);
            if entered >= 1_000 && returned != Some(taken.peer) {
                outcome.longest_late_wait = outcome.longest_late_wait.max(waited);
            }
            if entered % CUT_STEPS < BEHIND_STEPS {
                queue.settle(
                    taken.peer,
                    taken.expected_id,
                    LiveWorkOutcome::Rejected,
                    now,
                );
                lane = lane.saturating_sub(REJECTION);
            } else {
                queue.settle(
                    taken.peer,
                    taken.expected_id,
                    LiveWorkOutcome::Accepted,
                    now,
                );
                if returned == Some(taken.peer) && outcome.recovered.is_none() {
                    outcome.recovered = Some(STEP * (step - REJOIN_STEP));
                }
                lane = lane.saturating_sub(CHECK);
            }
        }
    }
    outcome
}

const FLOODS: [Junk; 5] = [
    Junk::Cheap {
        peers: 1,
        per_step: 32,
    },
    Junk::Cheap {
        peers: 4,
        per_step: 32,
    },
    Junk::Cheap {
        peers: 24,
        per_step: 2,
    },
    Junk::Cheap {
        peers: 24,
        per_step: 32,
    },
    Junk::Identities,
];

#[test]
fn junk_takes_neither_the_rate_nor_the_room_of_peers_whose_work_holds() {
    for junk in FLOODS {
        let outcome = flood(junk, 100, false);
        assert_eq!(outcome.offered, 3_000);
        assert_eq!(outcome.deferred, 0);
        assert!(outcome.served >= 2_995, "{} of 3000 served", outcome.served);
        assert!(
            outcome.longest_wait <= Duration::from_millis(100),
            "waited {:?}",
            outcome.longest_wait
        );
        assert!(
            outcome.junk_served <= 3_100,
            "rejected work stays at the profile's rate: {}",
            outcome.junk_served
        );
    }
}

#[test]
fn peers_that_join_during_a_flood_get_through_within_seconds() {
    for junk in FLOODS {
        let outcome = flood(junk, 0, false);
        assert!(outcome.served >= 2_700, "{} of 3000 served", outcome.served);
        assert!(
            outcome.longest_wait <= Duration::from_secs(10),
            "waited {:?}",
            outcome.longest_wait
        );
        assert!(
            outcome.longest_late_wait <= Duration::from_millis(100),
            "waited {:?} once its work held",
            outcome.longest_late_wait
        );
    }
}

#[test]
fn a_peer_that_returns_during_a_flood_recovers_on_its_own_work() {
    for junk in FLOODS {
        let outcome = flood(junk, 100, true);
        let recovered = outcome
            .recovered
            .expect("the returning peer gets work accepted");
        assert!(
            recovered <= Duration::from_secs(10),
            "recovered after {recovered:?}"
        );
        assert!(
            outcome.longest_late_wait <= Duration::from_millis(100),
            "the others waited {:?}",
            outcome.longest_late_wait
        );
    }
}

#[test]
fn normal_traffic_fits_the_queue_through_engine_pauses() {
    // Answers of eight blocks at the profile's rate while the engine turns live work away for the
    // first `pause` steps of every cut.
    for (providers, pause) in [(1, 40), (8, 150)] {
        let mut queue = LiveWorkQueue::new(profile_limits());
        let peers: Vec<PeerId> = (0..providers).map(|_| PeerId::random()).collect();
        let start = Instant::now() + Duration::from_secs(3_600);
        let mut waiting = HashMap::new();
        let mut serial = 0_u64;
        let mut longest = Duration::ZERO;
        for step in 0..STEPS {
            let now = start + STEP * step;
            if step % 16 == 0 {
                let peer = peers[(step / 16) as usize % providers];
                for _ in 0..8 {
                    serial += 1;
                    let (id, raw) = work(serial, HONEST_BODY_BYTES);
                    assert_eq!(
                        queue.enqueue(peer, id, raw, |_| false),
                        Enqueued::Queued,
                        "{providers} providers, step {step}"
                    );
                    waiting.insert(id, step);
                }
            }
            if step % CUT_STEPS < pause {
                continue;
            }
            let mut lane = STEP;
            while lane > Duration::ZERO {
                let LiveWorkTake::Ready(taken) = queue.take_ready(now, |_| false) else {
                    break;
                };
                let entered = waiting
                    .remove(&taken.expected_id)
                    .expect("only offered work is queued");
                longest = longest.max(STEP * (step - entered));
                queue.settle(
                    taken.peer,
                    taken.expected_id,
                    LiveWorkOutcome::Accepted,
                    now,
                );
                lane = lane.saturating_sub(CHECK);
            }
        }
        assert!(
            longest <= STEP * pause + Duration::from_millis(500),
            "{providers} providers waited {longest:?}"
        );
    }
}
