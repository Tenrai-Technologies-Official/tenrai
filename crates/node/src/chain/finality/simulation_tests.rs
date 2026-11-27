//! Simulate delay, packet loss and offline validators with signed votes and certificates.
//! Compare targeted and broadcast delivery for agreement, progress and cut pacing.

use super::availability::{RECEIPT_HELPERS, receipt_recipients};
use super::service::simulation_view_wait;
use crate::chain::engine::tests::validator_endpoint;
use crate::chain::holdings::HoldingsBook;
use crate::p2p::certificate_wants::{CertificateWants, KeptCertificates, wait_for};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, BinaryHeap},
    time::{Duration, Instant},
};
use tenrai_auth::{
    ML_DSA65_SIGNATURE_BYTES, ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed,
    remember_verified_signatures,
};
use tenrai_primitives::{Hash384, params::consensus::REQUIRED_COVERAGE_BPS, sha384_domain_hash};
use tenrai_traidag::{
    AVAILABILITY_VOTE_BYTES, ActiveCommittee, ActiveValidator, Certificate, CommitteeLimits,
    Proposal, ProposalBody, ProposerPriorityState, RoundAction, RoundContext, RoundError,
    RoundLimits, RoundState, Vote, VotePhase, polc_digest,
};

#[path = "simulation_tests/pacing.rs"]
mod pacing;
#[path = "simulation_tests/proposals.rs"]
mod proposals;
#[path = "simulation_tests/simulator.rs"]
mod simulator;
use pacing::SimPacer;
use proposals::*;
#[path = "simulation_tests/losses.rs"]
mod losses;
#[path = "simulation_tests/stakes.rs"]
mod stakes;
#[path = "simulation_tests/vote_retry.rs"]
mod vote_retry;
use vote_retry::VoteRetry;

const CHAIN: Hash384 = Hash384([0x5e; 48]);
const VERSION: u16 = 1;
const CUT_MILLIS: u32 = 2_500;
const TICK: Duration = Duration::from_millis(100);
/// The public sync brings a validator the cut its peers finalized; this stands in for it.
const SYNC_AFTER: Duration = Duration::from_secs(10);
const SIMULATED_LIMIT: Duration = Duration::from_secs(600);
/// An availability proposal names a cut's blocks; its size only counts in the traffic.
const AVAILABILITY_PROPOSAL_BYTES: usize = 16 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Flow {
    /// Receipts and certificates to every member, as before.
    Everyone,
    /// Receipts to the proposers, certificates on request.
    Targeted,
}

#[derive(Clone, Copy, Default)]
struct Faults {
    /// Messages lost for good, in thousandths.
    loss_per_mille: u64,
    /// A validator that is down from the first to the second time.
    down: Option<(u32, Duration, Duration)>,
    /// Validators `first..first + count` down from the first to the second time.
    outage: Option<(u32, u32, Duration, Duration)>,
    /// Each member's stake, highest first; one each when empty.
    stakes: &'static [u128],
    /// Stake of eligible validators outside the committee, which the quorum counts as well.
    outside_stake: u128,
    /// A validator that receives none of the precommits of this height.
    deaf: Option<(u32, u64)>,
    /// A validator that receives none of the availability votes of this height.
    unvoted: Option<(u32, u64)>,
    /// How long writing a finalized cut takes; the next height opens, and the other members
    /// hear of the cut, only then.
    install: Duration,
    /// A validator whose install of this height takes this much longer.
    stall: Option<(u32, u64, Duration)>,
    /// A validator whose messages take this much longer both ways, as from a far region.
    slow: Option<(u32, Duration)>,
    /// A validator that receives the precommits and certificates of this height this much later.
    late_certificate: Option<(u32, u64, Duration)>,
    /// How long a proposer takes to build its proposal before it goes out.
    build: Duration,
    /// Up to this much longer for one proposal than for another, as on a busy machine.
    build_spread: Duration,
    /// The proposer of view 0 at this height takes part in its availability and then fails,
    /// before its proposal goes out.
    fails_after_availability: Option<u64>,
    /// A validator whose height reports name three heights more than it installed.
    liar: Option<u32>,
    /// A millisecond between any two validators, as within one data center.
    lan: bool,
}

#[derive(Clone)]
enum Message {
    AvailabilityProposal { height: u64, view: u64 },
    AvailabilityVote { height: u64, view: u64, leader: u32 },
    Receipt { height: u64 },
    Proposal(Box<(Proposal, Option<Certificate>)>),
    Vote(Box<Vote>),
    Certificate(Certificate),
    CertificateRequest { height: u64 },
    Report { finalized: u64 },
}

impl Message {
    fn height(&self) -> u64 {
        match self {
            Self::AvailabilityProposal { height, .. }
            | Self::AvailabilityVote { height, .. }
            | Self::Receipt { height }
            | Self::CertificateRequest { height } => *height,
            Self::Report { finalized } => *finalized,
            Self::Proposal(proposal) => proposal.0.body().height(),
            Self::Vote(vote) => vote.body().height(),
            Self::Certificate(certificate) => certificate.body().height(),
        }
    }

    fn kind(&self) -> &'static str {
        match self {
            Self::AvailabilityProposal { .. } => "availability proposal",
            Self::AvailabilityVote { .. } => "availability vote",
            Self::Receipt { .. } => "receipt",
            Self::Proposal(_) => "proposal",
            Self::Vote(_) => "vote",
            Self::Certificate(_) => "certificate",
            Self::CertificateRequest { .. } => "certificate request",
            Self::Report { .. } => "height report",
        }
    }

    /// Whether `from` signed it, so it shows the height `from` works on.
    fn signed_by(&self, from: u32) -> bool {
        match self {
            Self::AvailabilityProposal { .. } | Self::Proposal(_) => true,
            Self::AvailabilityVote { .. } => true,
            Self::Vote(vote) => vote.signer_index() == from,
            Self::Receipt { .. }
            | Self::Certificate(_)
            | Self::CertificateRequest { .. }
            | Self::Report { .. } => false,
        }
    }
}

enum Event {
    Deliver {
        to: u32,
        from: u32,
        message: Message,
    },
    Timer {
        node: u32,
        generation: u64,
    },
    /// A certificate the pacemaker holds until the cut interval since the last cut passed.
    Finality {
        node: u32,
        certificate: Certificate,
    },
    /// The cut of this height is written.
    Installed {
        node: u32,
        height: u64,
    },
    Tick,
    Down {
        node: u32,
    },
    Up {
        node: u32,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Proposal,
    Prevote,
    Precommit,
}

struct Node {
    round: RoundState,
    vote_retry: VoteRetry,
    up: bool,
    receipt: bool,
    availability_votes: BTreeMap<u64, BTreeSet<u32>>,
    receipt_sent: BTreeSet<u32>,
    receipt_asked: BTreeSet<(u32, u64)>,
    early: Vec<(u32, Message)>,
    deferred: Vec<(u32, Message)>,
    finalized: BTreeMap<u64, (Hash384, Certificate)>,
    wants: CertificateWants<u32>,
    kept: KeptCertificates<u32>,
    pacer: SimPacer,
    timer: Option<(Phase, Duration)>,
    generation: u64,
    /// The proposal wait of the open height went on for its grace.
    graced: bool,
    opened: Duration,
    /// When the open height may finalize: a cut interval after the last finalization, or
    /// earlier once a quorum of the other members reports the height installed.
    gate: Duration,
    holdings: HoldingsBook,
    /// The complete certificate of the open height that waits for the gate.
    pending: Option<Certificate>,
}

struct Report {
    finalized_heights: u64,
    messages: BTreeMap<&'static str, (u64, u64)>,
    syncs: u64,
    certificate_requests: u64,
    worst_finality: Duration,
    /// Views left by a validator for a later one, up to the measured heights.
    views: u64,
    /// Heights a validator finalized before its own cut interval ended.
    releases: u64,
    /// When the first validator finalized each height.
    first: BTreeMap<u64, Duration>,
}

impl Report {
    /// Cuts per minute between the first finalizations of the first and the last height.
    fn cuts_per_minute(&self) -> f64 {
        let (Some((low, start)), Some((high, end))) =
            (self.first.first_key_value(), self.first.last_key_value())
        else {
            return 0.0;
        };
        (high - low) as f64 * 60.0 / end.saturating_sub(*start).as_secs_f64()
    }
}

struct Sim {
    flow: Flow,
    faults: Faults,
    committee: ActiveCommittee,
    seeds: Vec<MlDsa65KeygenSeed>,
    priority: ProposerPriorityState,
    limits: RoundLimits,
    nodes: Vec<Node>,
    queue: BinaryHeap<Reverse<(Duration, u64, usize)>>,
    events: BTreeMap<usize, Event>,
    next_event: usize,
    sequence: u64,
    now: Duration,
    base: Instant,
    latency: Vec<Vec<Duration>>,
    rng: u64,
    /// Height reports draw from their own randomness, so the other traffic keeps its timing.
    report_rng: u64,
    ticks: u64,
    /// Whether a quorum's reports end a validator's cut interval early.
    release: bool,
    /// How much longer a proposal wait goes on, once per height, for a validator that holds the
    /// height's availability receipt.
    grace: Duration,
    target: u64,
    report: Report,
}

fn committee(members: u32) -> (ActiveCommittee, Vec<MlDsa65KeygenSeed>) {
    weighted_committee(members, &[], 0)
}

fn weighted_committee(
    members: u32,
    stakes: &[u128],
    outside_stake: u128,
) -> (ActiveCommittee, Vec<MlDsa65KeygenSeed>) {
    let stake = |index: usize| stakes.get(index).copied().unwrap_or(1);
    let total = (0..members as usize).map(stake).sum::<u128>() + outside_stake;
    let seeds = (0..members)
        .map(|index| {
            let mut seed = [0x40; 32];
            seed[..4].copy_from_slice(&index.to_be_bytes());
            MlDsa65KeygenSeed::from_bytes(seed)
        })
        .collect::<Vec<_>>();
    let committee = ActiveCommittee::new(
        CHAIN,
        VERSION,
        total,
        seeds
            .iter()
            .enumerate()
            .map(|(index, seed)| {
                let marker = u8::try_from(index + 1).unwrap();
                ActiveValidator {
                    validator_id: Hash384([marker; 48]),
                    consensus_public_key: seed.public_key().to_bytes(),
                    endpoint: validator_endpoint(marker),
                    weight: stake(index),
                }
            })
            .collect(),
        CommitteeLimits {
            max_active_validators: 64,
            required_coverage_bps: REQUIRED_COVERAGE_BPS,
        },
    )
    .unwrap();
    (committee, seeds)
}

fn randomness(parts: &[&[u8]]) -> [u8; ML_DSA65_SIGNING_RANDOMNESS_BYTES] {
    let digest = sha384_domain_hash(b"TRAI_SIMULATION_RANDOMNESS", parts);
    let mut bytes = [0; ML_DSA65_SIGNING_RANDOMNESS_BYTES];
    bytes.copy_from_slice(&digest.0[..ML_DSA65_SIGNING_RANDOMNESS_BYTES]);
    bytes
}

impl Sim {
    fn new(members: u32, target: u64, flow: Flow, faults: Faults, seed: u64) -> Self {
        remember_verified_signatures(200_000).unwrap();
        let (committee, seeds) = weighted_committee(members, faults.stakes, faults.outside_stake);
        let priority = ProposerPriorityState::for_activated_committee(&committee).unwrap();
        let limits = RoundLimits::new(32, 2).unwrap();
        let mut sim = Self {
            flow,
            faults,
            committee,
            seeds,
            priority,
            limits,
            nodes: Vec::new(),
            queue: BinaryHeap::new(),
            events: BTreeMap::new(),
            next_event: 0,
            sequence: 0,
            now: Duration::ZERO,
            base: Instant::now(),
            latency: Vec::new(),
            rng: seed,
            report_rng: seed ^ 0x9e37_79b9_7f4a_7c15,
            ticks: 0,
            release: true,
            grace: Duration::ZERO,
            target,
            report: Report {
                finalized_heights: 0,
                messages: BTreeMap::new(),
                syncs: 0,
                certificate_requests: 0,
                worst_finality: Duration::ZERO,
                views: 0,
                releases: 0,
                first: BTreeMap::new(),
            },
        };
        // One-way delays between 20 and 150 ms per pair, as between the regions of the world.
        let size = usize::try_from(members).unwrap();
        sim.latency = vec![vec![Duration::ZERO; size]; size];
        for left in 0..size {
            for right in left + 1..size {
                let delay = if faults.lan {
                    Duration::from_millis(1)
                } else {
                    Duration::from_millis(20 + sim.random(131))
                };
                sim.latency[left][right] = delay;
                sim.latency[right][left] = delay;
            }
        }
        let wait = wait_for(CUT_MILLIS);
        for index in 0..members {
            let round = sim.round(index, 1);
            sim.nodes.push(Node {
                round,
                vote_retry: VoteRetry::default(),
                up: true,
                receipt: false,
                availability_votes: BTreeMap::new(),
                receipt_sent: BTreeSet::new(),
                receipt_asked: BTreeSet::new(),
                early: Vec::new(),
                deferred: Vec::new(),
                finalized: BTreeMap::new(),
                wants: CertificateWants::new(0, wait),
                kept: KeptCertificates::new(wait),
                pacer: SimPacer::new(Duration::ZERO, 0),
                timer: None,
                generation: 0,
                graced: false,
                opened: Duration::ZERO,
                gate: Duration::from_millis(u64::from(CUT_MILLIS)),
                holdings: HoldingsBook::default(),
                pending: None,
            });
        }
        if let Some((node, from, until)) = faults.down {
            sim.schedule(from, Event::Down { node });
            sim.schedule(until, Event::Up { node });
        }
        if let Some((first, count, from, until)) = faults.outage {
            for node in first..first + count {
                sim.schedule(from, Event::Down { node });
                sim.schedule(until, Event::Up { node });
            }
        }
        sim.schedule(TICK, Event::Tick);
        for index in 0..members {
            sim.open(index, 1);
        }
        sim
    }

    /// As the pacemaker: a proposal wait goes on for `grace` once per height while the
    /// validator holds the height's availability receipt and no proposal came.
    const fn with_grace(mut self, grace: Duration) -> Self {
        self.grace = grace;
        self
    }

    /// As before the quorum release: every validator waits out its own cut interval.
    fn without_release(mut self) -> Self {
        self.release = false;
        self
    }

    fn random(&mut self, below: u64) -> u64 {
        xorshift(&mut self.rng, below)
    }

    /// Each height starts the proposer rotation one step further.
    fn round(&self, local: u32, height: u64) -> RoundState {
        let mut priority = self.priority.clone();
        for _ in 1..height {
            priority = priority.advance(&self.committee).unwrap().into_next();
        }
        RoundState::new(
            RoundContext::new(CHAIN, VERSION, height),
            self.committee.clone(),
            priority,
            local,
            self.limits,
        )
        .unwrap()
    }

    fn members(&self) -> u32 {
        u32::try_from(self.nodes.len()).unwrap()
    }

    fn proposer(&self, node: u32, view: u64) -> u32 {
        let round = &self.nodes[node as usize].round;
        let id = round.expected_proposer(view).unwrap();
        let index = self
            .committee
            .active()
            .iter()
            .position(|validator| validator.validator_id == id)
            .unwrap();
        u32::try_from(index).unwrap()
    }

    fn schedule(&mut self, at: Duration, event: Event) {
        let key = self.next_event;
        self.next_event += 1;
        self.events.insert(key, event);
        self.sequence += 1;
        self.queue.push(Reverse((at, self.sequence, key)));
    }

    fn quorum(&self) -> u128 {
        self.committee.quorum_weight()
    }

    fn receipt_bytes(&self) -> usize {
        let mut weight = 0;
        let signers = self
            .committee
            .active()
            .iter()
            .take_while(|member| {
                let short = weight < self.quorum();
                weight += member.weight;
                short
            })
            .count();
        AVAILABILITY_PROPOSAL_BYTES + signers * (4 + ML_DSA65_SIGNATURE_BYTES)
    }

    fn bytes(&self, message: &Message) -> usize {
        match message {
            Message::AvailabilityProposal { .. } => AVAILABILITY_PROPOSAL_BYTES,
            Message::AvailabilityVote { .. } => AVAILABILITY_VOTE_BYTES,
            Message::Receipt { .. } => self.receipt_bytes(),
            Message::Proposal(proposal) => {
                proposal.0.encode().len()
                    + self.receipt_bytes()
                    + proposal.1.as_ref().map_or(0, |polc| polc.encode().len())
            }
            Message::Vote(vote) => vote.encode().len(),
            Message::Certificate(certificate) => certificate.encode().len(),
            Message::CertificateRequest { .. } => 9,
            Message::Report { .. } => 64,
        }
    }

    fn send(&mut self, from: u32, to: u32, message: Message) {
        if from == to {
            return;
        }
        if let Message::Vote(vote) = &message
            && self.nodes[from as usize].vote_retry.held(to, vote)
        {
            return;
        }
        if message.height() <= self.target {
            let bytes = u64::try_from(self.bytes(&message)).unwrap();
            let entry = self.report.messages.entry(message.kind()).or_default();
            entry.0 += 1;
            entry.1 += bytes;
        }
        if !self.nodes[from as usize].up || self.random(1_000) < self.faults.loss_per_mille {
            return;
        }
        let jitter = Duration::from_millis(self.random(20));
        let at = self.now
            + self.latency[from as usize][to as usize]
            + jitter
            + self.extra_delay(from, to, &message);
        if let Message::Vote(vote) = &message {
            self.nodes[from as usize].vote_retry.sent(to, vote);
        }
        self.schedule(at, Event::Deliver { to, from, message });
    }

    fn send_report(&mut self, from: u32, to: u32, finalized: u64) {
        let message = Message::Report { finalized };
        if finalized <= self.target {
            let bytes = u64::try_from(self.bytes(&message)).unwrap();
            let entry = self.report.messages.entry(message.kind()).or_default();
            entry.0 += 1;
            entry.1 += bytes;
        }
        let lost = xorshift(&mut self.report_rng, 1_000) < self.faults.loss_per_mille;
        if !self.nodes[from as usize].up || lost {
            return;
        }
        let jitter = Duration::from_millis(xorshift(&mut self.report_rng, 20));
        let at = self.now
            + self.latency[from as usize][to as usize]
            + jitter
            + self.extra_delay(from, to, &message);
        self.schedule(at, Event::Deliver { to, from, message });
    }
}
