use super::super::engine::{CommitteeSeat, CutEngineError};
use super::availability::AvailabilityActor;
use super::{
    FINALITY_VIEW_RETENTION, FinalityActor, FinalityError, FinalityProgress, MAX_FUTURE_VIEW_DELTA,
};
use crate::chain::follow::CutAnnouncement;
use crate::p2p::{
    availability::{
        AvailabilityChannelError, AvailabilityEvent, AvailabilityInbox,
        AvailabilityIngressDisposition, AvailabilityIngressResult, AvailabilityIngressTicket,
    },
    consensus::{
        ConsensusEvent, ConsensusInbox, ConsensusIngressDisposition, ConsensusIngressResult,
        ConsensusIngressTicket,
    },
    host::{HostError, NodeHost},
};
use early::{EarlyMessages, is_next};
pub(crate) use prefix_worker::PrefixWorker;
use std::time::Duration;
use tenrai_traidag::{RoundLimits, RuleSchedule, Vote, VotePhase};
use tokio::{
    sync::broadcast,
    task::JoinHandle,
    time::{Instant, sleep_until},
};

mod growing_wait;
mod steps;
mod worker;
use growing_wait::GrowingWait;
use steps::*;

/// Proposal grace in tenths of a cut interval.
const PROPOSAL_GRACE_TENTHS: u64 = 2;
const DISK_PRESSURE_RETRY_INTERVAL: Duration = Duration::from_secs(1);
const AVAILABILITY_INGRESS_RESULT_RETRY_INTERVAL: Duration = Duration::from_millis(10);
const MISSING_WORK_CHECK_INTERVAL: Duration = Duration::from_millis(100);
const MISSING_WORK_REQUEST_INTERVAL: Duration = Duration::from_secs(1);
const SLOW_STEP: Duration = Duration::from_millis(20);
/// The longest step, an install of a full cut, ends well within this.
const SERVICE_STOP_WAIT: Duration = Duration::from_secs(5);
/// The service checks and installs whole cuts on its thread, as the node thread does at start.
const SERVICE_THREAD_STACK_BYTES: usize = 16 * 1024 * 1024;

/// Local retention limits, and the waits of each height from the rules it follows.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FinalityConfig {
    round_limits: RoundLimits,
    rules: RuleSchedule,
}

/// The waits of one height.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct FinalityWaits {
    pub(super) cut_interval: Duration,
    pub(super) proposal_timeout: Duration,
    pub(super) prevote_timeout: Duration,
    pub(super) precommit_timeout: Duration,
    pub(super) proposal_grace: Duration,
}

impl FinalityConfig {
    pub fn for_rules(rules: RuleSchedule) -> Result<Self, FinalityError> {
        Ok(Self {
            round_limits: RoundLimits::new(FINALITY_VIEW_RETENTION, MAX_FUTURE_VIEW_DELTA)?,
            rules,
        })
    }

    /// A view waits one cut interval for its proposal and half of one for each vote round.
    /// A healthy view ends before any of these waits, so they follow what slow links need and
    /// not the cut rhythm: a wait that ends too early votes nil and costs the whole view.
    pub(super) fn waits(self, height: u64) -> FinalityWaits {
        let rate = self.rules.at(height).operating_work().rate();
        let cut_millis = u64::from(rate.target_cut_interval_millis());
        let vote = Duration::from_millis((cut_millis / 2).max(1));
        FinalityWaits {
            cut_interval: Duration::from_millis(cut_millis),
            proposal_timeout: Duration::from_millis(cut_millis.max(1)),
            prevote_timeout: vote,
            precommit_timeout: vote,
            proposal_grace: Duration::from_millis(cut_millis * PROPOSAL_GRACE_TENTHS / 10),
        }
    }

    pub const fn round_limits(self) -> RoundLimits {
        self.round_limits
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PacemakerPhase {
    Proposal,
    Prevote,
    Precommit,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum LocalActionReadiness {
    Ready,
    Resumed,
    Paused,
}

struct Pacemaker {
    config: FinalityConfig,
    waits: FinalityWaits,
    phase: PacemakerPhase,
    proposal_wait: GrowingWait,
    prevote_wait: Option<GrowingWait>,
    precommit_wait: Option<GrowingWait>,
    view: u64,
    finality_not_before: Instant,
    /// Whether the end of this height's cut interval was acted on.
    interval_served: bool,
    /// The open height the waits belong to, zero before the first one is followed.
    height: u64,
    /// The height whose proposal wait went on for its grace.
    grace_height: Option<u64>,
    /// Whether the running proposal wait is that grace.
    in_grace: bool,
}

impl Pacemaker {
    /// Waits as at `open` until the service follows its first height.
    fn new(config: FinalityConfig, open: u64) -> Self {
        let started = Instant::now();
        let waits = config.waits(open);
        Self {
            config,
            waits,
            phase: PacemakerPhase::Proposal,
            proposal_wait: GrowingWait::for_view(started, waits.proposal_timeout, 0),
            prevote_wait: None,
            precommit_wait: None,
            view: 0,
            finality_not_before: started + waits.cut_interval,
            interval_served: false,
            height: 0,
            grace_height: None,
            in_grace: false,
        }
    }

    /// When the service has to act without a message: at the end of the cut interval, where
    /// a certificate that is already complete installs, and at the end of the current wait.
    fn next_wake(&self) -> Instant {
        let now = Instant::now();
        let phase_wake = self.active_wait().map_or_else(
            || GrowingWait::new(now, Duration::from_secs(60)).next_wake(now),
            |wait| wait.next_wake(now),
        );
        if self.interval_served {
            phase_wake
        } else {
            phase_wake.min(self.finality_not_before)
        }
    }

    fn active_wait(&self) -> Option<GrowingWait> {
        match self.phase {
            PacemakerPhase::Proposal => Some(self.proposal_wait),
            PacemakerPhase::Prevote => self.prevote_wait,
            PacemakerPhase::Precommit => self.precommit_wait,
        }
    }

    /// Each quorum-triggered wait starts once, at its first verified observation in this
    /// view. Local signatures, duplicates and a phase transition cannot backdate or reset it.
    fn observe(&mut self, actor: &FinalityActor) -> Result<(), FinalityError> {
        let (height, view) = actor.position();
        self.follow_height(height);
        if self.view != view {
            self.enter_view(view);
        }
        if !actor.is_active() || actor.in_handoff() {
            return Ok(());
        }
        let round = actor.round();
        let now = Instant::now();
        if self.prevote_wait.is_none() && round.has_quorum_any(VotePhase::Prevote)? {
            self.prevote_wait = Some(GrowingWait::for_view(now, self.waits.prevote_timeout, view));
        }
        if self.precommit_wait.is_none() && round.has_quorum_any(VotePhase::Precommit)? {
            self.precommit_wait = Some(GrowingWait::for_view(
                now,
                self.waits.precommit_timeout,
                view,
            ));
        }
        self.phase = if round.has_local_vote(VotePhase::Precommit) {
            PacemakerPhase::Precommit
        } else if round.has_local_vote(VotePhase::Prevote) {
            PacemakerPhase::Prevote
        } else {
            PacemakerPhase::Proposal
        };
        Ok(())
    }

    /// True once per height, as soon as the cut interval has passed.
    fn interval_ended(&mut self) -> bool {
        if self.interval_served || !self.allows_finality() {
            return false;
        }
        self.interval_served = true;
        true
    }

    fn timed_out(&self) -> bool {
        self.active_wait()
            .is_some_and(|wait| wait.is_due(Instant::now()))
    }

    /// Ends the proposal wait now; the timeout path then runs as it would have later.
    fn end_proposal_wait(&mut self) -> bool {
        let now = Instant::now();
        if !matches!(self.phase, PacemakerPhase::Proposal) || self.proposal_wait.is_due(now) {
            return false;
        }
        self.proposal_wait.end_early(now);
        true
    }

    /// Whether a proposal wait runs and the open height's grace is still to give.
    fn grace_left(&self) -> bool {
        matches!(self.phase, PacemakerPhase::Proposal)
            && !self.waits.proposal_grace.is_zero()
            && self.grace_height != Some(self.height)
    }

    /// Extend the proposal timer once per height, across view changes.
    fn extend_proposal_wait(&mut self) -> Option<Duration> {
        if !self.grace_left() {
            return None;
        }
        let grace = self.waits.proposal_grace;
        self.grace_height = Some(self.height);
        self.in_grace = true;
        self.proposal_wait = GrowingWait::new(Instant::now(), grace);
        Some(grace)
    }

    /// Whether the proposal wait that ended was the grace; true once for it.
    fn grace_ran_out(&mut self) -> bool {
        matches!(self.phase, PacemakerPhase::Proposal) && std::mem::take(&mut self.in_grace)
    }

    fn reset(&mut self) {
        let started = Instant::now();
        self.phase = PacemakerPhase::Proposal;
        self.view = 0;
        self.in_grace = false;
        self.proposal_wait = GrowingWait::for_view(started, self.waits.proposal_timeout, 0);
        self.prevote_wait = None;
        self.precommit_wait = None;
        self.finality_not_before = started + self.waits.cut_interval;
        self.interval_served = false;
    }

    /// Takes the waits of the rules a new open height follows.
    fn open(&mut self, height: u64) {
        if self.config.rules.id_at(height) != self.config.rules.id_at(self.height) {
            self.waits = self.config.waits(height);
        }
        self.height = height;
    }

    /// Release the local pacing interval after a quorum installs this height.
    /// Return the time left in the interval.
    fn release(&mut self, now: Instant) -> Option<Duration> {
        let early = self
            .finality_not_before
            .checked_duration_since(now)
            .filter(|early| !early.is_zero())?;
        self.finality_not_before = now;
        Some(early)
    }

    /// Starts the next height after a local finalization. Its interval counts from when this
    /// one could finalize, so the time the install takes does not lengthen every cut.
    fn finalized(&mut self, finalizing_since: Instant, height: u64) {
        let since = finalizing_since.max(self.finality_not_before);
        self.open(height);
        self.reset();
        self.finality_not_before = since + self.waits.cut_interval;
    }

    /// Starts the waits over when the open height changed, also when the sync installed the
    /// cut a peer announced first. A wait left over from the last height would otherwise end
    /// at once and cast a nil vote at the new one.
    fn follow_height(&mut self, height: u64) -> bool {
        if self.height == height {
            return false;
        }
        self.open(height);
        self.reset();
        true
    }

    fn allows_finality(&self) -> bool {
        self.allows_finality_at(Instant::now())
    }

    fn allows_finality_at(&self, now: Instant) -> bool {
        now >= self.finality_not_before
    }

    fn elapsed(&mut self, actor: &mut FinalityActor) -> Result<FinalityProgress, FinalityError> {
        self.observe(actor)?;
        // An old phase's native wake cannot consume a newly observed quorum's full wait.
        if !self.timed_out() {
            return Ok(FinalityProgress::Pending);
        }
        let phase = self.phase;
        let (height, view) = actor.position();
        tracing::debug!(
            ?phase,
            height,
            view,
            "finality quorum-triggered phase timed out"
        );
        let result = match phase {
            PacemakerPhase::Proposal => {
                actor.on_proposal_timeout_with_finality(self.allows_finality())
            }
            PacemakerPhase::Prevote => {
                actor.on_prevote_timeout_with_finality(self.allows_finality())
            }
            PacemakerPhase::Precommit => {
                actor.on_precommit_timeout_with_finality(self.allows_finality())
            }
        };
        let progress = match result {
            Ok(progress) => progress,
            Err(error) if error.is_recoverable_round_fault() => {
                self.rearm_current_phase();
                return Ok(FinalityProgress::Pending);
            }
            Err(error) => return Err(error),
        };
        if matches!(progress, FinalityProgress::Finalized(_)) {
            return Ok(progress);
        }
        let before = (self.height, self.view, self.phase);
        self.observe(actor)?;
        // A certified proposal may still need data or local storage recovery.
        // Schedule retries on a fresh timer to avoid spinning.
        if before == (self.height, self.view, self.phase) && self.timed_out() {
            self.rearm_current_phase();
        }
        Ok(progress)
    }

    fn rearm_current_phase(&mut self) {
        let now = Instant::now();
        match self.phase {
            PacemakerPhase::Proposal => {
                self.proposal_wait =
                    GrowingWait::for_view(now, self.waits.proposal_timeout, self.view);
                self.in_grace = false;
            }
            PacemakerPhase::Prevote => {
                if self.prevote_wait.is_some() {
                    self.prevote_wait = Some(GrowingWait::for_view(
                        now,
                        self.waits.prevote_timeout,
                        self.view,
                    ));
                }
            }
            PacemakerPhase::Precommit => {
                if self.precommit_wait.is_some() {
                    self.precommit_wait = Some(GrowingWait::for_view(
                        now,
                        self.waits.precommit_timeout,
                        self.view,
                    ));
                }
            }
        }
    }

    /// Starts over in a supported view. Logical waits grow linearly without a latency cap;
    /// the runtime only receives short, checked timer slices from GrowingWait.
    fn enter_view(&mut self, view: u64) {
        self.view = view;
        self.phase = PacemakerPhase::Proposal;
        self.in_grace = false;
        self.proposal_wait =
            GrowingWait::for_view(Instant::now(), self.waits.proposal_timeout, view);
        self.prevote_wait = None;
        self.precommit_wait = None;
    }
}

/// Finality state with its inbox bound; attach it before starting the validator overlay.
pub struct AttachedFinalityService {
    node: NodeHost,
    inbox: ConsensusInbox,
    availability_inbox: AvailabilityInbox,
    pending_availability_result: Option<AvailabilityIngressResult>,
    missing_work_requested: Option<Instant>,
    /// The height and view whose wait ended because its proposer abstained.
    abstained_wait_ended: Option<(u64, u64)>,
    /// Whether the round was driven since availability was certified for the open height.
    receipt_driven: bool,
    early: EarlyMessages,
    recovery_loaded: bool,
    actor: FinalityActor,
    availability: AvailabilityActor,
    config: FinalityConfig,
    prefixes: Option<PrefixWorker>,
    prefix_height: u64,
}

/// Builds the finality actor and binds its inbox; the returned service is not running yet.
pub fn attach_finality_service(
    node: NodeHost,
    seat: CommitteeSeat,
    config: FinalityConfig,
) -> Result<AttachedFinalityService, FinalityError> {
    node.chain_store()?
        .require_validator_signer_continuity(seat.seed.public_key().as_bytes())
        .map_err(CutEngineError::from)?;
    let engine = node.shared_engine();
    engine
        .write()
        .map_err(|_| FinalityError::LockPoisoned)?
        .settle_work_before_proposals();
    node.set_snapshot_bridge_signer(tenrai_auth::MlDsa65KeygenSeed::from_bytes(
        *seat.seed.as_bytes(),
    ));
    let mut actor = FinalityActor::new(engine, seat, config)?;
    actor.attach_private_holders(node.holdings());
    actor.early_proposal_host = Some(node.clone());
    let inbox = node
        .take_consensus_inbox()
        .ok_or(FinalityError::InboxUnavailable)?;
    let availability_inbox = node
        .take_availability_inbox()
        .ok_or(FinalityError::AvailabilityInboxUnavailable)?;
    let availability = AvailabilityActor::with_holdings(node.holdings());
    Ok(AttachedFinalityService {
        node,
        inbox,
        availability_inbox,
        pending_availability_result: None,
        missing_work_requested: None,
        abstained_wait_ended: None,
        receipt_driven: false,
        early: EarlyMessages::default(),
        recovery_loaded: false,
        actor,
        availability,
        config,
        prefixes: None,
        prefix_height: 0,
    })
}

/// Starts the validator finality service; an unexpected exit of its task is fatal for the node.
pub fn spawn_finality_service(
    node: NodeHost,
    seat: CommitteeSeat,
    config: FinalityConfig,
) -> Result<JoinHandle<Result<(), FinalityError>>, FinalityError> {
    attach_finality_service(node, seat, config)?.spawn()
}

#[cfg(test)]
impl AttachedFinalityService {
    /// Feeds the real synchronous worker from cross-layer relay regressions.
    pub(crate) fn availability_ingress_for_test(
        &mut self,
        event: AvailabilityEvent,
    ) -> Result<(), FinalityError> {
        self.handle_availability_inbound(event)
    }

    /// A real nil quorum closes the fixture's current view; no mock validation or direct
    /// phase mutation is used before its held frames are replayed.
    pub(crate) fn replay_early_availability_after_nil_quorum_for_test(
        &mut self,
    ) -> Result<(), FinalityError> {
        self.actor.on_proposal_timeout_with_finality(false)?;
        let mut clock = Pacemaker::new(self.config, self.actor.position().0);
        self.follow_views(&mut clock)?;
        self.admit_early(&mut clock, &mut false)
    }
}

#[path = "service_early.rs"]
mod early;

#[path = "prefix_worker.rs"]
mod prefix_worker;

#[cfg(test)]
#[path = "service_tests.rs"]
mod tests;

#[cfg(test)]
pub(super) fn simulation_view_wait(base: Duration, view: u64) -> Duration {
    GrowingWait::for_view(Instant::now(), base, view).duration()
}

#[cfg(test)]
#[path = "service/quorum_wait_tests.rs"]
mod quorum_wait_tests;

#[cfg(test)]
#[path = "service/stale_wake_tests.rs"]
mod stale_wake_tests;

#[cfg(test)]
#[path = "service/ingress_retention_tests.rs"]
mod ingress_retention_tests;
