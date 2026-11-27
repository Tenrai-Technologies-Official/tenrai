#[cfg(test)]
use super::SyncFault;
use super::{
    BufferedWork, CutRequest, MAX_PENDING_CUTS, PeerSession, PendingWork,
    SYNC_VALIDATIONS_PER_SESSION, SyncResult, WORK_REQUEST_WINDOW, invalid_data,
};
use crate::chain::follow::{CutAnnouncement, RawWorkPayload};
use crate::p2p::host::SyncWorkTimes;
#[cfg(test)]
use crate::p2p::host::{NodeHost, is_peer_misconduct};
use crate::p2p::wire::{MAX_CUTS, MAX_WORK_IDS, PeerMessage};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    io,
    time::{Duration, Instant},
};
use tenrai_primitives::Hash384;
use tenrai_traidag::FinalizedHead;
use tenrai_traidag::tsp2::cut_items::Tsp2CutItems;

mod tickets;
use tickets::*;

/// Identifies one worker-owned attempt to prepare and replay a certified cut.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) struct CutPlanTicket {
    pub(crate) owner: u64,
    pub(crate) session_generation: u64,
    pub(crate) sync_epoch: u64,
    pub(crate) cut_id: Hash384,
    pub(crate) cut_height: u64,
}

/// One leading cut waiting for bounded worker-side certificate verification.
#[derive(Clone)]
pub(crate) struct PendingCutPlan {
    pub(crate) ticket: CutPlanTicket,
    pub(crate) cut: CutAnnouncement,
    /// The private items of the cuts queued after it, with their heights.
    pub(crate) ahead: Vec<(Tsp2CutItems, u64)>,
}

/// The worker-side result for one leading certified cut.
pub(crate) enum CutPlanOutcome {
    Missing(Vec<Hash384>),
    Historical,
}

/// A locally staged cut and the exact work it still needs.
#[derive(Clone)]
pub(crate) struct PlannedCut {
    ticket: CutPlanTicket,
    cut: CutAnnouncement,
    historical: bool,
    remaining: BTreeSet<Hash384>,
    clock: CutClock,
}

impl PlannedCut {
    fn is_ready(&self) -> bool {
        self.remaining.is_empty()
    }
}

/// Bodies of the pending cut after the leading one, fetched while the leading cut is checked
/// and applied, so its plan finds them instead of asking again. They are matched by block ID
/// only and checked like every other body once that cut's certificate verified. Its tickets
/// carry owner 0, which no sync worker gets.
pub(crate) struct Prefetch {
    cut_id: Hash384,
    cut_height: u64,
    queued: VecDeque<Hash384>,
    in_flight: BTreeSet<Hash384>,
    received: BTreeMap<Hash384, RawWorkPayload>,
}

/// Where one certified sync cut spent its time, logged once it is applied.
#[derive(Clone)]
struct CutClock {
    planned: Instant,
    plan: Duration,
    bodies: usize,
    prefetched: usize,
    requests: u32,
    refusals: u32,
    checking: Duration,
    steps: SyncWorkTimes,
    received: Option<Instant>,
    staged: Option<Instant>,
    applying: Option<Instant>,
}

impl CutClock {
    fn new(bodies: usize) -> Self {
        let planned = Instant::now();
        Self {
            planned,
            plan: Duration::ZERO,
            bodies,
            prefetched: 0,
            requests: 0,
            refusals: 0,
            checking: Duration::ZERO,
            steps: SyncWorkTimes::default(),
            received: None,
            staged: (bodies == 0).then_some(planned),
            applying: None,
        }
    }

    /// Times after the plan are counted from its end.
    fn log(&self, height: u64, apply: Duration) {
        let since = |at: Option<Instant>| {
            at.map_or(0, |at| {
                at.saturating_duration_since(self.planned).as_millis()
            })
        };
        tracing::debug!(
            height,
            bodies = self.bodies,
            prefetched = self.prefetched,
            requests = self.requests,
            refusals = self.refusals,
            plan = self.plan.as_millis(),
            fetched = since(self.received),
            staged = since(self.staged),
            checking = self.checking.as_millis(),
            pow = self.steps.pow.as_millis(),
            prepare_wait = self.steps.prepare_wait.as_millis(),
            prepare = self.steps.prepare.as_millis(),
            authorize = self.steps.authorize.as_millis(),
            commit_wait = self.steps.commit_wait.as_millis(),
            commit = self.steps.commit.as_millis(),
            applying = since(self.applying),
            apply = apply.as_millis(),
            "sync cut applied"
        );
    }
}

/// Identifies one work request against the cut that needs it.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) struct WorkTicket {
    pub(crate) owner: u64,
    pub(crate) session_generation: u64,
    pub(crate) sync_epoch: u64,
    pub(crate) cut_id: Hash384,
    pub(crate) cut_height: u64,
    pub(crate) expected_id: Hash384,
}

impl WorkTicket {
    fn for_plan(plan: CutPlanTicket, expected_id: Hash384) -> Self {
        Self {
            owner: plan.owner,
            session_generation: plan.session_generation,
            sync_epoch: plan.sync_epoch,
            cut_id: plan.cut_id,
            cut_height: plan.cut_height,
            expected_id,
        }
    }

    fn belongs_to(self, plan: CutPlanTicket) -> bool {
        self.owner == plan.owner
            && self.session_generation == plan.session_generation
            && self.sync_epoch == plan.sync_epoch
            && self.cut_id == plan.cut_id
            && self.cut_height == plan.cut_height
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct WorkSyncRequest {
    pub(crate) tickets: Vec<WorkTicket>,
}

impl WorkSyncRequest {
    /// Built only by `send_work_sync_request`; the response is matched to it.
    pub(crate) fn message(&self) -> PeerMessage {
        PeerMessage::GetWork {
            ids: self
                .tickets
                .iter()
                .map(|ticket| ticket.expected_id)
                .collect(),
        }
    }
}

/// What an exactly tracked work response did for the leading cut.
pub(crate) enum WorkResponse {
    Accepted,
    Stale,
}

/// Outcome of a cut-range response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CutRangeAcceptance {
    Accepted,
    Empty,
    EmptyAhead,
}

/// The leading cut is ready, waiting on local work, or historical.
pub(crate) enum ReadyCut {
    Waiting,
    Stale(CutAnnouncement),
    Ready(CutAnnouncement),
}

impl PeerSession {
    /// Validates a range without touching the local engine.
    pub(crate) fn accept_cut_range(
        &mut self,
        cuts: Vec<CutAnnouncement>,
    ) -> SyncResult<CutRangeAcceptance> {
        let request = self
            .cut_request
            .take()
            .ok_or_else(|| invalid_data("unsolicited cut range"))?;
        self.clear_range_retry();
        if cuts.len() > usize::from(MAX_CUTS) {
            return Err(invalid_data("cut range exceeds the requested bound").into());
        }
        if cuts.is_empty() {
            return Ok(CutRangeAcceptance::Empty);
        }
        require_contiguous(&request, &cuts)?;
        if self.pending.len().saturating_add(cuts.len()) > MAX_PENDING_CUTS {
            return Err(invalid_data("too many cuts are waiting for their work").into());
        }
        self.pending.extend(cuts);
        self.clear_cut_range_unavailable();
        Ok(CutRangeAcceptance::Accepted)
    }

    /// Settles an empty range after the runner captured one local finalized head.
    pub(crate) fn settle_empty_cut_range(
        &mut self,
        head: FinalizedHead,
    ) -> SyncResult<CutRangeAcceptance> {
        let remote_height = self
            .remote_height()
            .ok_or_else(|| invalid_data("peer has not completed the status handshake"))?;
        if remote_height > head.height() {
            self.mark_cut_range_unavailable();
            return Ok(CutRangeAcceptance::EmptyAhead);
        }
        self.mark_synced(head.height());
        Ok(CutRangeAcceptance::Accepted)
    }

    /// Starts worker-side planning for the next certified cut.
    pub(crate) fn take_pending_cut_plan(&mut self, owner: u64) -> Option<PendingCutPlan> {
        if self.planning_cut.is_some()
            || self.planned_cut.is_some()
            || self.applying_cut.is_some()
            || self.has_pending_work()
        {
            return None;
        }
        let cut = self.pending.front()?.clone();
        let ticket = CutPlanTicket {
            owner,
            session_generation: self.generation,
            sync_epoch: self.sync_epoch,
            cut_id: cut.candidate.id(),
            cut_height: cut.candidate.commitment().height(),
        };
        self.planning_cut = Some(ticket);
        let ahead = self
            .pending
            .iter()
            .skip(1)
            .filter(|queued| !queued.private.is_empty())
            .map(|queued| {
                (
                    queued.private.clone(),
                    queued.candidate.commitment().height(),
                )
            })
            .collect();
        Some(PendingCutPlan { ticket, cut, ahead })
    }

    /// Installs a worker result only while it still belongs to the leading cut.
    pub(crate) fn finish_cut_plan(
        &mut self,
        ticket: CutPlanTicket,
        outcome: CutPlanOutcome,
    ) -> io::Result<bool> {
        if self.planning_cut != Some(ticket) || !self.ticket_matches_leading(ticket) {
            return Ok(false);
        }
        self.planning_cut = None;
        let cut = self
            .pending
            .front()
            .cloned()
            .expect("leading cut was checked before completing its plan");
        let (historical, missing) = match outcome {
            CutPlanOutcome::Historical => (true, Vec::new()),
            CutPlanOutcome::Missing(missing) => (false, missing),
        };
        if missing.len() > self.max_certified_work {
            return Err(invalid_data("cut names more work than the profile allows"));
        }
        let allowed = announced_work_ids(&cut);
        let missing_count = missing.len();
        let remaining = missing.into_iter().collect::<BTreeSet<_>>();
        if remaining.len() != missing_count
            || remaining.len() > self.max_certified_work
            || !remaining.is_subset(&allowed)
        {
            return Err(invalid_data(
                "cut planner returned work outside the certified cut",
            ));
        }
        let (mut prefetched, asked) = self.take_prefetch_for(ticket);
        let mut clock = CutClock::new(remaining.len());
        for expected_id in &remaining {
            let work = WorkTicket::for_plan(ticket, *expected_id);
            match prefetched.remove(expected_id) {
                Some(raw) => {
                    self.buffered.push_back(BufferedWork { ticket: work, raw });
                    clock.prefetched += 1;
                    clock.received = Some(clock.planned);
                }
                // Use the prefetched response if its request is still in flight.
                None if asked.contains(expected_id) => self.in_flight.push_back(work),
                None => self.queued_requests.push_back(work),
            }
        }
        self.planned_cut = Some(PlannedCut {
            ticket,
            cut,
            historical,
            clock,
            remaining,
        });
        Ok(true)
    }

    /// The next cut's work while the leading cut asks for nothing more, one cut ahead at most.
    pub(crate) fn prefetch_candidate(&self) -> Option<(Hash384, u64, Vec<Hash384>)> {
        if self.prefetch.is_some() || self.planned_cut.is_none() || !self.queued_requests.is_empty()
        {
            return None;
        }
        let next = self.pending.get(1)?;
        let ids = announced_work_ids(next)
            .into_iter()
            .take(self.max_certified_work)
            .collect();
        Some((
            next.candidate.id(),
            next.candidate.commitment().height(),
            ids,
        ))
    }

    /// Starts fetching the bodies of the next cut this node does not hold yet.
    pub(crate) fn start_prefetch(
        &mut self,
        cut_id: Hash384,
        cut_height: u64,
        missing: Vec<Hash384>,
    ) {
        let next = self.pending.get(1).is_some_and(|next| {
            next.candidate.id() == cut_id && next.candidate.commitment().height() == cut_height
        });
        if self.prefetch.is_some() || !next {
            return;
        }
        self.prefetch = Some(Prefetch {
            cut_id,
            cut_height,
            queued: missing.into_iter().take(self.max_certified_work).collect(),
            in_flight: BTreeSet::new(),
            received: BTreeMap::new(),
        });
    }

    /// Queues bodies of the cut after the leading one as `start_prefetch` does, without the
    /// pending range it checks them against.
    #[cfg(test)]
    pub(crate) fn queue_prefetch(
        &mut self,
        cut_id: Hash384,
        cut_height: u64,
        missing: Vec<Hash384>,
    ) {
        self.prefetch = Some(Prefetch {
            cut_id,
            cut_height,
            queued: missing.into(),
            in_flight: BTreeSet::new(),
            received: BTreeMap::new(),
        });
    }

    /// The bodies fetched ahead for the cut `ticket` plans and those still on their way.
    fn take_prefetch_for(
        &mut self,
        ticket: CutPlanTicket,
    ) -> (BTreeMap<Hash384, RawWorkPayload>, BTreeSet<Hash384>) {
        match self.prefetch.take() {
            Some(prefetch)
                if prefetch.cut_id == ticket.cut_id && prefetch.cut_height == ticket.cut_height =>
            {
                (prefetch.received, prefetch.in_flight)
            }
            _ => Default::default(),
        }
    }

    /// A body asked for ahead carries owner 0; once its cut is planned, it is that plan's body.
    fn planned_ticket(&self, ticket: WorkTicket) -> WorkTicket {
        let Some(plan) = self.planned_cut.as_ref().filter(|_| ticket.owner == 0) else {
            return ticket;
        };
        let planned = WorkTicket {
            owner: plan.ticket.owner,
            ..ticket
        };
        if planned.belongs_to(plan.ticket) {
            planned
        } else {
            ticket
        }
    }

    fn prefetches(&self, ticket: WorkTicket) -> bool {
        ticket.session_generation == self.generation
            && ticket.sync_epoch == self.sync_epoch
            && self.prefetch.as_ref().is_some_and(|prefetch| {
                prefetch.cut_id == ticket.cut_id
                    && prefetch.cut_height == ticket.cut_height
                    && prefetch.in_flight.contains(&ticket.expected_id)
            })
    }

    fn take_prefetch_request(
        &mut self,
        bodies: usize,
        holds: &mut impl FnMut(&WorkTicket) -> bool,
    ) -> Option<WorkSyncRequest> {
        let (session_generation, sync_epoch) = (self.generation, self.sync_epoch);
        let prefetch = self.prefetch.as_mut()?;
        let mut tickets = Vec::new();
        let mut index = 0;
        while tickets.len() < bodies && index < prefetch.queued.len() {
            let ticket = WorkTicket {
                owner: 0,
                session_generation,
                sync_epoch,
                cut_id: prefetch.cut_id,
                cut_height: prefetch.cut_height,
                expected_id: prefetch.queued[index],
            };
            if !holds(&ticket) {
                index += 1;
                continue;
            }
            let expected_id = prefetch
                .queued
                .remove(index)
                .expect("the index is in the queue");
            prefetch.in_flight.insert(expected_id);
            tickets.push(ticket);
        }
        (!tickets.is_empty()).then_some(WorkSyncRequest { tickets })
    }

    /// Notes how long the worker took to plan the leading cut.
    pub(crate) fn note_cut_plan(&mut self, ticket: CutPlanTicket, took: Duration) {
        if let Some(plan) = self
            .planned_cut
            .as_mut()
            .filter(|plan| plan.ticket == ticket)
        {
            plan.clock.plan = took;
        }
    }

    /// Counts a busy answer to a body request of the planned cut.
    pub(crate) fn note_body_refusal(&mut self) {
        if let Some(plan) = self.planned_cut.as_mut() {
            plan.clock.refusals = plan.clock.refusals.saturating_add(1);
        }
    }

    /// Returns the leading cut only after its owner has staged every requested body.
    pub(crate) fn take_ready_cut(&mut self) -> ReadyCut {
        if self.applying_cut.is_some() || self.has_pending_work() {
            return ReadyCut::Waiting;
        }
        let Some(plan) = self.planned_cut.as_mut() else {
            return ReadyCut::Waiting;
        };
        if !plan.is_ready() {
            return ReadyCut::Waiting;
        }
        plan.clock.applying = Some(Instant::now());
        let cut = plan.cut.clone();
        let historical = plan.historical;
        let ticket = plan.ticket;
        self.applying_cut = Some(ticket);
        if historical {
            ReadyCut::Stale(cut)
        } else {
            ReadyCut::Ready(cut)
        }
    }
}
