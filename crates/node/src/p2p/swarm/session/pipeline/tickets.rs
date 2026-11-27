use super::*;

impl PeerSession {
    pub(crate) fn applying_ticket(&self) -> Option<CutPlanTicket> {
        self.applying_cut
    }

    /// Rejects a body that is not tied to the active staged cut or to the prefetch after it.
    pub(crate) fn accept_work_for(
        &mut self,
        ticket: WorkTicket,
        raw: RawWorkPayload,
    ) -> io::Result<WorkResponse> {
        if self.prefetches(ticket) {
            if raw.header.block_id() != ticket.expected_id {
                return Err(invalid_data("work body does not match the requested block"));
            }
            let prefetch = self
                .prefetch
                .as_mut()
                .expect("the prefetch was checked above");
            prefetch.in_flight.remove(&ticket.expected_id);
            prefetch.received.insert(ticket.expected_id, raw);
            return Ok(WorkResponse::Accepted);
        }
        let ticket = self.planned_ticket(ticket);
        if ticket.session_generation != self.generation
            || ticket.sync_epoch != self.sync_epoch
            || !self.ticket_matches_leading(ticket.into())
            || self
                .planned_cut
                .as_ref()
                .is_none_or(|plan| !ticket.belongs_to(plan.ticket))
            || !self.in_flight.contains(&ticket)
        {
            return Ok(WorkResponse::Stale);
        }
        if raw.header.block_id() != ticket.expected_id {
            return Err(invalid_data("work body does not match the requested block"));
        }
        let position = self
            .in_flight
            .iter()
            .position(|known| *known == ticket)
            .expect("active ticket was checked above");
        self.in_flight.remove(position);
        self.buffered.push_back(BufferedWork { ticket, raw });
        if let Some(plan) = self.planned_cut.as_mut() {
            plan.clock.received = Some(Instant::now());
        }
        Ok(WorkResponse::Accepted)
    }

    /// Hands the next buffered body to a validating worker.
    pub(crate) fn take_ready_work_validation(&mut self) -> io::Result<Option<PendingWork>> {
        if self.validating_work.len() >= SYNC_VALIDATIONS_PER_SESSION
            || self.pending_validation.is_some()
        {
            return Ok(None);
        }
        let Some(buffered) = self.buffered.pop_front() else {
            return Ok(None);
        };
        self.validating_work.push(buffered.ticket);
        Ok(Some(PendingWork {
            sync_epoch: buffered.ticket.sync_epoch,
            ticket: buffered.ticket,
            raw: buffered.raw,
        }))
    }

    pub(crate) fn defer_work_validation(&mut self, work: PendingWork) -> io::Result<()> {
        if work.sync_epoch != self.sync_epoch || work.ticket.session_generation != self.generation {
            return Err(invalid_data("sync body no longer matches the active epoch"));
        }
        if !self.validating_work.contains(&work.ticket) {
            return Err(invalid_data(
                "sync body no longer owns the active validation slot",
            ));
        }
        if self.pending_validation.is_some() {
            return Err(invalid_data("sync body validation is already queued"));
        }
        self.pending_validation = Some(work);
        Ok(())
    }

    pub(crate) fn take_deferred_work_validation(&mut self) -> Option<PendingWork> {
        self.pending_validation.take()
    }

    /// Advances after a body finished validating and reached the owner-bound stage.
    pub(crate) fn work_applied(
        &mut self,
        ticket: WorkTicket,
        took: Duration,
        times: SyncWorkTimes,
    ) -> io::Result<()> {
        if !self.owns_work_validation(ticket) {
            return Ok(());
        }
        self.validating_work
            .retain(|validating| *validating != ticket);
        let Some(plan) = self.planned_cut.as_mut() else {
            return Err(invalid_data("sync body completed without a staged cut"));
        };
        if !ticket.belongs_to(plan.ticket) || !plan.remaining.remove(&ticket.expected_id) {
            return Err(invalid_data("sync body did not belong to the staged cut"));
        }
        plan.clock.checking = plan.clock.checking.saturating_add(took);
        plan.clock.steps.add(times);
        if plan.is_ready() {
            plan.clock.staged = Some(Instant::now());
        }
        Ok(())
    }

    /// True only while this exact worker still owns one of the body slots.
    pub(crate) fn owns_work_validation(&self, ticket: WorkTicket) -> bool {
        self.validating_work.contains(&ticket)
            && ticket.session_generation == self.generation
            && ticket.sync_epoch == self.sync_epoch
            && self.ticket_matches_leading(ticket.into())
            && self
                .planned_cut
                .as_ref()
                .is_some_and(|plan| ticket.belongs_to(plan.ticket))
    }

    /// Advances only after the matching worker completed the replay.
    pub(crate) fn finish_applied_cut(
        &mut self,
        ticket: CutPlanTicket,
        took: Duration,
    ) -> io::Result<()> {
        if self.applying_cut != Some(ticket)
            || self
                .planned_cut
                .as_ref()
                .is_none_or(|plan| plan.ticket != ticket)
            || !self.ticket_matches_leading(ticket)
        {
            return Ok(());
        }
        let applied = self
            .pending
            .pop_front()
            .expect("matching planned cut keeps the leading queue entry");
        let height = applied.candidate.commitment().height();
        if let Some(plan) = self.planned_cut.as_ref() {
            plan.clock.log(height, took);
        }
        self.mark_synced(height);
        self.clear_cut_state();
        Ok(())
    }

    /// Keeps an owner-bound stage from becoming stuck after a failed replay.
    pub(crate) fn abort_cut_apply(&mut self, ticket: CutPlanTicket) -> bool {
        if self.applying_cut == Some(ticket) {
            self.applying_cut = None;
            return true;
        }
        false
    }

    /// Returns stages that must be discarded by the worker lane.
    pub(crate) fn take_retired_stage(&mut self) -> Option<CutPlanTicket> {
        self.retired_stages.pop_front()
    }

    /// Tickets leave the queue only here, so none is consumed unsent. The leading cut goes first.
    #[cfg(test)]
    pub(crate) fn take_work_requests(&mut self, slots: usize) -> Vec<WorkSyncRequest> {
        self.take_work_requests_sized(slots, Self::bodies_per_request(), |_| true)
    }

    /// As `take_work_requests`, with at most `bodies` per request and only the bodies of cuts
    /// `holds` accepts, so that several peers can share the bodies of one cut and a peer that
    /// lacks the cut fetched ahead still serves the leading one. The rest stay queued in order.
    pub(crate) fn take_work_requests_sized(
        &mut self,
        slots: usize,
        bodies: usize,
        holds: impl Fn(u64) -> bool,
    ) -> Vec<WorkSyncRequest> {
        self.take_work_requests_matching(slots, bodies, |ticket| holds(ticket.cut_height))
    }

    /// Selects exact pending tickets without changing their owner, cut or generation binding.
    pub(crate) fn take_work_requests_matching(
        &mut self,
        slots: usize,
        bodies: usize,
        mut holds: impl FnMut(&WorkTicket) -> bool,
    ) -> Vec<WorkSyncRequest> {
        let bodies = bodies.clamp(1, Self::bodies_per_request());
        let mut requests = Vec::new();
        while requests.len() < slots.min(WORK_REQUEST_WINDOW) {
            match self
                .take_next_work_request_sized(bodies, &mut holds)
                .or_else(|| self.take_prefetch_request(bodies, &mut holds))
            {
                Some(request) => requests.push(request),
                None => break,
            }
        }
        requests
    }

    /// As `take_work_requests`, with no more than `bodies` bodies in all of them.
    pub(crate) fn take_work_requests_within(
        &mut self,
        slots: usize,
        bodies: usize,
    ) -> Vec<WorkSyncRequest> {
        let mut requests = Vec::new();
        let mut left = bodies;
        while left > 0 && requests.len() < slots.min(WORK_REQUEST_WINDOW) {
            let Some(request) = self.take_work_requests_sized(1, left, |_| true).pop() else {
                break;
            };
            left = left.saturating_sub(request.tickets.len());
            requests.push(request);
        }
        requests
    }

    /// Whether the body `ticket` names is asked for and not here yet.
    pub(crate) fn awaits_body(&self, ticket: WorkTicket) -> bool {
        self.in_flight.contains(&self.planned_ticket(ticket))
    }

    /// Searches only the bounded leading-cut and prefetch queues; it never consumes a ticket.
    pub(crate) fn has_queued_work_matching(
        &self,
        mut holds: impl FnMut(&WorkTicket) -> bool,
    ) -> bool {
        if self.queued_requests.iter().any(&mut holds) {
            return true;
        }
        self.prefetch.as_ref().is_some_and(|prefetch| {
            prefetch.queued.iter().any(|id| {
                holds(&WorkTicket {
                    owner: 0,
                    session_generation: self.generation,
                    sync_epoch: self.sync_epoch,
                    cut_id: prefetch.cut_id,
                    cut_height: prefetch.cut_height,
                    expected_id: *id,
                })
            })
        })
    }

    /// The bodies of the leading cut and of the one after it that wait to be requested.
    pub(crate) fn queued_work(&self) -> usize {
        self.queued_requests.len()
            + self
                .prefetch
                .as_ref()
                .map_or(0, |prefetch| prefetch.queued.len())
    }

    /// The lowest and the highest cut with bodies waiting to be requested.
    pub(crate) fn queued_heights(&self) -> Option<(u64, u64)> {
        let prefetch = self
            .prefetch
            .as_ref()
            .filter(|prefetch| !prefetch.queued.is_empty())
            .map(|prefetch| prefetch.cut_height);
        let mut heights = self
            .queued_requests
            .iter()
            .map(|ticket| ticket.cut_height)
            .chain(prefetch);
        let first = heights.next()?;
        Some(heights.fold((first, first), |(lowest, highest), height| {
            (lowest.min(height), highest.max(height))
        }))
    }

    pub(crate) const fn bodies_per_request() -> usize {
        MAX_WORK_IDS
    }

    /// Returns unanswered tickets to the front without changing their request order.
    pub(crate) fn requeue_work_request(&mut self, ticket: WorkTicket) -> bool {
        if ticket.session_generation != self.generation || ticket.sync_epoch != self.sync_epoch {
            return false;
        }
        if self.prefetches(ticket) {
            let prefetch = self
                .prefetch
                .as_mut()
                .expect("the prefetch was checked above");
            prefetch.in_flight.remove(&ticket.expected_id);
            prefetch.queued.push_front(ticket.expected_id);
            return true;
        }
        let ticket = self.planned_ticket(ticket);
        let Some(position) = self.in_flight.iter().position(|known| *known == ticket) else {
            return false;
        };
        self.in_flight.remove(position);
        if self.queued_requests.contains(&ticket) {
            return false;
        }
        self.queued_requests.push_front(ticket);
        true
    }

    pub(crate) fn requeue_work_requests(&mut self, tickets: &[WorkTicket]) -> usize {
        tickets
            .iter()
            .rev()
            .filter(|ticket| self.requeue_work_request(**ticket))
            .count()
    }

    #[cfg(test)]
    pub(crate) fn take_next_work_request(&mut self) -> Option<WorkSyncRequest> {
        self.take_next_work_request_sized(Self::bodies_per_request(), &mut |_| true)
    }

    fn take_next_work_request_sized(
        &mut self,
        bodies: usize,
        holds: &mut impl FnMut(&WorkTicket) -> bool,
    ) -> Option<WorkSyncRequest> {
        let mut tickets = Vec::new();
        let mut index = 0;
        while tickets.len() < bodies && index < self.queued_requests.len() {
            if !holds(&self.queued_requests[index]) {
                index += 1;
                continue;
            }
            let ticket = self
                .queued_requests
                .remove(index)
                .expect("the index lies inside the queue");
            self.in_flight.push_back(ticket);
            tickets.push(ticket);
        }
        if !tickets.is_empty()
            && let Some(plan) = self.planned_cut.as_mut()
        {
            plan.clock.requests = plan.clock.requests.saturating_add(1);
        }
        (!tickets.is_empty()).then_some(WorkSyncRequest { tickets })
    }

    pub(super) fn has_pending_work(&self) -> bool {
        !self.queued_requests.is_empty()
            || !self.in_flight.is_empty()
            || !self.buffered.is_empty()
            || self.pending_validation.is_some()
            || !self.validating_work.is_empty()
    }

    pub(super) fn ticket_matches_leading(&self, ticket: CutPlanTicket) -> bool {
        ticket.session_generation == self.generation
            && ticket.sync_epoch == self.sync_epoch
            && self.pending.front().is_some_and(|cut| {
                cut.candidate.id() == ticket.cut_id
                    && cut.candidate.commitment().height() == ticket.cut_height
            })
    }

    fn clear_cut_state(&mut self) {
        self.queued_requests.clear();
        self.in_flight.clear();
        self.buffered.clear();
        self.pending_validation = None;
        self.validating_work.clear();
        self.planning_cut = None;
        self.planned_cut = None;
        self.applying_cut = None;
    }

    pub(crate) fn retire_active_stage(&mut self) {
        for ticket in [
            self.planning_cut,
            self.planned_cut.as_ref().map(|plan| plan.ticket),
            self.applying_cut,
        ]
        .into_iter()
        .flatten()
        {
            if !self.retired_stages.contains(&ticket) {
                self.retired_stages.push_back(ticket);
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn accept_cuts(
        &mut self,
        node: &NodeHost,
        cuts: Vec<CutAnnouncement>,
    ) -> SyncResult<CutRangeAcceptance> {
        match self.accept_cut_range(cuts)? {
            CutRangeAcceptance::Accepted => {
                self.plan_test_leading_cut(node)?;
                Ok(CutRangeAcceptance::Accepted)
            }
            CutRangeAcceptance::Empty => {
                self.settle_empty_cut_range(node.head().map_err(SyncFault::local)?)
            }
            CutRangeAcceptance::EmptyAhead => unreachable!("empty ranges are settled separately"),
        }
    }

    #[cfg(test)]
    pub(crate) fn ready_cut(&mut self, _node: &NodeHost) -> SyncResult<ReadyCut> {
        Ok(self.take_ready_cut())
    }

    #[cfg(test)]
    pub(crate) fn cut_applied(&mut self, node: &NodeHost) -> SyncResult<Option<PeerMessage>> {
        let ticket = self
            .applying_cut
            .or_else(|| self.planned_cut.as_ref().map(|plan| plan.ticket));
        if let Some(ticket) = ticket {
            self.applying_cut = Some(ticket);
            self.finish_applied_cut(ticket, Duration::ZERO)?;
        }
        self.plan_test_leading_cut(node)?;
        Ok(None)
    }

    #[cfg(test)]
    fn plan_test_leading_cut(&mut self, node: &NodeHost) -> SyncResult<()> {
        let Some(pending) = self.take_pending_cut_plan(u64::MAX) else {
            return Ok(());
        };
        let outcome = if pending.cut.candidate.commitment().height()
            <= node.head().map_err(SyncFault::local)?.height()
        {
            CutPlanOutcome::Historical
        } else {
            match node.missing_work(&pending.cut) {
                Ok(missing) => CutPlanOutcome::Missing(missing),
                Err(error) if is_peer_misconduct(&error) => {
                    return Err(SyncFault::peer_data(error));
                }
                Err(error) => return Err(SyncFault::local(error)),
            }
        };
        self.finish_cut_plan(pending.ticket, outcome)?;
        Ok(())
    }
}

impl From<WorkTicket> for CutPlanTicket {
    fn from(ticket: WorkTicket) -> Self {
        Self {
            owner: ticket.owner,
            session_generation: ticket.session_generation,
            sync_epoch: ticket.sync_epoch,
            cut_id: ticket.cut_id,
            cut_height: ticket.cut_height,
        }
    }
}

pub(super) fn announced_work_ids(cut: &CutAnnouncement) -> BTreeSet<Hash384> {
    cut.registrations
        .iter()
        .copied()
        .chain(
            cut.availability_receipt
                .outcome()
                .descriptors()
                .iter()
                .map(|descriptor| descriptor.block_id()),
        )
        .collect()
}

pub(super) fn require_contiguous(request: &CutRequest, cuts: &[CutAnnouncement]) -> io::Result<()> {
    let mut expected_height = request.from_height;
    let mut expected_previous = request.from_cut_id;
    for cut in cuts {
        let commitment = cut.candidate.commitment();
        if commitment.height() != expected_height {
            return Err(invalid_data("cut range is not contiguous"));
        }
        if commitment.previous_cut_id() != expected_previous {
            return Err(invalid_data("cut range does not form one history"));
        }
        expected_height = expected_height
            .checked_add(1)
            .ok_or_else(|| invalid_data("cut range height overflow"))?;
        expected_previous = cut.candidate.id();
    }
    Ok(())
}
