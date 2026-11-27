use super::*;

impl Sim {
    pub(super) fn extra_delay(&self, from: u32, to: u32, message: &Message) -> Duration {
        let slow = match self.faults.slow {
            Some((node, delay)) if node == from || node == to => delay,
            _ => Duration::ZERO,
        };
        let late = match (self.faults.late_certificate, message) {
            (Some((node, height, delay)), Message::Vote(vote))
                if node == to
                    && vote.body().height() == height
                    && vote.body().phase() == VotePhase::Precommit =>
            {
                delay
            }
            (Some((node, height, delay)), Message::Certificate(certificate))
                if node == to && certificate.body().height() == height =>
            {
                delay
            }
            _ => Duration::ZERO,
        };
        let build = match message {
            Message::Proposal(proposal) => {
                let body = proposal.0.body();
                let spread = u64::try_from(self.faults.build_spread.as_millis()).unwrap_or(0);
                let mut draw = body.height().wrapping_mul(0x9e37_79b9) ^ body.view() ^ 0x5bd1;
                self.faults.build + Duration::from_millis(xorshift(&mut draw, spread + 1))
            }
            _ => Duration::ZERO,
        };
        slow + late + build
    }

    pub(super) fn broadcast(&mut self, from: u32, message: &Message) {
        for to in 0..self.members() {
            if to != from {
                self.send(from, to, message.clone());
            }
        }
    }

    pub(super) fn arm(&mut self, node: u32) {
        let index = node as usize;
        let state = &mut self.nodes[index];
        let next = if !state.up
            || state.round.finalized().is_some()
            || state
                .finalized
                .contains_key(&state.round.context().height())
        {
            None
        } else {
            state.pacer.observe(&state.round, self.now);
            state.pacer.wake()
        };
        if state.timer == next {
            return;
        }
        state.timer = next;
        state.generation += 1;
        let generation = state.generation;
        if let Some((_, at)) = next {
            self.schedule(at.max(self.now), Event::Timer { node, generation });
        }
    }

    /// A fresh round at `height`, then whatever arrived for it early.
    pub(super) fn open(&mut self, node: u32, height: u64) {
        let round = self.round(node, height);
        let state = &mut self.nodes[node as usize];
        state.round = round;
        state.vote_retry.follow(&state.round, node, self.now);
        state.receipt = false;
        state.availability_votes.clear();
        state.receipt_sent.clear();
        state.receipt_asked.clear();
        state.deferred.clear();
        state.pacer = SimPacer::new(self.now, 0);
        state.timer = None;
        state.graced = false;
        state.opened = self.now;
        let early = std::mem::take(&mut state.early);
        self.arm(node);
        self.availability_round(node);
        for (from, message) in early {
            self.schedule(
                self.now,
                Event::Deliver {
                    to: node,
                    from,
                    message,
                },
            );
        }
    }

    pub(super) fn height(&self, node: u32) -> u64 {
        self.nodes[node as usize].round.context().height()
    }

    pub(super) fn view(&self, node: u32) -> u64 {
        self.nodes[node as usize].round.view()
    }

    /// The proposer of the view asks for availability unless it holds a receipt.
    fn availability_round(&mut self, node: u32) {
        let view = self.view(node);
        if self.nodes[node as usize].receipt || self.proposer(node, view) != node {
            self.deliver_receipt(node);
            self.try_propose(node);
            return;
        }
        let message = Message::AvailabilityProposal {
            height: self.height(node),
            view,
        };
        self.broadcast(node, &message);
        self.vote_availability(node, node, view);
    }

    pub(super) fn vote_availability(&mut self, node: u32, leader: u32, view: u64) {
        let height = self.height(node);
        let first = self.nodes[node as usize]
            .availability_votes
            .entry(view)
            .or_default()
            .insert(node);
        if !first {
            return;
        }
        let message = Message::AvailabilityVote {
            height,
            view,
            leader,
        };
        self.broadcast(node, &message);
        self.count_availability(node, view);
    }

    pub(super) fn count_availability(&mut self, node: u32, view: u64) {
        let state = &self.nodes[node as usize];
        if state.receipt {
            return;
        }
        let voted = state.availability_votes.get(&view).map_or(0, |members| {
            members
                .iter()
                .map(|member| self.committee.validator(*member).unwrap().weight)
                .sum()
        });
        if voted >= self.quorum() {
            self.nodes[node as usize].receipt = true;
            if self.flow == Flow::Everyone {
                let message = Message::Receipt {
                    height: self.height(node),
                };
                self.broadcast(node, &message);
            }
            self.deliver_receipt(node);
            self.try_propose(node);
        }
    }

    /// The targeted flow: the receipt goes to the proposers of this view and the next.
    pub(super) fn deliver_receipt(&mut self, node: u32) {
        if self.flow != Flow::Targeted || !self.nodes[node as usize].receipt {
            return;
        }
        let height = self.height(node);
        let recipients = receipt_recipients(&self.nodes[node as usize].round, node).unwrap();
        for member in recipients {
            if self.nodes[node as usize].receipt_sent.insert(member) {
                self.send(node, member, Message::Receipt { height });
            }
        }
    }

    pub(super) fn try_propose(&mut self, node: u32) {
        let index = node as usize;
        let view = self.view(node);
        let height = self.height(node);
        let round = &self.nodes[index].round;
        if round.finalized().is_some()
            || !round.local_is_proposer().unwrap()
            || round.has_proposal_at(view)
            || round.has_precommit_evidence_at(view).unwrap()
            || (view == 0 && self.faults.fails_after_availability == Some(height))
        {
            return;
        }
        let (candidate, valid_round, polc) = match round.valid_value() {
            Some(valid) => {
                let Some(polc) = round.valid_polc().unwrap() else {
                    return;
                };
                (valid.value_digest(), Some(valid.view()), Some(polc))
            }
            None if self.nodes[index].receipt => (
                sha384_domain_hash(
                    b"TRAI_SIMULATION_VALUE",
                    &[
                        &height.to_be_bytes(),
                        &view.to_be_bytes(),
                        &node.to_be_bytes(),
                    ],
                ),
                None,
                None,
            ),
            None => return,
        };
        let body = ProposalBody::new(
            CHAIN,
            VERSION,
            self.committee.validator_set_id(),
            height,
            view,
            candidate,
            valid_round,
            polc.as_ref().map(polc_digest).unwrap_or(Hash384::ZERO),
        )
        .unwrap();
        let proposal = Proposal::sign(
            body,
            node,
            &self.seeds[index],
            randomness(&[b"proposal", &height.to_be_bytes(), &view.to_be_bytes()]),
        )
        .unwrap();
        self.nodes[index]
            .round
            .admit_validated_proposal(proposal.clone(), polc.as_ref())
            .unwrap();
        let message = Message::Proposal(Box::new((proposal, polc)));
        self.broadcast(node, &message);
        self.drive(node);
    }

    pub(super) fn drive(&mut self, node: u32) {
        let index = node as usize;
        if !self.nodes[index].up || self.nodes[index].finalized.contains_key(&self.height(node)) {
            self.arm(node);
            return;
        }
        loop {
            let action = self.nodes[index].round.next_action().unwrap();
            match action {
                None => break,
                Some(RoundAction::SignVote { signer_index, body }) => {
                    let phase = [u8::from(body.phase() == VotePhase::Precommit)];
                    let vote = Vote::sign(
                        body,
                        signer_index,
                        &self.seeds[index],
                        randomness(&[
                            &body.height().to_be_bytes(),
                            &body.view().to_be_bytes(),
                            &phase,
                        ]),
                    )
                    .unwrap();
                    let round = &mut self.nodes[index].round;
                    round.confirm_local_vote(body).unwrap();
                    round.admit_vote(vote.clone()).unwrap();
                    self.nodes[index].vote_retry.pin(vote.clone());
                    self.broadcast(node, &Message::Vote(Box::new(vote)));
                }
                Some(RoundAction::Finalize(certificate)) => {
                    self.certified(node, certificate);
                    self.arm(node);
                    return;
                }
            }
        }
        self.follow_views(node);
        self.arm(node);
    }

    pub(super) fn follow_views(&mut self, node: u32) {
        let index = node as usize;
        if self.nodes[index].round.finalized().is_some() {
            return;
        }
        let held = self.nodes[index]
            .deferred
            .iter()
            .filter_map(|(_, message)| match message {
                Message::Vote(vote) => Some((vote.signer_index(), vote.body().view())),
                _ => None,
            })
            .collect::<Vec<_>>();
        let Some(view) = self.nodes[index].round.view_to_join(held).unwrap() else {
            return;
        };
        self.nodes[index].round.join_view(view).unwrap();
        self.enter_view(node);
    }

    /// As the pacemaker does: the waits of the view joined, deferred traffic again, and the
    /// availability and proposal of the new proposer.
    pub(super) fn enter_view(&mut self, node: u32) {
        let index = node as usize;
        if self.height(node) <= self.target {
            self.report.views += 1;
        }
        let state = &mut self.nodes[index];
        state.vote_retry.follow(&state.round, node, self.now);
        state.pacer = SimPacer::new(self.now, state.round.view());
        state.timer = None;
        self.arm(node);
        let deferred = std::mem::take(&mut self.nodes[index].deferred);
        for (from, message) in deferred {
            self.schedule(
                self.now,
                Event::Deliver {
                    to: node,
                    from,
                    message,
                },
            );
        }
        self.availability_round(node);
        self.drive(node);
    }

    /// A complete certificate finalizes once the cut interval since the last finalization has
    /// passed, or at once when a quorum of the other members reports the height installed.
    pub(super) fn certified(&mut self, node: u32, certificate: Certificate) {
        let index = node as usize;
        let height = certificate.body().height();
        if self.nodes[index].finalized.contains_key(&height) {
            return;
        }
        if self.nodes[index].pending.is_none() {
            self.nodes[index].pending = Some(certificate.clone());
        }
        self.release(node);
        if self.nodes[index].finalized.contains_key(&height) {
            return;
        }
        let gate = self.nodes[index].gate;
        if self.now >= gate {
            self.finalize(node, certificate);
        } else {
            self.schedule(gate, Event::Finality { node, certificate });
        }
    }

    /// As the finality service does: once members besides this one with a quorum of the weight
    /// report the open height installed, its cut interval ends now.
    pub(super) fn release(&mut self, node: u32) {
        let index = node as usize;
        let height = self.height(node);
        let at = self.base + self.now;
        let state = &self.nodes[index];
        if !self.release
            || !state.up
            || self.now >= state.gate
            || state.finalized.contains_key(&height)
            || !state
                .holdings
                .quorum_finalized(&self.committee, node, height, at)
        {
            return;
        }
        let honest_installed = (0..self.members())
            .filter(|&other| other != node && self.faults.liar != Some(other))
            .filter(|&other| self.nodes[other as usize].finalized.contains_key(&height))
            .count();
        assert!(
            honest_installed > 0,
            "validator {node} released height {height} before any honest member finalized it"
        );
        self.nodes[index].gate = self.now;
        if height <= self.target {
            self.report.releases += 1;
        }
        if let Some(certificate) = self.nodes[index].pending.clone() {
            self.finalize(node, certificate);
        }
    }

    /// The end of the interval a complete certificate waited for; a restart may have moved it.
    pub(super) fn finality(&mut self, node: u32, certificate: Certificate) {
        let state = &self.nodes[node as usize];
        if state.finalized.contains_key(&certificate.body().height()) {
            return;
        }
        if !state.up {
            self.schedule(self.now + TICK, Event::Finality { node, certificate });
        } else if self.now < state.gate {
            let gate = state.gate;
            self.schedule(gate, Event::Finality { node, certificate });
        } else {
            self.finalize(node, certificate);
        }
    }

    pub(super) fn finalize(&mut self, node: u32, certificate: Certificate) {
        let index = node as usize;
        let height = certificate.body().height();
        let value = certificate.body().value_digest();
        if self.nodes[index].finalized.contains_key(&height) || height != self.height(node) {
            return;
        }
        if height <= self.target {
            let took = self.now.saturating_sub(self.nodes[index].opened);
            self.report.worst_finality = self.report.worst_finality.max(took);
            let first = self.report.first.entry(height).or_insert(self.now);
            *first = (*first).min(self.now);
        }
        // The next interval counts from this finalization, as in the pacemaker.
        let gate = self.now + Duration::from_millis(u64::from(CUT_MILLIS));
        let wait = wait_for(CUT_MILLIS);
        let state = &mut self.nodes[index];
        state.gate = gate;
        state.pending = None;
        state.finalized.insert(height, (value, certificate.clone()));
        state.kept.keep(height, certificate.clone(), wait);
        state.wants.finalized(height, wait);
        if self.flow == Flow::Everyone {
            self.broadcast(node, &Message::Certificate(certificate));
        }
        let install = self.install_time(node, height);
        if install.is_zero() {
            self.installed(node, height);
        } else {
            self.schedule(self.now + install, Event::Installed { node, height });
        }
    }

    fn install_time(&self, node: u32, height: u64) -> Duration {
        let stall = match self.faults.stall {
            Some((stalled, at, extra)) if stalled == node && at == height => extra,
            _ => Duration::ZERO,
        };
        self.faults.install + stall
    }

    /// The cut is written: the next height opens and the other members hear of it.
    pub(super) fn installed(&mut self, node: u32, height: u64) {
        self.open(node, height + 1);
        self.report_height(node);
        self.release(node);
    }

    /// What this node's store installed, to every other member.
    pub(super) fn report_height(&mut self, node: u32) {
        let installed = self.height(node) - 1;
        let named = if self.faults.liar == Some(node) {
            installed + 3
        } else {
            installed
        };
        for to in 0..self.members() {
            if to != node {
                self.send_report(node, to, named);
            }
        }
    }

    pub(super) fn timeout(&mut self, node: u32) {
        let index = node as usize;
        let height = self.height(node);
        let view = self.view(node);
        let state = &mut self.nodes[index];
        state.timer = None;
        if state.round.finalized().is_some() || state.finalized.contains_key(&height) {
            return;
        }
        state.pacer.observe(&state.round, self.now);
        // A stale native wake cannot consume a quorum wait first observed just now.
        if !state.pacer.due(self.now) {
            self.arm(node);
            return;
        }
        let phase = state.pacer.phase;
        if phase == Phase::Proposal
            && !self.grace.is_zero()
            && !state.graced
            && state.receipt
            && !state.round.has_proposal_at(view)
        {
            state.graced = true;
            state.pacer.grace(self.now, self.grace);
            self.arm(node);
            return;
        }
        let result = match phase {
            Phase::Proposal => self.nodes[index].round.on_proposal_timeout(),
            Phase::Prevote => self.nodes[index].round.on_prevote_timeout(),
            Phase::Precommit => self.nodes[index].round.on_precommit_timeout(),
        };
        match result {
            Ok(()) => {}
            Err(
                RoundError::PrevotePending
                | RoundError::PrecommitPending
                | RoundError::PrevoteQuorumPending
                | RoundError::PrecommitQuorumPending,
            ) => {
                self.nodes[index].pacer.retry(self.now);
                self.arm(node);
                return;
            }
            Err(RoundError::Finalized) => return,
            Err(error) => panic!("timeout at node {node}: {error:?}"),
        }
        if self.view(node) != view {
            self.enter_view(node);
            return;
        }
        self.drive(node);
        let state = &mut self.nodes[index];
        if state.round.context().height() == height
            && state.round.view() == view
            && state.pacer.phase == phase
            && state.pacer.due(self.now)
        {
            state.pacer.retry(self.now);
        }
        self.arm(node);
    }
}
