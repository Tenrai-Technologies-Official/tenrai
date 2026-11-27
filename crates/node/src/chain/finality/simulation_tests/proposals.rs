use super::*;

impl Sim {
    pub(super) fn deliver(&mut self, to: u32, from: u32, message: Message) {
        if let Message::Vote(vote) = &message {
            self.nodes[from as usize].vote_retry.delivered(to, vote);
        }
        let index = to as usize;
        if !self.nodes[index].up {
            return;
        }
        if let (Message::Vote(vote), Some((deaf, height))) = (&message, self.faults.deaf)
            && deaf == to
            && vote.body().height() == height
            && vote.body().phase() == VotePhase::Precommit
        {
            return;
        }
        if let (Message::AvailabilityVote { height, .. }, Some((unvoted, at))) =
            (&message, self.faults.unvoted)
            && unvoted == to
            && *height == at
        {
            return;
        }
        let height = self.height(to);
        let finalized = height - 1;
        if message.signed_by(from) {
            let at = self.base + self.now;
            self.nodes[index].wants.saw(from, message.height(), at);
        }
        if let Message::CertificateRequest { height: asked } = message {
            let at = self.base + self.now;
            if let Some(certificate) = self.nodes[index].kept.answer(from, asked, at) {
                self.send(to, from, Message::Certificate(certificate));
            }
            return;
        }
        if let Message::Report { finalized } = message {
            let at = self.base + self.now;
            let member = self.committee.active()[from as usize].validator_id;
            self.nodes[index]
                .holdings
                .note(member, finalized, None, &[], at);
            self.release(to);
            return;
        }
        if message.height() <= finalized {
            return;
        }
        if message.height() > height {
            if message.height() == height + 1 {
                self.nodes[index].early.push((from, message));
            }
            return;
        }
        match message {
            Message::AvailabilityProposal { view, .. } => {
                if self.nodes[index].receipt {
                    self.answer_proposer(to, from, view);
                } else if view == self.view(to) && self.proposer(to, view) == from {
                    self.vote_availability(to, from, view);
                }
            }
            Message::AvailabilityVote { view, leader, .. } => {
                if view == self.view(to) && self.proposer(to, view) == leader {
                    self.nodes[index]
                        .availability_votes
                        .entry(view)
                        .or_default()
                        .insert(from);
                    self.count_availability(to, view);
                }
            }
            Message::Receipt { .. } => {
                if !self.nodes[index].receipt {
                    self.nodes[index].receipt = true;
                    self.deliver_receipt(to);
                    self.try_propose(to);
                }
            }
            Message::Proposal(proposal) => {
                let (proposal, polc) = *proposal;
                let round = &mut self.nodes[index].round;
                match round.validate_proposal(&proposal, polc.as_ref()) {
                    Ok(()) => {
                        if round.validate_proposal_slot(&proposal).is_ok() {
                            round
                                .admit_validated_proposal(proposal, polc.as_ref())
                                .unwrap();
                        }
                        self.drive(to);
                    }
                    Err(RoundError::FutureView) => {
                        let message = Message::Proposal(Box::new((proposal, polc)));
                        self.nodes[index].deferred.push((from, message));
                    }
                    Err(_) => {}
                }
            }
            Message::Vote(vote) => match self.nodes[index].round.admit_vote((*vote).clone()) {
                Ok(()) => self.drive(to),
                Err(RoundError::FutureView) => {
                    self.nodes[index].deferred.push((from, Message::Vote(vote)));
                    self.follow_views(to);
                }
                Err(RoundError::DuplicateVote | RoundError::StaleView | RoundError::Finalized) => {}
                Err(error) => panic!("vote at node {to}: {error:?}"),
            },
            Message::Certificate(certificate) => {
                match self.nodes[index].round.admit_certificate(certificate) {
                    Ok(()) => self.drive(to),
                    Err(RoundError::FutureView | RoundError::StaleView | RoundError::Finalized) => {
                    }
                    Err(error) => panic!("certificate at node {to}: {error:?}"),
                }
            }
            Message::CertificateRequest { .. } => unreachable!("answered above"),
            Message::Report { .. } => unreachable!("noted above"),
        }
    }

    /// A proposer that proposes availability lacks a receipt; it gets this one once per view.
    pub(super) fn answer_proposer(&mut self, node: u32, proposer: u32, view: u64) {
        if self.flow != Flow::Targeted
            || !self.nodes[node as usize].round.retains_view(view)
            || self.proposer(node, view) != proposer
            || !self.nodes[node as usize]
                .receipt_asked
                .insert((proposer, view))
        {
            return;
        }
        self.nodes[node as usize].receipt_sent.insert(proposer);
        let height = self.height(node);
        self.send(node, proposer, Message::Receipt { height });
    }

    /// Certificate requests that are due go out. As in the node, a validator two or more heights
    /// behind takes the finalized cuts from the sync at once; one height behind only once it
    /// stayed stuck there, since the certificate is the way for that height.
    pub(super) fn tick(&mut self) {
        let at = self.base + self.now;
        self.ticks += 1;
        // Members report their height at least once a second.
        let heartbeat = self.ticks.is_multiple_of(10);
        for node in 0..self.members() {
            let index = node as usize;
            if !self.nodes[index].up {
                continue;
            }
            if heartbeat {
                self.report_height(node);
            }
            if self.flow == Flow::Targeted
                && let Some((member, height)) = self.nodes[index].wants.due(at)
            {
                self.report.certificate_requests += 1;
                self.send(node, member, Message::CertificateRequest { height });
            }
            self.retry_votes(node);
            self.sync(node);
        }
        self.schedule(self.now + TICK, Event::Tick);
    }

    pub(super) fn sync(&mut self, node: u32) {
        loop {
            let index = node as usize;
            let height = self.height(node);
            if self.nodes[index].finalized.contains_key(&height) {
                return;
            }
            let best = self
                .nodes
                .iter()
                .filter_map(|other| other.finalized.keys().next_back().copied())
                .max()
                .unwrap_or(0);
            let stuck = self.now.saturating_sub(self.nodes[index].opened) >= SYNC_AFTER;
            if best <= height && !(best == height && stuck) {
                return;
            }
            let Some((_, certificate)) = self
                .nodes
                .iter()
                .find_map(|other| other.finalized.get(&height).cloned())
            else {
                return;
            };
            self.report.syncs += 1;
            self.finalize(node, certificate);
            if height >= self.target {
                return;
            }
        }
    }

    pub(super) fn done(&self) -> bool {
        self.nodes
            .iter()
            .all(|node| node.finalized.contains_key(&self.target))
    }

    pub(super) fn run(mut self) -> Report {
        while let Some(Reverse((at, _, key))) = self.queue.pop() {
            if self.done() || at > SIMULATED_LIMIT {
                break;
            }
            self.now = at;
            match self.events.remove(&key).unwrap() {
                Event::Deliver { to, from, message } => self.deliver(to, from, message),
                Event::Timer { node, generation } => {
                    if self.nodes[node as usize].up
                        && self.nodes[node as usize].generation == generation
                    {
                        self.timeout(node);
                    }
                }
                Event::Finality { node, certificate } => self.finality(node, certificate),
                Event::Installed { node, height } => {
                    if self.nodes[node as usize].up {
                        self.installed(node, height);
                    } else {
                        self.schedule(self.now + TICK, Event::Installed { node, height });
                    }
                }
                Event::Tick => self.tick(),
                Event::Down { node } => self.nodes[node as usize].up = false,
                Event::Up { node } => {
                    // A restart starts the pacemaker over and forgets the reports it heard.
                    let gate = self.now + Duration::from_millis(u64::from(CUT_MILLIS));
                    let state = &mut self.nodes[node as usize];
                    state.up = true;
                    state.gate = gate;
                    state.holdings = HoldingsBook::default();
                    state.pacer = SimPacer::new(self.now, state.round.view());
                    state.timer = None;
                    self.arm(node);
                }
            }
        }
        self.check();
        self.report.finalized_heights = self
            .nodes
            .iter()
            .map(|node| u64::try_from(node.finalized.range(..=self.target).count()).unwrap())
            .min()
            .unwrap_or(0);
        self.report
    }

    pub(super) fn check(&self) {
        for height in 1..=self.target {
            let values = self
                .nodes
                .iter()
                .filter_map(|node| node.finalized.get(&height))
                .map(|(value, certificate)| {
                    certificate.verify(&self.committee).unwrap();
                    assert_eq!(certificate.body().value_digest(), *value);
                    *value
                })
                .collect::<BTreeSet<_>>();
            assert!(values.len() <= 1, "two values finalized at height {height}");
        }
        // The first validator to finalize a height waited out its own interval: a quorum that
        // installed the height before it cannot exist.
        let cut = Duration::from_millis(u64::from(CUT_MILLIS));
        for (height, first) in &self.report.first {
            if let Some(before) = self.report.first.get(&(height - 1)) {
                assert!(
                    *first >= *before + cut,
                    "height {height} finalized {:?} after the height before",
                    first.saturating_sub(*before)
                );
            }
        }
        for (index, node) in self.nodes.iter().enumerate() {
            assert!(
                node.finalized.contains_key(&self.target),
                "validator {index} stopped at height {} by {:?}",
                node.round.context().height(),
                self.now
            );
        }
    }
}

pub(super) fn xorshift(state: &mut u64, below: u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state % below.max(1)
}

pub(super) fn run(members: u32, heights: u64, faults: Faults, seed: u64) -> [(Flow, Report); 2] {
    [Flow::Everyone, Flow::Targeted].map(|flow| {
        let report = Sim::new(members, heights, flow, faults, seed).run();
        assert_eq!(report.finalized_heights, heights);
        (flow, report)
    })
}

pub(super) fn print(name: &str, members: u32, heights: u64, reports: &[(Flow, Report); 2]) {
    for (flow, report) in reports {
        let total = report
            .messages
            .values()
            .map(|(_, bytes)| bytes)
            .sum::<u64>();
        println!(
            "{name} {members} validators, {heights} heights, {flow:?}: {:.2} MB per height, syncs {}, \
             certificate requests {}, view changes {}, slowest height {:?}",
            total as f64 / heights as f64 / 1e6,
            report.syncs,
            report.certificate_requests,
            report.views,
            report.worst_finality,
        );
        for (kind, (count, bytes)) in &report.messages {
            println!(
                "    {kind:<22} {count:>8} messages {:>10.2} MB",
                *bytes as f64 / 1e6
            );
        }
    }
}

pub(super) fn traffic(report: &Report, kind: &str) -> u64 {
    report.messages.get(kind).map_or(0, |(_, bytes)| *bytes)
}

/// The time from the first finalization of the height before to the first of `height`.
fn height_took(report: &Report, height: u64) -> Duration {
    report.first[&height].saturating_sub(report.first[&(height - 1)])
}

/// Proposals that reach the others a moment after their proposal wait, as from a proposer
/// whose build is slow, against the grace a validator gives a proposal while it holds the
/// height's availability: 0, 250, 500 and 1,250 ms.
#[test]
fn a_grace_for_held_availability_saves_views_that_late_proposals_would_cost() {
    let faults = Faults {
        build: Duration::from_millis(2_150),
        ..Faults::default()
    };
    let mut views = Vec::new();
    for grace in [0, 250, 500, 1_250] {
        let report = Sim::new(4, 30, Flow::Targeted, faults, 21)
            .with_grace(Duration::from_millis(grace))
            .run();
        assert_eq!(report.finalized_heights, 30);
        println!(
            "late proposals, grace {grace} ms: {:.1} cuts/min, view changes {}, slowest height {:?}",
            report.cuts_per_minute(),
            report.views,
            report.worst_finality
        );
        views.push((grace, report.views, report.cuts_per_minute()));
    }
    let without = views[0];
    assert!(
        without.1 > 0,
        "the late proposals cost views without a grace"
    );
    let longest = views[3];
    assert!(longest.1 < without.1, "{views:?}");
    assert!(longest.2 > without.2, "{views:?}");
}

/// Builds that take 1.5 to 2.7 s, as in the bench at 500 transactions a second, so that some
/// proposals reach the others in time, some a few hundred milliseconds late and a few by more:
/// each grace against the others, by cut rate, view changes and the slowest height.
#[test]
fn graces_of_250_500_and_1250_ms_compared_on_builds_that_vary() {
    let faults = Faults {
        build: Duration::from_millis(1_500),
        build_spread: Duration::from_millis(1_200),
        ..Faults::default()
    };
    let mut rows = Vec::new();
    for grace in [0, 250, 500, 1_250] {
        let (mut rate, mut views, mut slowest) = (0.0, 0, Duration::ZERO);
        for seed in [41, 42, 43] {
            let report = Sim::new(4, 40, Flow::Targeted, faults, seed)
                .with_grace(Duration::from_millis(grace))
                .run();
            assert_eq!(report.finalized_heights, 40);
            rate += report.cuts_per_minute() / 3.0;
            views += report.views;
            slowest = slowest.max(report.worst_finality);
        }
        println!(
            "varying builds, grace {grace:>4} ms: {rate:.1} cuts/min, view changes {views}, slowest height {slowest:?}"
        );
        rows.push((grace, rate, views));
    }
    assert!(rows[1..].iter().all(|row| row.2 <= rows[0].2), "{rows:?}");
}

/// A proposer that fails after the availability of its height exists: every validator holds
/// the receipt and waits its grace once, then the next view finalizes the height. The height
/// takes at most the grace longer, every other height as long as without it.
#[test]
fn a_proposer_that_fails_after_availability_costs_its_height_the_grace_once() {
    let faults = Faults {
        fails_after_availability: Some(6),
        ..Faults::default()
    };
    let without = Sim::new(4, 10, Flow::Targeted, faults, 22).run();
    for grace in [250, 500, 1_250] {
        let grace = Duration::from_millis(grace);
        let with = Sim::new(4, 10, Flow::Targeted, faults, 22)
            .with_grace(grace)
            .run();
        assert_eq!(with.finalized_heights, 10);
        let (slow, base) = (height_took(&with, 6), height_took(&without, 6));
        println!(
            "failed proposer, grace {grace:?}: height 6 took {slow:?}, without grace {base:?}"
        );
        assert!(slow > base, "the failed view waited its grace");
        assert!(
            slow <= base + grace + TICK,
            "no more than one grace: {slow:?} against {base:?}"
        );
        for height in [5, 7, 8] {
            assert!(
                height_took(&with, height) <= height_took(&without, height) + TICK,
                "height {height} kept its pace"
            );
        }
    }
}

/// The same with lost messages and a validator that is down for a while: the grace changes
/// when a validator votes nil, never what is finalized, so safety and liveness hold.
#[test]
fn a_grace_keeps_safety_and_liveness_with_losses_and_an_outage() {
    for grace in [250, 500, 1_250] {
        let faults = Faults {
            loss_per_mille: 20,
            down: Some((2, Duration::from_secs(8), Duration::from_secs(20))),
            fails_after_availability: Some(4),
            build: Duration::from_millis(1_800),
            ..Faults::default()
        };
        for seed in [31, 32] {
            let report = Sim::new(4, 12, Flow::Targeted, faults, seed)
                .with_grace(Duration::from_millis(grace))
                .run();
            assert_eq!(
                report.finalized_heights, 12,
                "grace {grace} ms, seed {seed}"
            );
        }
    }
}

#[test]
fn four_validators_agree_with_either_flow() {
    let reports = run(4, 6, Faults::default(), 11);
    print("clean", 4, 6, &reports);
    let (everyone, targeted) = (&reports[0].1, &reports[1].1);
    assert!(traffic(targeted, "certificate") < traffic(everyone, "certificate"));
    assert!(traffic(targeted, "receipt") < traffic(everyone, "receipt"));
}

#[test]
fn a_validator_that_misses_the_precommits_asks_for_the_certificate() {
    let faults = Faults {
        deaf: Some((2, 3)),
        ..Faults::default()
    };
    let reports = run(4, 5, faults, 12);
    print("deaf", 4, 5, &reports);
    let targeted = &reports[1].1;
    assert!(targeted.certificate_requests > 0);
    assert_eq!(
        targeted.syncs, 0,
        "the request completed the height before the sync"
    );
}

#[test]
fn a_proposer_that_goes_down_and_comes_back_is_carried_through_view_changes() {
    let faults = Faults {
        down: Some((1, Duration::from_secs(3), Duration::from_secs(12))),
        ..Faults::default()
    };
    let reports = run(4, 8, faults, 13);
    print("down", 4, 8, &reports);
}

/// Eight members, so only the three after the proposer send it their receipt ahead.
#[test]
fn a_proposer_without_availability_votes_proposes_from_a_helper_receipt_in_its_view() {
    let height = 3;
    let probe = Sim::new(8, 4, Flow::Targeted, Faults::default(), 14);
    let leader = probe.round(0, height).expected_proposer(0).unwrap();
    let proposer = probe
        .committee
        .active()
        .iter()
        .position(|validator| validator.validator_id == leader)
        .unwrap();
    let faults = Faults {
        unvoted: Some((u32::try_from(proposer).unwrap(), height)),
        ..Faults::default()
    };
    let reports = run(8, 4, faults, 14);
    print("unvoted proposer", 8, 4, &reports);
    for (flow, report) in &reports {
        assert_eq!(report.views, 0, "{flow:?} left a view");
    }
}
