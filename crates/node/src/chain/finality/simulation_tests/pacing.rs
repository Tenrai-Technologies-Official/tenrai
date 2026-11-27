//! Virtual-clock counterpart of the service's quorum-triggered logical waits.

use super::*;

#[derive(Clone, Copy)]
struct Wait {
    started: Duration,
    duration: Duration,
}

impl Wait {
    fn new(started: Duration, base: Duration, view: u64) -> Self {
        Self {
            started,
            duration: simulation_view_wait(base, view),
        }
    }

    fn due(self, now: Duration) -> bool {
        now.saturating_sub(self.started) >= self.duration
    }

    fn deadline(self) -> Duration {
        self.started.saturating_add(self.duration)
    }
}

pub(super) struct SimPacer {
    view: u64,
    pub(super) phase: Phase,
    proposal: Wait,
    prevote: Option<Wait>,
    precommit: Option<Wait>,
}

impl SimPacer {
    pub(super) fn new(now: Duration, view: u64) -> Self {
        Self {
            view,
            phase: Phase::Proposal,
            proposal: Wait::new(now, Self::base(Phase::Proposal), view),
            prevote: None,
            precommit: None,
        }
    }

    fn base(phase: Phase) -> Duration {
        let cut = Duration::from_millis(u64::from(CUT_MILLIS));
        match phase {
            Phase::Proposal => cut,
            Phase::Prevote | Phase::Precommit => cut / 2,
        }
    }

    /// Observe both quorums independently. A local phase change cannot backdate either wait.
    pub(super) fn observe(&mut self, round: &RoundState, now: Duration) {
        if self.view != round.view() {
            *self = Self::new(now, round.view());
        }
        if self.prevote.is_none() && round.has_quorum_any(VotePhase::Prevote).unwrap() {
            self.prevote = Some(Wait::new(now, Self::base(Phase::Prevote), self.view));
        }
        if self.precommit.is_none() && round.has_quorum_any(VotePhase::Precommit).unwrap() {
            self.precommit = Some(Wait::new(now, Self::base(Phase::Precommit), self.view));
        }
        self.phase = if round.has_local_vote(VotePhase::Precommit) {
            Phase::Precommit
        } else if round.has_local_vote(VotePhase::Prevote) {
            Phase::Prevote
        } else {
            Phase::Proposal
        };
    }

    fn active(&self) -> Option<Wait> {
        match self.phase {
            Phase::Proposal => Some(self.proposal),
            Phase::Prevote => self.prevote,
            Phase::Precommit => self.precommit,
        }
    }

    pub(super) fn wake(&self) -> Option<(Phase, Duration)> {
        self.active().map(|wait| (self.phase, wait.deadline()))
    }

    pub(super) fn due(&self, now: Duration) -> bool {
        self.active().is_some_and(|wait| wait.due(now))
    }

    pub(super) fn grace(&mut self, now: Duration, duration: Duration) {
        self.proposal = Wait {
            started: now,
            duration,
        };
    }

    pub(super) fn retry(&mut self, now: Duration) {
        let replacement = Wait::new(now, Self::base(self.phase), self.view);
        match self.phase {
            Phase::Proposal => self.proposal = replacement,
            Phase::Prevote => {
                if self.prevote.is_some() {
                    self.prevote = Some(replacement);
                }
            }
            Phase::Precommit => {
                if self.precommit.is_some() {
                    self.precommit = Some(replacement);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tenrai_traidag::{VoteBody, nil_value};

    fn round() -> (RoundState, Vec<MlDsa65KeygenSeed>) {
        let (committee, seeds) = committee(4);
        let priority = ProposerPriorityState::for_activated_committee(&committee).unwrap();
        let round = RoundState::new(
            RoundContext::new(CHAIN, VERSION, 1),
            committee,
            priority,
            0,
            RoundLimits::new(32, 2).unwrap(),
        )
        .unwrap();
        (round, seeds)
    }

    fn vote(
        round: &mut RoundState,
        seeds: &[MlDsa65KeygenSeed],
        signer: u32,
        phase: VotePhase,
        value: Hash384,
    ) {
        let body = VoteBody::new(
            CHAIN,
            VERSION,
            round.validator_set_id(),
            1,
            round.view(),
            phase,
            value,
        );
        if signer == 0 {
            round.confirm_local_vote(body).unwrap();
        }
        round
            .admit_vote(
                Vote::sign(
                    body,
                    signer,
                    &seeds[signer as usize],
                    randomness(&[b"simulated-quorum-clock", &signer.to_be_bytes()]),
                )
                .unwrap(),
            )
            .unwrap();
    }

    #[test]
    fn a_local_vote_does_not_arm_a_quorum_wait() {
        let (mut round, seeds) = round();
        round.on_proposal_timeout().unwrap();
        vote(&mut round, &seeds, 0, VotePhase::Prevote, nil_value());
        let mut pacer = SimPacer::new(Duration::ZERO, 0);
        pacer.observe(&round, Duration::from_secs(30));
        assert_eq!(pacer.phase, Phase::Prevote);
        assert!(pacer.wake().is_none());
        assert!(!pacer.due(Duration::from_secs(600)));
    }

    #[test]
    fn a_late_quorum_starts_one_full_wait_for_each_phase() {
        let (mut round, seeds) = round();
        round.on_proposal_timeout().unwrap();
        vote(&mut round, &seeds, 0, VotePhase::Prevote, nil_value());
        let mut pacer = SimPacer::new(Duration::ZERO, 0);
        pacer.observe(&round, Duration::from_secs(1));
        vote(&mut round, &seeds, 1, VotePhase::Prevote, Hash384([5; 48]));
        vote(&mut round, &seeds, 2, VotePhase::Prevote, Hash384([6; 48]));
        let observed = Duration::from_secs(30);
        pacer.observe(&round, observed);
        let prevote_due = observed + Duration::from_millis(1_250);
        assert_eq!(pacer.wake(), Some((Phase::Prevote, prevote_due)));
        pacer.observe(&round, observed + Duration::from_secs(1));
        assert_eq!(pacer.wake(), Some((Phase::Prevote, prevote_due)));
        assert!(!pacer.due(prevote_due - Duration::from_nanos(1)));
        assert!(pacer.due(prevote_due));

        round.on_prevote_timeout().unwrap();
        vote(&mut round, &seeds, 0, VotePhase::Precommit, nil_value());
        pacer.observe(&round, prevote_due);
        assert_eq!(pacer.phase, Phase::Precommit);
        assert!(pacer.wake().is_none());
        vote(
            &mut round,
            &seeds,
            1,
            VotePhase::Precommit,
            Hash384([5; 48]),
        );
        vote(
            &mut round,
            &seeds,
            2,
            VotePhase::Precommit,
            Hash384([6; 48]),
        );
        let later = Duration::from_secs(60);
        pacer.observe(&round, later);
        let precommit_due = later + Duration::from_millis(1_250);
        assert_eq!(pacer.wake(), Some((Phase::Precommit, precommit_due)));
        pacer.observe(&round, later + Duration::from_secs(1));
        assert!(!pacer.due(precommit_due - Duration::from_nanos(1)));
        assert!(pacer.due(precommit_due));
    }

    #[test]
    fn a_phase_change_preserves_the_first_quorum_observation() {
        let (mut round, seeds) = round();
        let mut pacer = SimPacer::new(Duration::ZERO, 0);
        for signer in 1..=3 {
            vote(
                &mut round,
                &seeds,
                signer,
                VotePhase::Prevote,
                Hash384([signer as u8; 48]),
            );
        }
        pacer.observe(&round, Duration::from_secs(30));
        assert_eq!(pacer.phase, Phase::Proposal);
        round.on_proposal_timeout().unwrap();
        vote(&mut round, &seeds, 0, VotePhase::Prevote, nil_value());
        pacer.observe(&round, Duration::from_secs(31));
        assert_eq!(
            pacer.wake(),
            Some((Phase::Prevote, Duration::from_millis(31_250)))
        );
    }

    #[test]
    fn proposals_beyond_the_old_wait_ceiling_still_finalize_with_mainnet_weights() {
        let faults = Faults {
            stakes: &[40, 30, 30],
            build: Duration::from_secs(11),
            ..Faults::default()
        };
        for flow in [Flow::Everyone, Flow::Targeted] {
            let report = Sim::new(3, 3, flow, faults, 0x91).run();
            assert_eq!(report.finalized_heights, 3);
            assert!(
                report.views > 0,
                "the delayed proposals require retry views"
            );
        }
    }
}
