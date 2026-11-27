use super::*;
use crate::{ActiveCommittee, FinalizedHead, ResolvedFinalizedState};

/// The inputs of the first cut after genesis, which every case below varies.
struct Fixture {
    profile: ConsensusProfile,
    genesis: crate::GenesisState,
    nodes: Nodes,
    committee: ActiveCommittee,
    queue: RegistrationQueue,
    availability_queue: AvailabilityQueue,
    artifacts: WorkArtifacts,
    anchors: FinalizedAnchorIndex,
    epoch_state: EpochState,
    stake: PosState,
}

impl Fixture {
    fn new() -> Self {
        let (profile, genesis, nodes) = genesis();
        let bundle = genesis.bundle();
        let committee = bundle.committee(profile).unwrap();
        let epoch_state = EpochState::empty()
            .apply(bundle.epoch_state_update())
            .unwrap();
        let stake = PosState::from_roots(
            bundle.state().validator_registry_root(),
            bundle.state().stake_state_root(),
            bundle.state().pending_exit_root(),
        )
        .unwrap();
        Self {
            profile,
            nodes,
            committee,
            queue: RegistrationQueue::default(),
            availability_queue: AvailabilityQueue::default(),
            artifacts: WorkArtifacts::default(),
            anchors: FinalizedAnchorIndex::new(profile.execution_rules().chain_id()).unwrap(),
            epoch_state,
            stake,
            genesis,
        }
    }

    fn predecessor(&self) -> ResolvedFinalizedState {
        self.genesis.bundle().resolved_state(self.profile).unwrap()
    }

    fn work(&self) -> PrefixWork<'_, Nodes> {
        PrefixWork {
            artifacts: &self.artifacts,
            historical: HistoricalAnchorStates::new(Vec::new()).unwrap(),
            tenq_caches: TenQExecutionCaches::default(),
            evidence: None,
        }
    }

    fn executed(&self) -> ExecutedPrefix {
        execute_prefix(PrefixInputs {
            rules: self.profile.into(),
            predecessor: self.predecessor(),
            predecessor_epoch_state: &self.epoch_state,
            predecessor_stake: &self.stake,
            queue: &self.queue,
            anchors: &self.anchors,
            work: self.work(),
            reader: &self.nodes,
            timings: None,
            workers: 1,
            before_execute: None,
        })
        .unwrap()
    }

    fn produce<'a>(
        &'a self,
        execution: PrefixExecution<'a, Nodes>,
        predecessor: ResolvedFinalizedState,
        epoch_state: EpochState,
        stake: PosState,
    ) -> Result<ProducedCut, ProducedCutError> {
        let bundle = self.genesis.bundle();
        produce_cut(CutInputs {
            rules: self.profile.into(),
            predecessor,
            predecessor_daa: bundle.daa_state(),
            predecessor_emission: bundle.emission_state(),
            predecessor_accounting: bundle.emission_accounting(),
            predecessor_settlement: genesis_settlement(self.profile),
            stake_payouts: StakePayouts::default(),
            predecessor_epoch_state: epoch_state,
            predecessor_stake: stake,
            predecessor_priority: crate::canonical_genesis_proposer_priority_state(&self.committee)
                .unwrap(),
            outgoing_committee: &self.committee,
            incoming_committee: &self.committee,
            parent_precommit_receipt: ParentPrecommitReceipt::not_sampled(),
            transition_proof: CutTransitionProof::ordinary(),
            availability_outcome_id: Hash384([240; 48]),
            availability_certificate_id: Hash384([241; 48]),
            queue: &self.queue,
            predecessor_availability_queue: &self.availability_queue,
            availability_admitted: &[],
            availability_queue: &self.availability_queue,
            anchors: &self.anchors,
            execution,
            registrations: Vec::new(),
            private: None,
            reader: &self.nodes,
        })
    }

    fn produce_on_genesis<'a>(
        &'a self,
        execution: PrefixExecution<'a, Nodes>,
    ) -> Result<ProducedCut, ProducedCutError> {
        self.produce(
            execution,
            self.predecessor(),
            self.epoch_state.clone(),
            self.stake.clone(),
        )
    }
}

#[test]
fn a_cut_from_its_executed_prefix_equals_one_that_runs_the_prefix() {
    let fixture = Fixture::new();
    let direct = fixture
        .produce_on_genesis(PrefixExecution::Run(fixture.work()))
        .unwrap();
    let executed = fixture.executed();
    let precomputed = fixture
        .produce_on_genesis(PrefixExecution::Executed(&executed))
        .unwrap();
    assert_eq!(direct, precomputed);
    // A later view on the same predecessor gets the same cut from the same prefix.
    let again = fixture
        .produce_on_genesis(PrefixExecution::Executed(&executed))
        .unwrap();
    assert_eq!(direct, again);
}

#[test]
fn a_prefix_serves_only_the_inputs_it_ran_on() {
    let fixture = Fixture::new();
    let executed = fixture.executed();
    let first = fixture
        .produce_on_genesis(PrefixExecution::Run(fixture.work()))
        .unwrap();
    let successor = ResolvedFinalizedState::new(
        fixture.profile.into(),
        FinalizedHead::from_candidate(first.candidate),
        first.candidate.state(),
    )
    .unwrap();
    let refused = [
        fixture.produce(
            PrefixExecution::Executed(&executed),
            successor,
            fixture.epoch_state.clone(),
            fixture.stake.clone(),
        ),
        fixture.produce(
            PrefixExecution::Executed(&executed),
            fixture.predecessor(),
            EpochState::empty(),
            fixture.stake.clone(),
        ),
        fixture.produce(
            PrefixExecution::Executed(&executed),
            fixture.predecessor(),
            fixture.epoch_state.clone(),
            PosState::empty(),
        ),
    ];
    for result in refused {
        assert!(
            matches!(result, Err(ProducedCutError::ExecutedPrefixMismatch)),
            "{result:?}"
        );
    }
}
