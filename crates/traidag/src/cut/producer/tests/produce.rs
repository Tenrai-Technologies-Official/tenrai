use super::*;

pub(super) fn hash(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

pub(super) fn target(value: u8) -> Target {
    let mut bytes = [0_u8; 32];
    bytes[31] = value;
    Target::from_be_bytes(bytes).unwrap()
}

pub(super) fn profile() -> ConsensusProfile {
    ConsensusProfile::for_network(
        Network::Development,
        NetworkIdentity {
            chain_id: hash(1),
            work_profile_id: hash(2),
            registration_profile_id: hash(3),
            controller_segment_id: hash(4),
            initial_target: target(1),
            pow_limit: target(2),
        },
    )
    .unwrap()
}

pub(super) fn genesis_settlement(profile: ConsensusProfile) -> crate::SettlementStateRecord {
    crate::SettlementState::empty(crate::SettlementLimits::from_profile(profile).unwrap(), 0)
        .unwrap()
        .record()
}

pub(super) fn lock(marker: u8) -> SpendLock {
    SpendLock::key_mldsa65([marker; 40]).unwrap()
}

pub(super) fn sampled_parent_precommit_receipt() -> ParentPrecommitReceipt {
    ParentPrecommitReceipt::sampled(
        Certificate::new(
            VoteBody::new(hash(90), 1, hash(91), 0, 0, VotePhase::Precommit, hash(92)),
            vec![CertificateSignature {
                signer_index: 0,
                signature: [93; ML_DSA65_SIGNATURE_BYTES],
            }],
        )
        .unwrap(),
        1,
    )
    .unwrap()
}

/// Height zero plus the node store every later read goes through.
pub(super) fn genesis() -> (ConsensusProfile, crate::GenesisState, Nodes) {
    let profile = profile();
    let developer = profile.emission().developer_allocation_atoms();
    let self_bond = profile.stake_admission_policy().minimum_self_bond_atoms();
    let allocations = GenesisAllocationManifest::new(
        profile.emission(),
        vec![
            GenesisAllocation::new(lock(5), self_bond).unwrap(),
            GenesisAllocation::new(lock(6), developer - self_bond).unwrap(),
        ],
    )
    .unwrap();
    let bonded = allocations
        .allocations()
        .iter()
        .position(|allocation| allocation.amount == self_bond)
        .unwrap();
    let validators = vec![GenesisValidator {
        validator_id: hash(8),
        owner_lock: lock(5),
        reward_lock: lock(7),
        consensus_public_key: MlDsa65KeygenSeed::from_bytes([9; 32])
            .public_key()
            .to_bytes(),
        endpoint: crate::test_support::validator_endpoint(9),
        self_bond_allocation: bonded,
        commission_bps: 100,
    }];
    let state = build_genesis_state(profile, &allocations, &validators).unwrap();

    let mut nodes = Nodes::default();
    for (id, bytes) in state.nodes() {
        nodes.nodes.insert(*id, bytes.clone());
    }
    for (id, bytes) in state.bundle().epoch_state_nodes() {
        nodes.nodes.insert(id, bytes.to_vec());
    }
    (profile, state, nodes)
}

#[test]
fn an_empty_cut_advances_height_and_leaves_work_state_untouched() {
    let (profile, genesis_state, nodes) = genesis();
    let bundle = genesis_state.bundle();
    let predecessor = bundle.resolved_state(profile).unwrap();
    let committee = bundle.committee(profile).unwrap();
    let queue = RegistrationQueue::default();
    let availability_queue = AvailabilityQueue::default();
    let artifacts = WorkArtifacts::default();
    let anchors = crate::FinalizedAnchorIndex::new(profile.execution_rules().chain_id()).unwrap();
    let epoch_state = EpochState::empty()
        .apply(bundle.epoch_state_update())
        .unwrap();
    let stake = PosState::from_roots(
        bundle.state().validator_registry_root(),
        bundle.state().stake_state_root(),
        bundle.state().pending_exit_root(),
    )
    .unwrap();
    let priority = crate::canonical_genesis_proposer_priority_state(&committee).unwrap();

    let produced = produce_cut(CutInputs {
        rules: profile.into(),
        predecessor,
        predecessor_daa: bundle.daa_state(),
        predecessor_emission: bundle.emission_state(),
        predecessor_accounting: bundle.emission_accounting(),
        predecessor_settlement: genesis_settlement(profile),
        stake_payouts: StakePayouts::default(),
        predecessor_epoch_state: epoch_state,
        predecessor_stake: stake,
        predecessor_priority: priority,
        outgoing_committee: &committee,
        incoming_committee: &committee,
        parent_precommit_receipt: ParentPrecommitReceipt::not_sampled(),
        transition_proof: CutTransitionProof::ordinary(),
        availability_outcome_id: Hash384([240; 48]),
        availability_certificate_id: Hash384([241; 48]),
        queue: &queue,
        predecessor_availability_queue: &availability_queue,
        availability_admitted: &[],
        availability_queue: &availability_queue,
        anchors: &anchors,
        execution: PrefixExecution::Run(PrefixWork {
            artifacts: &artifacts,
            historical: HistoricalAnchorStates::new(Vec::new()).unwrap(),
            tenq_caches: TenQExecutionCaches::default(),
            evidence: None,
        }),
        registrations: Vec::new(),
        private: None,
        reader: &nodes,
    })
    .unwrap();

    let commitment = produced.candidate.commitment();
    assert_eq!(commitment.height(), 1);
    assert_eq!(
        commitment.pacing_slot(),
        predecessor.head().pacing_slot() + 1
    );
    assert_eq!(commitment.previous_cut_id(), predecessor.head().cut_id());
    assert_eq!(commitment.chain_id(), profile.execution_rules().chain_id());
    assert_eq!(commitment.params_hash(), profile.params_hash());
    assert_eq!(
        commitment.parent_precommit_receipt_id(),
        ParentPrecommitReceipt::not_sampled().id()
    );
    assert_eq!(
        produced.parent_precommit_receipt,
        ParentPrecommitReceipt::not_sampled()
    );

    let state = produced.candidate.state();
    let previous = bundle.state();
    assert_eq!(state.utxo(), previous.utxo(), "no work, no value movement");
    assert_eq!(
        state.validator_registry_root(),
        previous.validator_registry_root()
    );
    assert_eq!(state.block_status_root(), previous.block_status_root());
    assert_eq!(state.queue_root(), previous.queue_root());
    assert_ne!(
        state.emission_root(),
        previous.emission_root(),
        "one schedule step"
    );
    assert_ne!(state.daa_root(), previous.daa_root(), "one controller step");
    assert!(produced.work_ids.is_empty());
    assert_ne!(
        state.settlement_root(),
        previous.settlement_root(),
        "the cut schedules this height's anchor"
    );
    assert!(
        !produced.state_nodes.is_empty(),
        "the scheduled anchor is an authenticated write"
    );
    assert!(produced.paid.is_empty(), "no work, no reward");
}

#[test]
fn a_cut_on_genesis_carries_no_parent_precommits() {
    let (profile, genesis_state, nodes) = genesis();
    let bundle = genesis_state.bundle();
    let predecessor = bundle.resolved_state(profile).unwrap();
    let committee = bundle.committee(profile).unwrap();
    let queue = RegistrationQueue::default();
    let availability_queue = AvailabilityQueue::default();
    let artifacts = WorkArtifacts::default();
    let anchors = FinalizedAnchorIndex::new(profile.execution_rules().chain_id()).unwrap();
    let epoch_state = EpochState::empty()
        .apply(bundle.epoch_state_update())
        .unwrap();
    let stake = PosState::from_roots(
        bundle.state().validator_registry_root(),
        bundle.state().stake_state_root(),
        bundle.state().pending_exit_root(),
    )
    .unwrap();
    let priority = crate::canonical_genesis_proposer_priority_state(&committee).unwrap();

    assert!(matches!(
        produce_cut(CutInputs {
            rules: profile.into(),
            predecessor,
            predecessor_daa: bundle.daa_state(),
            predecessor_emission: bundle.emission_state(),
            predecessor_accounting: bundle.emission_accounting(),
            predecessor_settlement: genesis_settlement(profile),
            stake_payouts: StakePayouts::default(),
            predecessor_epoch_state: epoch_state,
            predecessor_stake: stake,
            predecessor_priority: priority,
            outgoing_committee: &committee,
            incoming_committee: &committee,
            parent_precommit_receipt: sampled_parent_precommit_receipt(),
            transition_proof: CutTransitionProof::ordinary(),
            availability_outcome_id: Hash384([240; 48]),
            availability_certificate_id: Hash384([241; 48]),
            queue: &queue,
            predecessor_availability_queue: &availability_queue,
            availability_admitted: &[],
            availability_queue: &availability_queue,
            anchors: &anchors,
            execution: PrefixExecution::Run(PrefixWork {
                artifacts: &artifacts,
                historical: HistoricalAnchorStates::new(Vec::new()).unwrap(),
                tenq_caches: TenQExecutionCaches::default(),
                evidence: None,
            }),
            registrations: Vec::new(),
            private: None,
            reader: &nodes,
        }),
        Err(ProducedCutError::AttendanceTransition(
            crate::pos::AttendanceTransitionError::GenesisCertificate
        ))
    ));
}

#[test]
fn a_cut_rejects_accounting_outside_its_committed_value_domains() {
    let (profile, genesis_state, nodes) = genesis();
    let bundle = genesis_state.bundle();
    let predecessor = bundle.resolved_state(profile).unwrap();
    let committee = bundle.committee(profile).unwrap();
    let queue = RegistrationQueue::default();
    let availability_queue = AvailabilityQueue::default();
    let artifacts = WorkArtifacts::default();
    let anchors = crate::FinalizedAnchorIndex::new(profile.execution_rules().chain_id()).unwrap();
    let epoch_state = EpochState::empty()
        .apply(bundle.epoch_state_update())
        .unwrap();
    let stake = PosState::from_roots(
        bundle.state().validator_registry_root(),
        bundle.state().stake_state_root(),
        bundle.state().pending_exit_root(),
    )
    .unwrap();
    let priority = crate::canonical_genesis_proposer_priority_state(&committee).unwrap();

    let mut bytes = *bundle.emission_accounting().as_bytes();
    let offset = crate::economics::accounting::minted_offset();
    let minted = u128::from_be_bytes(bytes[offset..offset + 16].try_into().unwrap());
    bytes[offset..offset + 16].copy_from_slice(&minted.checked_add(1).unwrap().to_be_bytes());
    let accounting = crate::EmissionAccountingRecord::from_bytes(&bytes).unwrap();

    let result = produce_cut(CutInputs {
        rules: profile.into(),
        predecessor,
        predecessor_daa: bundle.daa_state(),
        predecessor_emission: bundle.emission_state(),
        predecessor_accounting: accounting,
        predecessor_settlement: genesis_settlement(profile),
        stake_payouts: StakePayouts::default(),
        predecessor_epoch_state: epoch_state,
        predecessor_stake: stake,
        predecessor_priority: priority,
        outgoing_committee: &committee,
        incoming_committee: &committee,
        parent_precommit_receipt: ParentPrecommitReceipt::not_sampled(),
        transition_proof: CutTransitionProof::ordinary(),
        availability_outcome_id: Hash384([240; 48]),
        availability_certificate_id: Hash384([241; 48]),
        queue: &queue,
        predecessor_availability_queue: &availability_queue,
        availability_admitted: &[],
        availability_queue: &availability_queue,
        anchors: &anchors,
        execution: PrefixExecution::Run(PrefixWork {
            artifacts: &artifacts,
            historical: HistoricalAnchorStates::new(Vec::new()).unwrap(),
            tenq_caches: TenQExecutionCaches::default(),
            evidence: None,
        }),
        registrations: Vec::new(),
        private: None,
        reader: &nodes,
    });

    assert!(matches!(
        result,
        Err(ProducedCutError::EmissionAccounting(
            crate::EmissionAccountingError::ValueDomainMismatch
        ))
    ));
}

#[test]
fn the_same_inputs_always_produce_the_same_candidate() {
    let (profile, genesis_state, nodes) = genesis();
    let bundle = genesis_state.bundle();
    let committee = bundle.committee(profile).unwrap();
    let queue = RegistrationQueue::default();
    let availability_queue = AvailabilityQueue::default();
    let artifacts = WorkArtifacts::default();
    let anchors = crate::FinalizedAnchorIndex::new(profile.execution_rules().chain_id()).unwrap();
    let epoch_state = EpochState::empty()
        .apply(bundle.epoch_state_update())
        .unwrap();
    let stake = PosState::from_roots(
        bundle.state().validator_registry_root(),
        bundle.state().stake_state_root(),
        bundle.state().pending_exit_root(),
    )
    .unwrap();
    let priority = crate::canonical_genesis_proposer_priority_state(&committee).unwrap();

    let build = |priority: ProposerPriorityState| {
        produce_cut(CutInputs {
            rules: profile.into(),
            predecessor: bundle.resolved_state(profile).unwrap(),
            predecessor_daa: bundle.daa_state(),
            predecessor_emission: bundle.emission_state(),
            predecessor_accounting: bundle.emission_accounting(),
            predecessor_settlement: genesis_settlement(profile),
            stake_payouts: StakePayouts::default(),
            predecessor_epoch_state: epoch_state.clone(),
            predecessor_stake: stake.clone(),
            predecessor_priority: priority,
            outgoing_committee: &committee,
            incoming_committee: &committee,
            parent_precommit_receipt: ParentPrecommitReceipt::not_sampled(),
            transition_proof: CutTransitionProof::ordinary(),
            availability_outcome_id: Hash384([240; 48]),
            availability_certificate_id: Hash384([241; 48]),
            queue: &queue,
            predecessor_availability_queue: &availability_queue,
            availability_admitted: &[],
            availability_queue: &availability_queue,
            anchors: &anchors,
            execution: PrefixExecution::Run(PrefixWork {
                artifacts: &artifacts,
                historical: HistoricalAnchorStates::new(Vec::new()).unwrap(),
                tenq_caches: TenQExecutionCaches::default(),
                evidence: None,
            }),
            registrations: Vec::new(),
            private: None,
            reader: &nodes,
        })
        .unwrap()
    };

    let first = build(priority.clone());
    let second = build(priority);
    assert_eq!(first.candidate.id(), second.candidate.id());
    assert_eq!(
        first.candidate.state().root(),
        second.candidate.state().root()
    );
}

#[test]
fn an_opening_pool_pins_its_predecessor_state() {
    let (profile, genesis_state, nodes) = genesis();
    let bundle = genesis_state.bundle();
    let predecessor = bundle.resolved_state(profile).unwrap();
    let settlement =
        crate::SettlementState::empty(crate::SettlementLimits::from_profile(profile).unwrap(), 0)
            .unwrap();
    let first = stake_phase(
        profile,
        1,
        predecessor,
        &settlement,
        &nodes,
        0,
        &StakePayouts::default(),
    )
    .unwrap();
    assert!(first.opens_pool);
    assert_eq!(first.income_interval, 0);
    assert_eq!(first.source_height, predecessor.state().height());
    assert_eq!(first.source_state_root, predecessor.state().root());
}

#[test]
fn stake_pool_income_includes_the_stake_fee_share() {
    assert_eq!(stake_pool_income(700, 300).unwrap(), 1_000);
    assert!(matches!(
        stake_pool_income(u128::MAX, 1),
        Err(ProducedCutError::StakeArithmetic)
    ));
}

#[test]
fn a_slash_tombstone_suppresses_the_matching_stake_share() {
    let profile = profile();
    let mut nodes = Nodes::default();
    let validator_id = hash(21);
    let position_id = hash(22);
    let index =
        crate::pos::initial_validator_position_index_update(&nodes, validator_id, position_id, 2)
            .unwrap();
    let position_index_root = index.root();
    for (id, bytes) in index.nodes() {
        nodes.nodes.insert(id, bytes.to_vec());
    }

    let mut settlement =
        crate::SettlementState::empty(crate::SettlementLimits::from_profile(profile).unwrap(), 0)
            .unwrap();
    let forfeiture = SlashForfeitureRecord::new(
        validator_id,
        position_id,
        hash(23),
        1,
        2,
        10,
        position_index_root,
        1,
        500,
    )
    .unwrap();
    let update = settlement
        .record_slash_forfeiture(&nodes, forfeiture)
        .unwrap();
    for (id, bytes) in update.nodes() {
        nodes.nodes.insert(id, bytes);
    }
    settlement = settlement.apply(&update).unwrap();

    let share = StakeShare::new(validator_id, position_id, lock(4), 500, 100, true);
    assert!(matches!(
        super::super::settlement::stake_share_is_forfeited(&settlement, &nodes, share),
        Ok(true)
    ));

    let unrelated = StakeShare::new(validator_id, hash(24), lock(4), 500, 100, true);
    assert!(matches!(
        super::super::settlement::stake_share_is_forfeited(&settlement, &nodes, unrelated),
        Err(ProducedCutError::SlashForfeiturePhase)
    ));
}
