use super::*;

#[test]
fn a_stake_phase_cannot_close_or_pay_the_wrong_pool() {
    let mut phase = super::super::settlement::StakePhase {
        income_interval: 1,
        source_state_root: hash(1),
        source_height: 0,
        opens_pool: false,
        income_atoms: 0,
        closing: Some(StakePoolClosure {
            interval: 0,
            total_weight: 1,
            position_count: 1,
        }),
        payout_interval: None,
        payout_rule_set: None,
        payouts: Vec::new(),
        payout_positions: 0,
        settles_pool: None,
    };
    assert!(matches!(
        super::super::settlement::validate_stake_phase(&phase),
        Err(ProducedCutError::StakePoolCloseMismatch)
    ));

    phase.closing = Some(StakePoolClosure {
        interval: 1,
        total_weight: 1,
        position_count: 1,
    });
    phase.payout_interval = Some(0);
    phase.payout_rule_set = Some(tenrai_primitives::RuleSetParameters::v1());
    phase.payouts = vec![StakeShare::new(hash(1), hash(2), lock(3), 1, 100, true)];
    phase.payout_positions = 1;
    assert!(matches!(
        super::super::settlement::validate_stake_phase(&phase),
        Err(ProducedCutError::StakePayoutBoundaryMix)
    ));

    phase.closing = None;
    phase.settles_pool = Some(1);
    assert!(matches!(
        super::super::settlement::validate_stake_phase(&phase),
        Err(ProducedCutError::StakePayoutPoolMismatch)
    ));
}

#[test]
fn an_empty_pool_can_only_settle_as_its_own_final_payout() {
    let phase = super::super::settlement::StakePhase {
        income_interval: 1,
        source_state_root: hash(1),
        source_height: 0,
        opens_pool: false,
        income_atoms: 0,
        closing: None,
        payout_interval: Some(0),
        payout_rule_set: Some(tenrai_primitives::RuleSetParameters::v1()),
        payouts: Vec::new(),
        payout_positions: 1,
        settles_pool: Some(0),
    };
    assert!(super::super::settlement::validate_stake_phase(&phase).is_ok());

    let invalid = super::super::settlement::StakePhase {
        settles_pool: None,
        ..phase
    };
    assert!(matches!(
        super::super::settlement::validate_stake_phase(&invalid),
        Err(ProducedCutError::StakePayoutPoolMissing)
    ));
}

#[test]
fn a_stake_phase_cannot_exceed_its_source_payout_record_limit() {
    let rules = tenrai_primitives::RuleSetParameters::v1();
    let count = rules.max_stake_payout_records() as usize + 1;
    let phase = super::super::settlement::StakePhase {
        income_interval: 1,
        source_state_root: hash(1),
        source_height: 0,
        opens_pool: false,
        income_atoms: 0,
        closing: None,
        payout_interval: Some(0),
        payout_rule_set: Some(rules),
        payouts: vec![StakeShare::new(hash(1), hash(2), lock(3), 1, 100, true); count],
        payout_positions: u32::try_from(count).unwrap(),
        settles_pool: None,
    };

    assert!(matches!(
        super::super::settlement::validate_stake_phase(&phase),
        Err(ProducedCutError::StakePayoutRecordLimit)
    ));
}

#[test]
fn a_no_staker_interval_is_an_explicit_empty_close() {
    let phase = super::super::settlement::StakePhase {
        income_interval: 1,
        source_state_root: hash(1),
        source_height: 0,
        opens_pool: false,
        income_atoms: 7,
        closing: Some(StakePoolClosure {
            interval: 1,
            total_weight: 0,
            position_count: 0,
        }),
        payout_interval: None,
        payout_rule_set: None,
        payouts: Vec::new(),
        payout_positions: 0,
        settles_pool: None,
    };
    assert!(super::super::settlement::validate_stake_phase(&phase).is_ok());

    let invalid = super::super::settlement::StakePhase {
        closing: Some(StakePoolClosure {
            interval: 1,
            total_weight: 0,
            position_count: 1,
        }),
        ..phase
    };
    assert!(matches!(
        super::super::settlement::validate_stake_phase(&invalid),
        Err(ProducedCutError::StakePoolCloseMismatch)
    ));
}

/// The empty-node-store case exists so a missing read fails closed.
#[test]
fn a_cut_cannot_be_produced_without_the_predecessor_state_nodes() {
    let (profile, genesis_state, _) = genesis();
    let bundle = genesis_state.bundle();
    let committee = bundle.committee(profile).unwrap();
    let empty = Nodes::default();
    let queue = RegistrationQueue::default();
    let availability_queue = AvailabilityQueue::default();
    let artifacts = WorkArtifacts::default();
    let anchors = crate::FinalizedAnchorIndex::new(profile.execution_rules().chain_id()).unwrap();
    let stake = PosState::from_roots(
        bundle.state().validator_registry_root(),
        bundle.state().stake_state_root(),
        bundle.state().pending_exit_root(),
    )
    .unwrap();
    let priority = crate::canonical_genesis_proposer_priority_state(&committee).unwrap();

    let produced = produce_cut(CutInputs {
        rules: profile.into(),
        predecessor: bundle.resolved_state(profile).unwrap(),
        predecessor_daa: bundle.daa_state(),
        predecessor_emission: bundle.emission_state(),
        predecessor_accounting: bundle.emission_accounting(),
        predecessor_settlement: genesis_settlement(profile),
        stake_payouts: StakePayouts::default(),
        predecessor_epoch_state: EpochState::empty(),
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
        reader: &empty,
    });
    assert!(
        produced.is_err(),
        "a missing predecessor state node must not produce a cut"
    );
    let _ = MemoryNodeStore::default();
}

#[test]
fn availability_selection_is_bound_inside_the_consensus_core() {
    let (profile, genesis_state, _) = genesis();
    let bundle = genesis_state.bundle();
    let predecessor = bundle.resolved_state(profile).unwrap();
    let anchor = derive_finalized_anchor(profile.into(), predecessor, bundle.daa_state()).unwrap();
    let mut anchors = FinalizedAnchorIndex::new(profile.execution_rules().chain_id()).unwrap();
    anchors.restore(predecessor.head(), anchor).unwrap();

    let daa = bundle
        .daa_state()
        .state()
        .unwrap()
        .apply_finalized_cut(FinalizedDaaCut::new(
            1,
            profile.controller_segment_id(),
            profile.admission().profile_id(),
            RegistrationBatchUsage {
                blocks: 0,
                encoded_bytes: 0,
                logical_mass: 0,
                authorizations: 0,
            },
            PostCutQueueUsage {
                blocks: 0,
                encoded_bytes: 0,
            },
            &[],
        ))
        .unwrap()
        .0;
    let header = WorkHeader::new(
        profile.execution_rules().chain_id(),
        anchor.work_ref(),
        hash(31),
        hash(32),
        1,
        1,
        RewardLock::key_mldsa65([33; 40]).unwrap(),
        [34; 32],
        [35; 32],
    )
    .unwrap();
    let verified = crate::VerifiedWork::test_verified(TestVerifiedWork {
        block_id: header.block_id(),
        work_ref: header.work_ref(),
        anchor_height: anchor.finalized_height(),
        registration_profile_id: anchor.registration_profile_id(),
        registration_not_before: None,
        encoded_bytes: 1,
        logical_mass: 1,
        authorizations: 1,
    });
    let entry =
        AvailabilityQueueEntry::new(AvailabilityDescriptor::from_verified(verified).unwrap(), 1)
            .unwrap();
    let predecessor_availability =
        AvailabilityQueue::build(vec![entry], profile.availability_queue_limits()).unwrap();
    let queue = RegistrationQueue::default();
    let availability_anchors = crate::AvailabilityAnchors::new(vec![
        crate::AvailabilityAnchor::new(
            anchor.work_ref(),
            anchor.finalized_height(),
            anchor.registration_profile_id(),
            anchor.registration_window_heights(),
        )
        .unwrap(),
    ])
    .unwrap();
    let expected = AvailabilityTransition::from_entries(
        &predecessor_availability,
        AvailabilitySelectionContext {
            height: 2,
            previous_cut_id: hash(36),
            anchors: &availability_anchors,
            daa: &daa,
            retained_queue: queue.entries(),
            registration_limits: profile.admission().registration_limits(),
            queue_limits: profile.queue_limits(),
        },
        Vec::new(),
        profile.availability_queue_limits(),
        profile.availability_batch_limits(),
    )
    .unwrap();
    let registration = WorkRegistration {
        registered: RegisteredWork::test_registered(TestRegisteredWork {
            block_id: header.block_id(),
            work_ref: header.work_ref(),
            anchor_height: anchor.finalized_height(),
            registration_profile_id: anchor.registration_profile_id(),
            registration_height: 2,
            encoded_bytes: 1,
            logical_mass: 1,
            authorizations: 1,
        }),
        header,
    };

    let transition = canonical_availability_transition(
        profile,
        2,
        hash(36),
        daa,
        &queue,
        &predecessor_availability,
        &[],
        expected.post_queue(),
        &anchors,
        0,
    )
    .unwrap();
    assert!(
        verify_registration_selection(
            transition.selection(),
            std::slice::from_ref(&registration),
            2
        )
        .is_ok()
    );
    assert!(matches!(
        verify_registration_selection(transition.selection(), &[], 2),
        Err(ProducedCutError::AvailabilityRegistrationMismatch)
    ));

    let altered = WorkRegistration {
        registered: RegisteredWork::test_registered(TestRegisteredWork {
            encoded_bytes: 2,
            ..TestRegisteredWork {
                block_id: registration.registered.block_id(),
                work_ref: registration.registered.work_ref(),
                anchor_height: registration.registered.anchor_height(),
                registration_profile_id: registration.registered.registration_profile_id(),
                registration_height: 2,
                encoded_bytes: 1,
                logical_mass: 1,
                authorizations: 1,
            }
        }),
        header: registration.header.clone(),
    };
    assert!(matches!(
        verify_registration_selection(transition.selection(), &[altered], 2),
        Err(ProducedCutError::AvailabilityRegistrationMismatch)
    ));
    assert!(matches!(
        canonical_availability_transition(
            profile,
            2,
            hash(36),
            daa,
            &queue,
            &predecessor_availability,
            &[],
            &predecessor_availability,
            &anchors,
            0,
        ),
        Err(ProducedCutError::AvailabilityTransitionMismatch)
    ));
}
