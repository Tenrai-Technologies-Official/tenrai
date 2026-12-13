use super::*;

#[derive(Clone, Copy)]
pub(super) struct ProfileParts {
    pub(super) execution_rules: ExecutionRules,
    pub(super) operating_work: OperatingWorkProfile,
    pub(super) daa: DaaParameters,
    pub(super) admission: AdmissionCapacityProfile,
    pub(super) queue: QueueLimits,
    pub(super) execution: ExecutionLimits,
    pub(super) committee: CommitteeLimits,
    pub(super) emission: EmissionPolicy,
    pub(super) stake_admission: StakeAdmissionPolicy,
    pub(super) registration_window_version: u16,
    pub(super) controller_segment_id: Hash384,
}

pub(super) fn target(value: u8) -> Target {
    let mut bytes = [0_u8; 32];
    bytes[31] = value;
    Target::from_be_bytes(bytes).unwrap()
}

pub(super) fn parts() -> ProfileParts {
    parts_for(Network::Development, OperatingWorkProfile::release())
}

pub(super) fn parts_for(network: Network, operating_work: OperatingWorkProfile) -> ProfileParts {
    let admission = canonical::admission(Hash384([3; 48]), operating_work).unwrap();
    ProfileParts {
        execution_rules: execution_rules(network, Hash384([4; 48])),
        operating_work,
        daa: operating_work.daa_parameters(target(1), target(2)).unwrap(),
        admission,
        queue: canonical::queue_limits(admission),
        execution: canonical::execution_limits(operating_work),
        committee: canonical::committee(network),
        emission: canonical::emission(network).unwrap(),
        stake_admission: StakeAdmissionPolicy::tenrai(),
        registration_window_version: REGISTRATION_WINDOW_VERSION,
        controller_segment_id: Hash384([5; 48]),
    }
}

pub(super) fn replace_registration_limits(
    profile: &mut ProfileParts,
    registration: RegistrationBatchLimits,
) {
    profile.admission = AdmissionCapacityProfile::new(
        profile.admission.profile_id(),
        registration,
        profile.admission.queue_limits(),
        profile.admission.maximum_block(),
    )
    .unwrap();
}

#[test]
fn native_swap_predicates_bind_protocol_two_identity_and_leave_v1_unchanged() {
    let mut profile = parts().build().unwrap();
    let alternate = |profile: ConsensusProfile| {
        profile.params_hash_with_native_rules(
            profile.hashed_rule_versions(),
            native_lock_rules_digest(64),
            reward_burn_rules_digest(1),
        )
    };
    assert_eq!(profile.execution_rules.protocol_version(), 2);
    assert_ne!(profile.params_hash(), alternate(profile));
    let rules = profile.execution_rules;
    profile.execution_rules = ExecutionRules::new(
        crate::ExecutionIdentity::new(
            rules.network(),
            rules.chain_id(),
            1,
            rules.tenq_profile(),
            rules.work_profile_id(),
        ),
        rules.ledger(),
        rules.work_body(),
        rules.work_mass(),
    )
    .unwrap();
    assert_eq!(profile.params_hash(), alternate(profile));
}

#[test]
fn reward_burn_semantics_bind_protocol_two_identity_and_leave_v1_unchanged() {
    let mut profile = parts().build().unwrap();
    let alternate = |profile: ConsensusProfile| {
        profile.params_hash_with_native_rules(
            profile.hashed_rule_versions(),
            native_lock_rules_digest(tenrai_primitives::HTLC_PREIMAGE_BYTES as u16),
            reward_burn_rules_digest(2),
        )
    };
    assert_eq!(profile.execution_rules.protocol_version(), 2);
    assert_ne!(profile.params_hash(), alternate(profile));
    let rules = profile.execution_rules;
    profile.execution_rules = ExecutionRules::new(
        crate::ExecutionIdentity::new(
            rules.network(),
            rules.chain_id(),
            1,
            rules.tenq_profile(),
            rules.work_profile_id(),
        ),
        rules.ledger(),
        rules.work_body(),
        rules.work_mass(),
    )
    .unwrap();
    assert_eq!(profile.params_hash(), alternate(profile));
}

#[test]
fn profile_hash_binds_every_profile_family() {
    let baseline = parts();
    let expected = baseline.build().unwrap().params_hash();

    let mut changed = baseline;
    changed.execution_rules = execution_rules(Network::Development, Hash384([6; 48]));
    assert_ne!(changed.build().unwrap().params_hash(), expected);

    let mut changed = baseline;
    changed.daa = changed
        .operating_work
        .daa_parameters(target(1), target(3))
        .unwrap();
    assert_ne!(changed.build().unwrap().params_hash(), expected);

    let mut changed = baseline;
    changed.admission = AdmissionCapacityProfile::new(
        Hash384([7; 48]),
        changed.admission.registration_limits(),
        changed.admission.queue_limits(),
        changed.admission.maximum_block(),
    )
    .unwrap();
    assert_ne!(changed.build().unwrap().params_hash(), expected);

    let mut changed = baseline;
    changed.execution.max_logical_mass += 1;
    assert_ne!(changed.build().unwrap().params_hash(), expected);

    let mut changed = baseline;
    changed.committee.required_coverage_bps = 8_001;
    assert_ne!(changed.build().unwrap().params_hash(), expected);

    let profile = baseline.build().unwrap();
    let changed = ConsensusProfile {
        emission: EmissionPolicy::new(EmissionPolicyConfig {
            total_supply_atoms: profile.emission.total_supply_atoms(),
            developer_allocation_atoms: profile.emission.developer_allocation_atoms(),
            emission_budget_atoms: profile.emission.emission_budget_atoms(),
            initial_subsidy_atoms: profile.emission.initial_subsidy_atoms(),
            reduction_interval_heights: profile.emission.reduction_interval_heights(),
            reduction_numerator: profile.emission.reduction_numerator(),
            reduction_denominator: profile.emission.reduction_denominator(),
            work_share_numerator: 2,
            stake_share_numerator: 2,
            share_denominator: 4,
        })
        .unwrap(),
        ..profile
    };
    assert_ne!(changed.params_hash(), expected);

    let mut changed = baseline;
    changed.stake_admission = StakeAdmissionPolicy::new(2, 1, 0, 1_000, 10).unwrap();
    assert_ne!(changed.build().unwrap().params_hash(), expected);

    let policy = baseline.stake_admission;
    let mut changed = baseline;
    changed.stake_admission = StakeAdmissionPolicy::new(
        policy.minimum_self_bond_atoms(),
        policy.minimum_delegation_atoms(),
        policy.minimum_validator_commission_bps(),
        policy.maximum_validator_commission_bps(),
        1,
    )
    .unwrap();
    assert_ne!(changed.build().unwrap().params_hash(), expected);

    let mut changed = baseline;
    changed.controller_segment_id = Hash384([8; 48]);
    assert_ne!(changed.build().unwrap().params_hash(), expected);
}

#[test]
fn v1_rule_set_matches_the_existing_consensus_bounds() {
    let rules = RuleSetParameters::v1();
    assert_eq!(rules.pos_rules_version(), crate::pos::POS_RULES_VERSION);
    assert_eq!(
        rules.attendance_rules_version(),
        crate::pos::ATTENDANCE_RULES_VERSION
    );
    assert_eq!(
        rules.commission_rules_version(),
        crate::pos::COMMISSION_RULES_VERSION
    );
    assert_eq!(
        rules.settlement_rules_version(),
        crate::SETTLEMENT_RULES_VERSION
    );
    assert_eq!(
        rules.settlement_limits_version(),
        crate::SETTLEMENT_LIMITS_VERSION
    );
    assert_eq!(
        rules.evidence_window_enforcement(),
        crate::pos::EVIDENCE_WINDOW_ENFORCEMENT
    );
    assert_eq!(
        rules.validator_heartbeat_grace_epochs(),
        crate::pos::VALIDATOR_HEARTBEAT_GRACE_EPOCHS
    );
    assert_eq!(
        rules.validator_jail_epochs(),
        crate::pos::VALIDATOR_JAIL_EPOCHS
    );
    assert_eq!(
        rules.validator_activation_delay_epochs(),
        crate::pos::VALIDATOR_ACTIVATION_DELAY_EPOCHS
    );
    assert_eq!(
        rules.max_stake_payout_records(),
        crate::MAX_STAKE_PAYOUT_RECORDS
    );
    assert_eq!(
        rules.max_open_settlement_anchors(),
        crate::MAX_OPEN_SETTLEMENT_ANCHORS
    );
    assert_eq!(
        rules.max_active_slash_forfeitures(),
        crate::MAX_ACTIVE_SLASH_FORFEITURES
    );
    assert_eq!(
        rules.max_slash_forfeiture_retirements_per_cut() as usize,
        crate::MAX_SLASH_FORFEITURE_RETIREMENTS_PER_CUT
    );
    assert_eq!(
        rules.max_equivocation_evidence_per_cut(),
        crate::MAX_EQUIVOCATION_EVIDENCE_PER_CUT
    );
    assert_eq!(
        rules.attendance_slots_per_epoch() as usize,
        crate::ATTENDANCE_SLOTS_PER_EPOCH
    );
    assert_eq!(
        rules.minimum_attendance_slots_per_epoch() as usize,
        crate::pos::MIN_ATTENDANCE_SLOTS_PER_EPOCH
    );
    assert_eq!(
        rules.validator_commission_step_bps(),
        crate::VALIDATOR_COMMISSION_STEP_BPS
    );
    assert_eq!(
        rules.for_committee(256).maximum_attendance_members() as usize,
        crate::pos::MAX_ATTENDANCE_MEMBERS
    );
    assert_eq!(
        rules.max_stake_positions() / rules.max_validator_records(),
        EpochSnapshotLimits::tenrai().max_positions_per_validator()
    );
}

#[test]
fn profile_hash_binds_the_validator_exit_rule_version() {
    let profile = parts().build().unwrap();
    assert_ne!(
        profile.params_hash(),
        profile.params_hash_for_test_with_pos_rules_version(0)
    );
}

#[test]
fn profile_hash_binds_the_attendance_rule_version() {
    let profile = parts().build().unwrap();
    assert_ne!(
        profile.params_hash(),
        profile.params_hash_for_test_with_attendance_rules_version(0)
    );
}

#[test]
fn profile_hash_binds_the_commission_rule_version() {
    let profile = parts().build().unwrap();
    assert_ne!(
        profile.params_hash(),
        profile.params_hash_for_test_with_commission_rules_version(0)
    );
}

#[test]
fn profile_hash_binds_the_settlement_payout_rule_version() {
    let profile = parts().build().unwrap();
    assert_ne!(
        profile.params_hash(),
        profile.params_hash_for_test_with_settlement_rules_version(0)
    );
}

#[test]
fn profile_hash_binds_the_validator_payout_group_bound() {
    let profile = parts().build().unwrap();
    assert_ne!(
        profile.params_hash(),
        profile.params_hash_for_test_with_max_positions_per_validator(
            profile
                .epoch_snapshot_limits()
                .max_positions_per_validator()
                - 1,
        )
    );
}

#[test]
fn public_profiles_pin_the_stake_admission_floors() {
    let mut profile = parts_for(Network::Testnet, OperatingWorkProfile::release());
    profile.stake_admission = StakeAdmissionPolicy::new(1, 1, 0, 1_000, 10).unwrap();
    assert_eq!(
        profile.build(),
        Err(ConsensusProfileError::PublicStakeAdmission)
    );

    let profile = parts().build().unwrap();
    assert_eq!(
        profile.stake_admission_policy(),
        StakeAdmissionPolicy::tenrai()
    );
}

#[test]
fn profile_rejects_mismatched_operating_limits() {
    let baseline = parts();

    let mut daa = baseline;
    daa.daa = DaaParameters::new(
        target(1),
        target(2),
        daa.daa.target_count_numerator(),
        daa.daa.target_count_denominator(),
        daa.daa.half_life_blocks() + 1,
    )
    .unwrap();
    assert_eq!(daa.build(), Err(ConsensusProfileError::DaaHalfLife));

    let mut registration = baseline;
    registration.admission = AdmissionCapacityProfile::new(
        registration.admission.profile_id(),
        RegistrationBatchLimits {
            blocks: registration.admission.registration_limits().blocks - 1,
            ..registration.admission.registration_limits()
        },
        registration.admission.queue_limits(),
        registration.admission.maximum_block(),
    )
    .unwrap();
    assert_eq!(
        registration.build(),
        Err(ConsensusProfileError::RegistrationBlockCap)
    );

    let mut queue = baseline;
    queue.queue.max_entries -= 1;
    assert_eq!(queue.build(), Err(ConsensusProfileError::QueueLimits));

    let mut execution = baseline;
    execution.execution.max_blocks -= 1;
    assert_eq!(
        execution.build(),
        Err(ConsensusProfileError::ExecutionBlockCap)
    );
}

#[test]
fn network_pins_the_operating_work_profile() {
    let release = OperatingWorkProfile::release();
    let testnet_100 = OperatingWorkProfile::testnet_100();

    assert!(parts_for(Network::Mainnet, release).build().is_ok());
    assert_eq!(
        parts_for(Network::Mainnet, testnet_100).build(),
        Err(ConsensusProfileError::MainnetOperatingProfile)
    );

    assert!(parts_for(Network::Testnet, release).build().is_ok());
    assert_eq!(
        parts_for(Network::Testnet, testnet_100).build(),
        Err(ConsensusProfileError::TestnetOperatingProfile)
    );

    assert!(parts_for(Network::Testnet100, testnet_100).build().is_ok());
    assert_eq!(
        parts_for(Network::Testnet100, release).build(),
        Err(ConsensusProfileError::Testnet100OperatingProfile)
    );

    assert!(parts_for(Network::Development, release).build().is_ok());
    let unknown = OperatingWorkProfile::from_params(consensus::ConsensusParams {
        cut_interval_millis: 3_000,
        registration_block_cap: 300,
        execution_block_cap: 300,
        ..consensus::DEVELOPMENT
    });
    assert_eq!(
        parts_for(Network::Development, unknown).build(),
        Err(ConsensusProfileError::DevelopmentOperatingProfile)
    );
}

#[test]
fn public_profiles_require_the_fixed_work_envelope() {
    let mut profile = parts_for(Network::Mainnet, OperatingWorkProfile::release());
    profile.execution_rules =
        execution_rules_with_transaction_capacity(Network::Mainnet, Hash384([4; 48]), 9);

    assert_eq!(
        profile.build(),
        Err(ConsensusProfileError::PublicWorkEnvelope)
    );
}

#[test]
fn public_networks_pin_the_certificate_size() {
    for network in [Network::Mainnet, Network::Testnet, Network::Testnet100] {
        let operating_work = if network == Network::Testnet100 {
            OperatingWorkProfile::testnet_100()
        } else {
            OperatingWorkProfile::release()
        };
        let baseline = parts_for(network, operating_work);
        assert!(baseline.build().is_ok());

        let mut wider = baseline;
        wider.committee.max_active_validators += 1;
        assert_eq!(
            wider.build(),
            Err(ConsensusProfileError::PublicCommitteeSize)
        );

        let mut narrower = baseline;
        narrower.committee.max_active_validators -= 1;
        assert_eq!(
            narrower.build(),
            Err(ConsensusProfileError::PublicCommitteeSize)
        );

        let mut coverage = baseline;
        coverage.committee.required_coverage_bps = 9_000;
        assert_eq!(
            coverage.build(),
            Err(ConsensusProfileError::PublicCommitteeCoverage)
        );
    }

    let mut development = parts_for(Network::Development, OperatingWorkProfile::release());
    development.committee.max_active_validators = 8;
    assert!(development.build().is_ok());
}

#[test]
fn public_work_payload_is_limited_to_one_kib() {
    assert_eq!(consensus::MAX_TRANSPARENT_PAYLOAD_BYTES, 1_024);
}

#[test]
fn frozen_stake_pools_have_time_to_drain_before_the_next_close() {
    assert!(stake_payouts_fit_between_closures(
        OperatingWorkProfile::release().accounting_interval_cuts(),
        EpochSnapshotLimits::tenrai().max_stake_positions(),
        EpochSnapshotLimits::tenrai().max_positions_per_validator(),
        RuleSetParameters::v1(),
    ));
    assert!(stake_payouts_fit_between_closures(
        3,
        crate::MAX_STAKE_PAYOUT_RECORDS,
        256,
        RuleSetParameters::v1(),
    ));
    assert!(!stake_payouts_fit_between_closures(
        2,
        crate::MAX_STAKE_PAYOUT_RECORDS,
        256,
        RuleSetParameters::v1(),
    ));
    assert!(!stake_payouts_fit_between_closures(
        3,
        999,
        333,
        RuleSetParameters::v1(),
    ));
    let oversized_validator = EpochSnapshotLimits::new(
        1,
        crate::MAX_STAKE_PAYOUT_RECORDS + 1,
        crate::MAX_STAKE_PAYOUT_RECORDS + 1,
        1,
    )
    .unwrap();
    assert_eq!(
        validate_stake_payout_capacity(
            OperatingWorkProfile::release(),
            oversized_validator,
            RuleSetParameters::v1(),
        ),
        Err(ConsensusProfileError::ValidatorPayoutGroupCapacity)
    );
}
