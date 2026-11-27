use super::*;

#[test]
fn testnet100_budgets_cover_the_registration_cap_in_full_blocks() {
    let baseline = parts_for(Network::Testnet100, OperatingWorkProfile::testnet_100());
    let registration = baseline.admission.registration_limits();
    let work_body = baseline.execution_rules.work_body();
    let maximum_block = baseline.admission.maximum_block();
    assert_eq!(work_body.max_body_bytes, consensus::WORK_BODY_BYTES);
    assert_eq!(work_body.max_transactions, consensus::WORK_TRANSACTIONS);
    assert_eq!(work_body.max_authorizations, consensus::WORK_AUTHORIZATIONS);
    assert_eq!(
        work_body.max_transparent_payload_bytes,
        consensus::MAX_TRANSPARENT_PAYLOAD_BYTES
    );
    assert_eq!(
        baseline.execution_rules.work_mass().max_payload_mass,
        consensus::WORK_PAYLOAD_MASS
    );
    assert_eq!(
        maximum_block.encoded_bytes,
        consensus::WORK_BODY_BYTES as u64
    );
    assert_eq!(maximum_block.logical_mass, consensus::WORK_PAYLOAD_MASS);
    assert_eq!(maximum_block.authorizations, consensus::WORK_AUTHORIZATIONS);
    assert_eq!(registration.encoded_bytes, 14_131_200);
    assert_eq!(registration.logical_mass, 28_800_000);
    assert_eq!(registration.authorizations, 3_000);
    assert_eq!(baseline.execution.max_encoded_bytes, 14_131_200);
    assert_eq!(baseline.execution.max_logical_mass, 28_800_000);
    assert_eq!(baseline.execution.max_authorizations, 3_000);
    assert_eq!(
        registration.encoded_bytes * 1_000
            / u64::from(baseline.operating_work.rate().target_cut_interval_millis()),
        9_420_800
    );
    assert_eq!(
        u64::from(consensus::WORK_AUTHORIZATIONS)
            * u64::from(
                baseline
                    .operating_work
                    .expected_work_per_cut()
                    .unwrap()
                    .ceil()
                    .unwrap()
            )
            * 1_000
            / u64::from(baseline.operating_work.rate().target_cut_interval_millis()),
        1_000
    );
    assert!(baseline.build().is_ok());

    let mut registration_bytes = baseline;
    replace_registration_limits(
        &mut registration_bytes,
        RegistrationBatchLimits {
            encoded_bytes: registration.encoded_bytes - 1,
            ..registration
        },
    );
    assert_eq!(
        registration_bytes.build(),
        Err(ConsensusProfileError::RegistrationResourceCapacity)
    );

    let mut registration_mass = baseline;
    replace_registration_limits(
        &mut registration_mass,
        RegistrationBatchLimits {
            logical_mass: registration.logical_mass - 1,
            ..registration
        },
    );
    assert_eq!(
        registration_mass.build(),
        Err(ConsensusProfileError::RegistrationResourceCapacity)
    );

    let mut registration_authorizations = baseline;
    replace_registration_limits(
        &mut registration_authorizations,
        RegistrationBatchLimits {
            authorizations: registration.authorizations - 1,
            ..registration
        },
    );
    assert_eq!(
        registration_authorizations.build(),
        Err(ConsensusProfileError::RegistrationResourceCapacity)
    );

    let mut execution_bytes = baseline;
    execution_bytes.execution.max_encoded_bytes -= 1;
    assert_eq!(
        execution_bytes.build(),
        Err(ConsensusProfileError::ExecutionResourceCapacity)
    );

    let mut execution_mass = baseline;
    execution_mass.execution.max_logical_mass -= 1;
    assert_eq!(
        execution_mass.build(),
        Err(ConsensusProfileError::ExecutionResourceCapacity)
    );

    let mut execution_authorizations = baseline;
    execution_authorizations.execution.max_authorizations -= 1;
    assert_eq!(
        execution_authorizations.build(),
        Err(ConsensusProfileError::ExecutionResourceCapacity)
    );
}

#[test]
fn maximum_block_accounting_must_match_work_validation() {
    let mut profile = parts_for(Network::Development, OperatingWorkProfile::release());
    profile.admission = AdmissionCapacityProfile::new(
        profile.admission.profile_id(),
        profile.admission.registration_limits(),
        profile.admission.queue_limits(),
        MaximumSingleBlock {
            authorizations: profile.admission.maximum_block().authorizations - 1,
            ..profile.admission.maximum_block()
        },
    )
    .unwrap();

    assert_eq!(
        profile.build(),
        Err(ConsensusProfileError::MaximumBlockLimits)
    );
}

#[test]
fn unbonding_delay_is_derived_once_from_the_active_daily_cut_interval() {
    let release = parts_for(Network::Mainnet, OperatingWorkProfile::release())
        .build()
        .unwrap();
    let testnet100 = parts_for(Network::Testnet100, OperatingWorkProfile::testnet_100())
        .build()
        .unwrap();

    assert_eq!(release.unbonding_policy().delay_finalized_cuts(), 345_600);
    assert_eq!(
        release.unbonding_policy().evidence_window_finalized_cuts(),
        34_560
    );
    assert_eq!(release.epoch_rules().cuts_per_epoch(), 34_560);
    assert_eq!(release.epoch_rules().key_rotation_delay_epochs(), 2);
    assert_eq!(release.epoch_snapshot_limits().max_validator_records(), 256);
    assert_eq!(
        testnet100.unbonding_policy().delay_finalized_cuts(),
        576_000
    );
    assert_eq!(
        testnet100
            .unbonding_policy()
            .evidence_window_finalized_cuts(),
        57_600
    );
    assert_eq!(testnet100.epoch_rules().cuts_per_epoch(), 57_600);
    assert_eq!(testnet100.epoch_rules().key_rotation_delay_epochs(), 2);

    let context = StakeExecutionContext::from_profile(release, 34_560).unwrap();
    assert_eq!(
        context.rules(),
        PaymentRules::from_execution_rules(release.execution_rules())
    );
    assert_eq!(
        context.stake_admission_policy(),
        release.stake_admission_policy()
    );
    assert_eq!(context.pending_key_activation_epoch(), 3);
    assert_eq!(context.validator_activation_epoch(), 3);
}

#[test]
fn unbonding_delay_covers_exposure_and_open_pool_settlement() {
    let epoch = EpochRules::new(3, 2).unwrap();
    let work = OperatingWorkProfile::release();
    let snapshot = EpochSnapshotLimits::tenrai();
    let settlement_delay = work
        .accounting_interval_cuts()
        .checked_add(
            crate::settlement::stake_payout_drain_cuts(
                snapshot.max_stake_positions(),
                snapshot.max_positions_per_validator(),
                RuleSetParameters::v1().max_stake_payout_records(),
            )
            .unwrap(),
        )
        .unwrap();
    assert_eq!(
        validate_unbonding_safety(
            UnbondingPolicy::new(settlement_delay - 1, 34_560).unwrap(),
            epoch,
            work,
            snapshot,
            RuleSetParameters::v1(),
        ),
        Err(ConsensusProfileError::UnbondingSafetyWindow)
    );
    assert!(
        validate_unbonding_safety(
            UnbondingPolicy::new(settlement_delay, 34_560).unwrap(),
            epoch,
            work,
            snapshot,
            RuleSetParameters::v1(),
        )
        .is_ok()
    );
}

#[test]
fn evidence_window_can_drain_the_live_validator_bound() {
    let epoch = EpochRules::new(3, 2).unwrap();
    let work = OperatingWorkProfile::release();
    let snapshot = EpochSnapshotLimits::tenrai();
    let required = u64::from(snapshot.max_validator_records()).div_ceil(u64::from(
        RuleSetParameters::v1().max_equivocation_evidence_per_cut(),
    ));
    let safe_delay = work
        .accounting_interval_cuts()
        .checked_add(
            crate::settlement::stake_payout_drain_cuts(
                snapshot.max_stake_positions(),
                snapshot.max_positions_per_validator(),
                RuleSetParameters::v1().max_stake_payout_records(),
            )
            .unwrap(),
        )
        .unwrap();

    assert_eq!(
        validate_unbonding_safety(
            UnbondingPolicy::new(required + 5, required - 1).unwrap(),
            epoch,
            work,
            snapshot,
            RuleSetParameters::v1(),
        ),
        Err(ConsensusProfileError::EvidenceWindowCapacity)
    );
    assert!(
        validate_unbonding_safety(
            UnbondingPolicy::new(safe_delay, required).unwrap(),
            epoch,
            work,
            snapshot,
            RuleSetParameters::v1(),
        )
        .is_ok()
    );
}

#[test]
fn profile_rejects_an_emission_interval_from_another_network_profile() {
    let mut profile = parts_for(Network::Testnet100, OperatingWorkProfile::testnet_100());
    profile.emission = EmissionPolicy::tenrai_release().unwrap();

    assert_eq!(
        profile.build(),
        Err(ConsensusProfileError::EmissionInterval)
    );
}

#[test]
fn profile_requires_the_first_registration_window_version() {
    let mut profile = parts();
    profile.registration_window_version = REGISTRATION_WINDOW_VERSION + 1;
    assert_eq!(
        profile.build(),
        Err(ConsensusProfileError::RegistrationWindowVersion)
    );
}
