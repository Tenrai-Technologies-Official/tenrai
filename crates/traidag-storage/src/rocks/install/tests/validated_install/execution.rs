use super::*;

pub(super) fn with_compute_root(state: StateCommitment, compute_root: Hash384) -> StateCommitment {
    StateCommitment::new(
        state.protocol_version(),
        state.height(),
        state.utxo(),
        state.queue_root(),
        state.availability_queue_root(),
        state.block_status_root(),
        state.validator_registry_root(),
        state.key_registry_root(),
        state.stake_state_root(),
        state.pending_exit_root(),
        state.proposer_priority_root(),
        state.epoch_state_root(),
        state.emission_root(),
        state.emission_accounting_root(),
        state.daa_root(),
        state.settlement_root(),
        compute_root,
        state.params_hash(),
    )
    .with_attendance_root(state.attendance_root())
}

#[test]
fn installs_a_verified_successor_and_rejects_a_stale_replay_before_writing() {
    let (profile, bundle, nodes) = bundle_and_nodes(RegistrationQueue::default().root());
    let genesis = bundle.descriptor();
    let path = test_directory("validated-successor");
    let (expected_head, expected_emission, expected_accounting) = {
        let store =
            TraiDagStore::open_with_genesis_state(&path, profile.into(), &bundle, &nodes).unwrap();
        let request = validated_height_one_request(&store, profile, &bundle);
        let expected_head = request.certified().head();
        let expected_emission = request.emission().successor();
        let expected_accounting = request.emission_accounting();

        let outcome = store
            .install_validated_cut(
                genesis,
                profile.into(),
                &request,
                validated_install_limits(),
            )
            .unwrap();
        assert_eq!(outcome.cut_id(), expected_head.cut_id());
        assert_eq!(outcome.height(), 1);

        {
            let finalized = store.finalized_state(genesis, profile.into()).unwrap();
            assert_eq!(finalized.head(), expected_head);
            assert_eq!(finalized.emission_record().unwrap(), expected_emission);
            assert_eq!(
                finalized.emission_accounting_record().unwrap(),
                expected_accounting
            );
        }

        let unwritten = hash(250);
        let stale = ValidatedCutInstall::new(
            request.certified().clone(),
            request.availability_receipt().clone(),
            CutTransitionProof::ordinary(),
            request.parent_precommit_receipt().clone(),
            request.emission(),
            request.emission_accounting(),
            request.execution().clone(),
            request.daa_state(),
            AvailabilityQueue::default(),
            Vec::new(),
            vec![StateWrite::new(unwritten, vec![7])],
            Vec::new(),
        )
        .unwrap();
        assert!(matches!(
            store.install_validated_cut(
                genesis,
                profile.into(),
                &stale,
                validated_install_limits()
            ),
            Err(ValidatedCutInstallError::Certificate(_))
        ));
        assert_eq!(
            store
                .db
                .get_cf(
                    &store.cf(schema::CF_STATE_VALUE).unwrap(),
                    unwritten.as_bytes()
                )
                .unwrap(),
            None
        );
        assert_eq!(
            store.finalized_head(genesis, profile.into()).unwrap(),
            expected_head
        );
        (expected_head, expected_emission, expected_accounting)
    };

    {
        let reopened =
            TraiDagStore::open_with_genesis_state(&path, profile.into(), &bundle, &nodes).unwrap();
        let finalized = reopened.finalized_state(genesis, profile.into()).unwrap();
        assert_eq!(finalized.head(), expected_head);
        assert_eq!(finalized.emission_record().unwrap(), expected_emission);
        assert_eq!(
            finalized.emission_accounting_record().unwrap(),
            expected_accounting
        );
    }
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn reopening_rejects_a_non_disabled_compute_root_under_a_disabled_tsp2_profile() {
    let (profile, bundle, nodes) = bundle_and_nodes(RegistrationQueue::default().root());
    let genesis = bundle.descriptor();
    let path = test_directory("reopen-disabled-tsp2-compute-root");
    {
        let store =
            TraiDagStore::open_with_genesis_state(&path, profile.into(), &bundle, &nodes).unwrap();
        let request = validated_height_one_request(&store, profile, &bundle);
        store
            .install_validated_cut(
                genesis,
                profile.into(),
                &request,
                validated_install_limits(),
            )
            .unwrap();

        let altered_state = with_compute_root(
            store
                .finalized_state(genesis, profile.into())
                .unwrap()
                .state(),
            hash(247),
        );
        let record = crate::rocks::epoch_snapshot_tests::record_with_state(
            genesis,
            altered_state,
            248,
            genesis.finalized_head().cut_id(),
        );
        let finalized = crate::rocks::epoch_snapshot_tests::finalized_head(genesis, &record);
        let mut batch = WriteBatch::default();
        batch.put_cf(
            &store.cf(schema::CF_META).unwrap(),
            FINALIZED_HEAD_KEY,
            finalized.encode(),
        );
        batch.put_cf(
            &store.cf(schema::CF_CUT).unwrap(),
            record.cut_id().as_bytes(),
            record.encode(),
        );
        batch.put_cf(
            &store.cf(schema::CF_CUT_HEIGHT).unwrap(),
            altered_state.height().to_be_bytes(),
            record.cut_id().as_bytes(),
        );
        batch.put_cf(
            &store.cf(schema::CF_CUT_STATE).unwrap(),
            record.cut_id().as_bytes(),
            altered_state.encode(),
        );
        batch.put_cf(
            &store.cf(schema::CF_VERIFIED_FINALITY).unwrap(),
            record.cut_id().as_bytes(),
            finalized.encode(),
        );
        store.write_sync(batch).unwrap();

        assert!(matches!(
            store.try_finalized_head(genesis, profile.into()),
            Err(FinalizedStateStoreError::Record(
                FinalizedStateRecordError::DisabledTsp2ComputeRoot
            ))
        ));
    }

    assert!(matches!(
        TraiDagStore::open_with_genesis_state(&path, profile.into(), &bundle, &nodes),
        Err(GenesisStateBootstrapError::CurrentFinalizedState(
            FinalizedStateStoreError::Record(FinalizedStateRecordError::DisabledTsp2ComputeRoot)
        ))
    ));
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn paid_work_rewards_are_indexed_with_their_cut_summary() {
    let (profile, bundle, nodes) = bundle_and_nodes(RegistrationQueue::default().root());
    let genesis = bundle.descriptor();
    let path = test_directory("paid-work-reward-index");
    let store =
        TraiDagStore::open_with_genesis_state(&path, profile.into(), &bundle, &nodes).unwrap();
    let reward = CutReward {
        block_id: hash(203),
        transaction_id: hash(204),
        output_index: 0,
        amount: 17,
        fee_claim: 5,
        subsidy_claim: 12,
        execution_height: 1,
        payable_from_height: 1,
    };
    let request = validated_height_one_request(&store, profile, &bundle)
        .with_cut_summary(CutSummaryRecord::new(1, vec![reward], 0, Vec::new()));

    store
        .install_validated_cut(
            genesis,
            profile.into(),
            &request,
            validated_install_limits(),
        )
        .unwrap();
    let stored = store.paid_work_reward(reward.block_id).unwrap().unwrap();
    assert_eq!(stored.settlement_height(), 1);
    assert_eq!(stored.reward(), reward);

    drop(store);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn cut_summary_bytes_are_reserved_before_the_atomic_install() {
    let (profile, bundle, nodes) = bundle_and_nodes(RegistrationQueue::default().root());
    let genesis = bundle.descriptor();
    let path = test_directory("cut-summary-commit-budget");
    let store =
        TraiDagStore::open_with_genesis_state(&path, profile.into(), &bundle, &nodes).unwrap();
    let request = validated_height_one_request(&store, profile, &bundle).with_cut_summary(
        CutSummaryRecord::new(
            1,
            vec![
                CutReward {
                    block_id: hash(201),
                    transaction_id: hash(202),
                    output_index: 0,
                    amount: 1,
                    fee_claim: 0,
                    subsidy_claim: 1,
                    execution_height: 1,
                    payable_from_height: 1,
                };
                1_000
            ],
            0,
            Vec::new(),
        ),
    );
    let budget = CommitBudgetLimits::new(
        CommitFootprint::new(2_000, 64 * 1024),
        CommitFootprint::new(8, 8 * 1024),
    )
    .unwrap();
    let records = CertifiedCutRecordLimits::new(16, 16, 16, 4_096, 4_096, 128, 4_096).unwrap();
    let limits =
        CertifiedCutInstallLimits::new(budget, records, MAX_CUT_EXECUTION_WORK_IDS).unwrap();

    assert!(matches!(
        store.install_validated_cut(genesis, profile.into(), &request, limits),
        Err(ValidatedCutInstallError::Persistence(
            CertifiedCutInstallError::Budget(CommitBudgetError::ByteLimit { .. })
        ))
    ));
    assert_eq!(
        store.finalized_head(genesis, profile.into()).unwrap(),
        genesis.finalized_head()
    );
    assert!(store.cut_summary(1).unwrap().is_none());
    assert!(store.paid_work_reward(hash(201)).unwrap().is_none());

    drop(store);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn registration_history_bytes_are_reserved_before_the_atomic_install() {
    let (profile, bundle, nodes) = bundle_and_nodes(RegistrationQueue::default().root());
    let genesis = bundle.descriptor();
    let baseline_path = test_directory("history-commit-budget-baseline");
    let baseline = {
        let store =
            TraiDagStore::open_with_genesis_state(&baseline_path, profile.into(), &bundle, &nodes)
                .unwrap();
        let request = validated_height_one_request(&store, profile, &bundle);
        store
            .install_validated_cut(
                genesis,
                profile.into(),
                &request,
                validated_install_limits(),
            )
            .unwrap()
            .usage()
            .total()
    };
    let _ = std::fs::remove_dir_all(&baseline_path);

    let path = test_directory("history-commit-budget");
    let store =
        TraiDagStore::open_with_genesis_state(&path, profile.into(), &bundle, &nodes).unwrap();
    let request = validated_height_one_request(&store, profile, &bundle);
    let finalized = FinalizedHead::decode_record(&request.certified().head().encode()).unwrap();
    let registration = CutRegistrationRecord::from_finalized_cut(
        finalized,
        request.certified().candidate().commitment(),
        Vec::new(),
        profile.admission().registration_limits(),
        MAX_CUT_REGISTRATION_ENTRIES,
    )
    .unwrap();
    let registration_bytes = 48 + registration.encoded_len();
    let request = request.with_history(registration, Vec::new());
    let budget = CommitBudgetLimits::new(
        CommitFootprint::new(
            baseline.records() + 1,
            baseline.bytes() + u64::try_from(registration_bytes).unwrap() - 1,
        ),
        CommitFootprint::new(1, 1),
    )
    .unwrap();
    let records = CertifiedCutRecordLimits::new(16, 16, 16, 4_096, 4_096, 128, 4_096).unwrap();
    let limits =
        CertifiedCutInstallLimits::new(budget, records, MAX_CUT_EXECUTION_WORK_IDS).unwrap();

    assert!(matches!(
        store.install_validated_cut(genesis, profile.into(), &request, limits),
        Err(ValidatedCutInstallError::Persistence(
            CertifiedCutInstallError::Budget(CommitBudgetError::ByteLimit { .. })
        ))
    ));
    assert_eq!(
        store.finalized_head(genesis, profile.into()).unwrap(),
        genesis.finalized_head()
    );

    drop(store);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_checked_cut_writes_only_on_the_head_it_was_checked_against() {
    let (profile, bundle, nodes) = bundle_and_nodes(RegistrationQueue::default().root());
    let genesis = bundle.descriptor();
    let path = test_directory("checked-install");
    {
        let store =
            TraiDagStore::open_with_genesis_state(&path, profile.into(), &bundle, &nodes).unwrap();
        let request = validated_height_one_request(&store, profile, &bundle);
        let genesis_head = store.finalized_head(genesis, profile.into()).unwrap();

        let checked = store
            .check_validated_cut(
                genesis,
                profile.into(),
                request.clone(),
                validated_install_limits(),
            )
            .unwrap();
        let again = store
            .check_validated_cut(
                genesis,
                profile.into(),
                request.clone(),
                validated_install_limits(),
            )
            .unwrap();
        assert_eq!(
            store.finalized_head(genesis, profile.into()).unwrap(),
            genesis_head,
            "checking writes no cut"
        );

        let outcome = store.install_checked_cut(&checked).unwrap();
        assert_eq!(outcome.height(), 1);
        assert_eq!(
            store.finalized_head(genesis, profile.into()).unwrap(),
            request.certified().head()
        );
        assert!(matches!(
            store.install_checked_cut(&again),
            Err(CertifiedCutInstallError::Replay)
        ));
    }
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn checking_a_cut_with_membership_data_does_not_write_it_early() {
    let (profile, bundle, nodes) = bundle_and_nodes(RegistrationQueue::default().root());
    let genesis = bundle.descriptor();
    let path = test_directory("checked-committee-install");
    {
        let store =
            TraiDagStore::open_with_genesis_state(&path, profile.into(), &bundle, &nodes).unwrap();
        let root = bundle.epoch_snapshot().committee_members_root();
        let mut removal = WriteBatch::default();
        removal.delete_cf(
            &store.cf(schema::CF_COMMITTEE_MEMBERS).unwrap(),
            root.as_bytes(),
        );
        store.write_sync(removal).unwrap();
        let request = validated_height_one_request(&store, profile, &bundle)
            .with_committee_members(bundle.committee_members().clone());
        let before = store.db.latest_sequence_number();

        let checked = store
            .check_validated_cut(
                genesis,
                profile.into(),
                request.clone(),
                validated_install_limits(),
            )
            .unwrap();

        assert_eq!(
            store.db.latest_sequence_number(),
            before,
            "checking must not write committee membership before the certified install"
        );
        assert!(
            store
                .db
                .get_cf(
                    &store.cf(schema::CF_COMMITTEE_MEMBERS).unwrap(),
                    root.as_bytes()
                )
                .unwrap()
                .is_none(),
            "checking must not restore committee membership before the certified install"
        );
        assert_eq!(
            store.finalized_head(genesis, profile.into()).unwrap(),
            genesis.finalized_head()
        );

        store.install_checked_cut(&checked).unwrap();
        assert!(store.db.latest_sequence_number() > before);
        assert_eq!(
            store
                .db
                .get_cf(
                    &store.cf(schema::CF_COMMITTEE_MEMBERS).unwrap(),
                    root.as_bytes()
                )
                .unwrap(),
            Some(bundle.committee_members().encode())
        );
    }
    let _ = std::fs::remove_dir_all(path);
}
