use super::*;

#[test]
fn availability_records_checked_ahead_install_as_if_checked_at_the_install() {
    let (profile, bundle, nodes) = bundle_and_nodes(RegistrationQueue::default().root());
    let genesis = bundle.descriptor();
    let path = test_directory("availability-prechecked-install");
    let store =
        TraiDagStore::open_with_genesis_state(&path, profile.into(), &bundle, &nodes).unwrap();
    let (request, registration, transition, record, work) =
        availability_request(&store, profile, &bundle);
    let head = store.finalized_head(genesis, profile.into()).unwrap();
    let candidate = request.certified().candidate();
    let parts = CutAvailabilityParts::new(
        registration,
        Vec::new(),
        Some((transition.clone(), record.clone(), vec![work.clone()])),
    );

    let prechecked = store
        .precheck_availability(
            genesis,
            profile.into(),
            head,
            candidate,
            transition.post_queue(),
            parts,
        )
        .unwrap()
        .expect("checked on the head it was asked for");
    assert_eq!(prechecked.candidate(), candidate);
    let cut_id = request.certified().head().cut_id();
    store
        .install_validated_cut(
            genesis,
            profile.into(),
            &request.with_prechecked_availability(prechecked),
            validated_install_limits(),
        )
        .unwrap();
    assert_eq!(
        store
            .available_work_record(profile.into(), work.block_id())
            .unwrap(),
        Some(work)
    );
    assert_eq!(
        store
            .cut_availability_record(profile.into(), cut_id)
            .unwrap(),
        Some(record)
    );

    drop(store);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn availability_records_are_checked_ahead_only_on_the_head_they_extend() {
    let (profile, bundle, nodes) = bundle_and_nodes(RegistrationQueue::default().root());
    let genesis = bundle.descriptor();
    let path = test_directory("availability-precheck-head");
    let store =
        TraiDagStore::open_with_genesis_state(&path, profile.into(), &bundle, &nodes).unwrap();
    let (request, registration, transition, record, work) =
        availability_request(&store, profile, &bundle);
    let parts = || {
        CutAvailabilityParts::new(
            registration.clone(),
            Vec::new(),
            Some((transition.clone(), record.clone(), vec![work.clone()])),
        )
    };

    assert!(
        store
            .precheck_availability(
                genesis,
                profile.into(),
                request.certified().head(),
                request.certified().candidate(),
                transition.post_queue(),
                parts(),
            )
            .unwrap()
            .is_none(),
        "the cut itself is not the head it extends"
    );
    assert!(matches!(
        store.precheck_availability(
            genesis,
            profile.into(),
            store.finalized_head(genesis, profile.into()).unwrap(),
            request.certified().candidate(),
            transition.post_queue(),
            CutAvailabilityParts::new(registration.clone(), Vec::new(), None),
        ),
        Err(ValidatedCutInstallError::AvailabilityArtifactsRequired)
    ));

    drop(store);
    let _ = std::fs::remove_dir_all(path);
}

/// Records added after the check replace the checked ones, so the install checks them itself.
#[test]
fn availability_records_replaced_after_the_check_are_checked_at_the_install() {
    let (profile, bundle, nodes) = bundle_and_nodes(RegistrationQueue::default().root());
    let genesis = bundle.descriptor();
    let path = test_directory("availability-precheck-replaced");
    let store =
        TraiDagStore::open_with_genesis_state(&path, profile.into(), &bundle, &nodes).unwrap();
    let (request, registration, transition, record, work) =
        availability_request(&store, profile, &bundle);
    let prechecked = store
        .precheck_availability(
            genesis,
            profile.into(),
            store.finalized_head(genesis, profile.into()).unwrap(),
            request.certified().candidate(),
            transition.post_queue(),
            CutAvailabilityParts::new(
                registration,
                Vec::new(),
                Some((transition.clone(), record.clone(), vec![work])),
            ),
        )
        .unwrap()
        .unwrap();

    let replaced = request
        .with_prechecked_availability(prechecked)
        .with_availability_artifacts(transition, record, Vec::new());
    assert!(matches!(
        store.install_validated_cut(
            genesis,
            profile.into(),
            &replaced,
            validated_install_limits()
        ),
        Err(ValidatedCutInstallError::AvailabilityWorkSet)
    ));

    drop(store);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn rejects_a_certificate_from_a_foreign_epoch_snapshot_before_state_writes() {
    let (profile, bundle, nodes) = bundle_and_nodes(RegistrationQueue::default().root());
    let genesis = bundle.descriptor();
    let path = test_directory("foreign-committee");
    {
        let store =
            TraiDagStore::open_with_genesis_state(&path, profile.into(), &bundle, &nodes).unwrap();
        let local_request = validated_height_one_request(&store, profile, &bundle);
        let (state, emission) = {
            let current = store.finalized_state(genesis, profile.into()).unwrap();
            (current.state(), current.emission_record().unwrap())
        };

        let foreign_signer = MlDsa65KeygenSeed::from_bytes([201; 32]);
        let foreign_committee = ActiveCommittee::new(
            profile.execution_rules().chain_id(),
            profile.execution_rules().protocol_version(),
            1,
            vec![ActiveValidator {
                validator_id: hash(202),
                consensus_public_key: foreign_signer.public_key().to_bytes(),
                endpoint: crate::rocks::test_support::validator_endpoint(201),
                weight: 1,
            }],
            profile.committee_limits(),
        )
        .unwrap();
        let foreign_members = foreign_committee.members().unwrap();
        let foreign_snapshot = EpochSnapshot::from_committee(
            profile.into(),
            0,
            0,
            EpochSnapshotOrigin::Genesis,
            state.validator_registry_root(),
            state.stake_state_root(),
            &foreign_committee,
        )
        .unwrap();
        let foreign_genesis = GenesisDescriptor::new(
            profile,
            genesis.finalized_head().cut_id(),
            state.root(),
            foreign_snapshot.committee().validator_set_id(),
        )
        .unwrap();
        let foreign_predecessor =
            ResolvedFinalizedState::new(profile.into(), foreign_genesis.finalized_head(), state)
                .unwrap();

        let local_commitment = local_request.certified().candidate().commitment();
        let foreign_availability_receipt = test_availability_receipt(
            local_commitment.chain_id(),
            local_commitment.protocol_version(),
            local_commitment.params_hash(),
            local_commitment.height().checked_sub(1).unwrap(),
            local_commitment.previous_cut_id(),
            foreign_snapshot.committee().validator_set_id(),
            local_commitment.height(),
        );
        let foreign_parent_precommit_receipt = ParentPrecommitReceipt::not_sampled();
        let foreign_candidate = CutCandidate::new(
            CutCommitment::new(
                local_commitment.chain_id(),
                local_commitment.protocol_version(),
                local_commitment.height(),
                local_commitment.pacing_slot(),
                local_commitment.previous_cut_id(),
                local_commitment.execution_id(),
                local_commitment.registration_root(),
                local_commitment.post_state_root(),
                foreign_snapshot.committee().validator_set_id(),
                local_commitment.params_hash(),
                local_commitment.transition_id(),
                foreign_availability_receipt.outcome().id(),
                foreign_availability_receipt.certificate_id(),
                foreign_parent_precommit_receipt.id(),
            ),
            local_request.certified().candidate().state(),
        )
        .unwrap();
        let resolver = StaticEpochSnapshotResolver {
            snapshot: foreign_snapshot,
            members: foreign_members,
            epoch_state_root: state.epoch_state_root(),
            source: EpochSnapshotSource::genesis(state),
        };
        let vote = Vote::sign(
            VoteBody::new(
                local_commitment.chain_id(),
                local_commitment.protocol_version(),
                foreign_candidate.commitment().validator_set_id(),
                foreign_candidate.commitment().height(),
                1,
                VotePhase::Precommit,
                foreign_candidate.id(),
            ),
            0,
            &foreign_signer,
            [203; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
        )
        .unwrap();
        let foreign_certified = ConsensusCutVerifier::new(profile.into(), foreign_genesis)
            .unwrap()
            .verify(
                foreign_candidate,
                Certificate::from_votes(vec![vote]).unwrap(),
                &CutTransitionProof::ordinary(),
                foreign_predecessor,
                &resolver,
            )
            .unwrap();
        let foreign_emission = PreparedEmissionTransition::prepare(
            profile.into(),
            foreign_predecessor,
            emission,
            foreign_certified.candidate(),
            local_request.emission().successor(),
        )
        .unwrap();
        let finalized = FinalizedHead::decode_record(&foreign_certified.head().encode()).unwrap();
        let execution = CutExecutionRecord::from_finalized_cut(
            finalized,
            foreign_certified.candidate().commitment(),
            Vec::new(),
            MAX_CUT_EXECUTION_WORK_IDS,
        )
        .unwrap();
        let unwritten = hash(204);
        let request = ValidatedCutInstall::new(
            foreign_certified,
            foreign_availability_receipt,
            CutTransitionProof::ordinary(),
            foreign_parent_precommit_receipt,
            foreign_emission,
            local_request.emission_accounting(),
            execution,
            local_request.daa_state(),
            AvailabilityQueue::default(),
            Vec::new(),
            vec![StateWrite::new(unwritten, vec![205])],
            Vec::new(),
        )
        .unwrap();

        assert!(matches!(
            store.install_validated_cut(
                genesis,
                profile.into(),
                &request,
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
            genesis.finalized_head()
        );
    }
    let _ = std::fs::remove_dir_all(path);
}
