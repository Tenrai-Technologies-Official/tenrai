use super::*;

fn nonempty_availability_queue(profile: ConsensusProfile) -> AvailabilityQueue {
    let mut bytes = [0_u8; tenrai_traidag::AVAILABILITY_QUEUE_ENTRY_BYTES];
    bytes[0..48].copy_from_slice(hash(241).as_bytes());
    bytes[48..96].copy_from_slice(hash(242).as_bytes());
    bytes[96..104].copy_from_slice(&1_u64.to_be_bytes());
    bytes[104..152].copy_from_slice(profile.admission().profile_id().as_bytes());
    bytes[152..160].copy_from_slice(&1_u64.to_be_bytes());
    bytes[160..168].copy_from_slice(&1_u64.to_be_bytes());
    bytes[168..176].copy_from_slice(&1_u64.to_be_bytes());
    bytes[176..180].copy_from_slice(&1_u32.to_be_bytes());
    bytes[180..188].copy_from_slice(&2_u64.to_be_bytes());
    AvailabilityQueue::from_bytes(&bytes, profile.availability_queue_limits()).unwrap()
}

pub(super) fn available_work(
    profile: ConsensusProfile,
) -> (AvailabilityQueueEntry, AvailableWorkRecord) {
    let rules = profile.execution_rules();
    let body = WorkBody::new(
        ParentSet::new(Vec::new()).unwrap(),
        Vec::new(),
        rules.work_body(),
    )
    .unwrap();
    let header = WorkHeader::new(
        rules.chain_id(),
        hash(243),
        body.parents_root(),
        body.payload_root(),
        u32::try_from(body.encode().len()).unwrap(),
        rules.work_mass().payload_mass(&body).unwrap(),
        SpendLock::key_mldsa65([244; 40]).unwrap(),
        [245; 32],
        [246; 32],
    )
    .unwrap();
    let mut bytes = [0_u8; tenrai_traidag::AVAILABILITY_QUEUE_ENTRY_BYTES];
    bytes[0..48].copy_from_slice(header.block_id().as_bytes());
    bytes[48..96].copy_from_slice(header.work_ref().as_bytes());
    bytes[96..104].copy_from_slice(&0_u64.to_be_bytes());
    bytes[104..152].copy_from_slice(profile.admission().profile_id().as_bytes());
    bytes[152..160].copy_from_slice(&0_u64.to_be_bytes());
    bytes[160..168].copy_from_slice(&u64::from(header.payload_length()).to_be_bytes());
    bytes[168..176].copy_from_slice(&header.payload_mass().to_be_bytes());
    bytes[176..180].copy_from_slice(&0_u32.to_be_bytes());
    bytes[180..188].copy_from_slice(&1_u64.to_be_bytes());
    let entry = AvailabilityQueueEntry::from_bytes(&bytes).unwrap();
    let work = AvailableWorkRecord::new(entry, header, body, profile.into()).unwrap();
    (entry, work)
}

/// Work certified at height one that stays available: the registration queue has no room, so
/// the cut that admits it cannot register it as well.
fn availability_admission_transition(
    profile: ConsensusProfile,
    previous_cut_id: Hash384,
) -> (AvailabilityTransition, AvailableWorkRecord) {
    let (entry, work) = available_work(profile);
    let anchors = AvailabilityAnchors::new(vec![
        AvailabilityAnchor::new(
            entry.descriptor().work_ref(),
            0,
            profile.admission().profile_id(),
            2,
        )
        .unwrap(),
    ])
    .unwrap();
    let daa = DaaControllerState::new(
        profile.daa(),
        profile.admission(),
        profile.controller_segment_id(),
        0,
    )
    .unwrap();
    let transition = AvailabilityTransition::from_entries(
        &AvailabilityQueue::default(),
        AvailabilitySelectionContext {
            height: 1,
            previous_cut_id,
            anchors: &anchors,
            daa: &daa,
            retained_queue: &[],
            registration_limits: profile.admission().registration_limits(),
            queue_limits: QueueLimits {
                max_entries: 0,
                ..profile.queue_limits()
            },
        },
        vec![entry],
        profile.availability_queue_limits(),
        profile.availability_batch_limits(),
    )
    .unwrap();
    (transition, work)
}

#[test]
fn emission_accounting_is_root_bound_and_written_with_the_certified_cut() {
    let (profile, bundle, nodes) = bundle_and_nodes(RegistrationQueue::default().root());
    let genesis = bundle.descriptor();
    let path = test_directory("emission-accounting");
    let store =
        TraiDagStore::open_with_genesis_state(&path, profile.into(), &bundle, &nodes).unwrap();
    let request = validated_height_one_request(&store, profile, &bundle);
    let accounting = request.emission_accounting();

    let mismatched = ValidatedCutInstall::new(
        request.certified().clone(),
        request.availability_receipt().clone(),
        CutTransitionProof::ordinary(),
        request.parent_precommit_receipt().clone(),
        request.emission(),
        bundle.emission_accounting(),
        request.execution().clone(),
        request.daa_state(),
        AvailabilityQueue::default(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );
    assert!(matches!(
        mismatched,
        Err(ValidatedCutInstallError::EmissionAccountingRoot)
    ));

    store
        .install_validated_cut(
            genesis,
            profile.into(),
            &request,
            validated_install_limits(),
        )
        .unwrap();
    assert_eq!(
        store
            .db
            .get_cf(
                &store.cf(schema::CF_STATE_VALUE).unwrap(),
                accounting.commitment().as_bytes(),
            )
            .unwrap(),
        Some(accounting.as_bytes().to_vec())
    );

    drop(store);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn accounting_key_is_reserved_and_subject_to_the_state_value_budget() {
    let (profile, bundle, nodes) = bundle_and_nodes(RegistrationQueue::default().root());
    let genesis = bundle.descriptor();
    let path = test_directory("emission-accounting-boundary");
    let store =
        TraiDagStore::open_with_genesis_state(&path, profile.into(), &bundle, &nodes).unwrap();
    let request = validated_height_one_request(&store, profile, &bundle);
    let accounting = request.emission_accounting();
    let collision = ValidatedCutInstall::new(
        request.certified().clone(),
        request.availability_receipt().clone(),
        CutTransitionProof::ordinary(),
        request.parent_precommit_receipt().clone(),
        request.emission(),
        accounting,
        request.execution().clone(),
        request.daa_state(),
        AvailabilityQueue::default(),
        Vec::new(),
        vec![StateWrite::new(
            accounting.commitment(),
            accounting.as_bytes().to_vec(),
        )],
        Vec::new(),
    )
    .unwrap();
    assert!(matches!(
        store.install_validated_cut(
            genesis,
            profile.into(),
            &collision,
            validated_install_limits()
        ),
        Err(ValidatedCutInstallError::Persistence(
            CertifiedCutInstallError::EmissionAccountingStateValueCollision
        ))
    ));

    let budget = CommitBudgetLimits::new(
        CommitFootprint::new(64, 1_000_000),
        CommitFootprint::new(8, 8_192),
    )
    .unwrap();
    let records = CertifiedCutRecordLimits::new(
        16,
        16,
        16,
        4_096,
        accounting.as_bytes().len() - 1,
        128,
        4_096,
    )
    .unwrap();
    let limits =
        CertifiedCutInstallLimits::new(budget, records, MAX_CUT_EXECUTION_WORK_IDS).unwrap();
    assert!(matches!(
        store.install_validated_cut(genesis, profile.into(), &request, limits),
        Err(ValidatedCutInstallError::Persistence(
            CertifiedCutInstallError::EmissionAccountingBytes
        ))
    ));
    assert_eq!(
        store
            .db
            .get_cf(
                &store.cf(schema::CF_STATE_VALUE).unwrap(),
                accounting.commitment().as_bytes(),
            )
            .unwrap(),
        None
    );

    drop(store);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn availability_queue_is_root_bound_and_not_a_generic_state_value() {
    let (profile, bundle, nodes) = bundle_and_nodes(RegistrationQueue::default().root());
    let genesis = bundle.descriptor();
    let path = test_directory("availability-queue-boundary");
    let store =
        TraiDagStore::open_with_genesis_state(&path, profile.into(), &bundle, &nodes).unwrap();
    let request = validated_height_one_request(&store, profile, &bundle);

    let mismatched = ValidatedCutInstall::new(
        request.certified().clone(),
        request.availability_receipt().clone(),
        CutTransitionProof::ordinary(),
        request.parent_precommit_receipt().clone(),
        request.emission(),
        request.emission_accounting(),
        request.execution().clone(),
        request.daa_state(),
        nonempty_availability_queue(profile),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );
    assert!(matches!(
        mismatched,
        Err(ValidatedCutInstallError::AvailabilityQueueRoot)
    ));

    let collision = ValidatedCutInstall::new(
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
        vec![StateWrite::new(AvailabilityQueue::empty_root(), vec![1_u8])],
        Vec::new(),
    )
    .unwrap();
    assert!(matches!(
        store.install_validated_cut(
            genesis,
            profile.into(),
            &collision,
            validated_install_limits()
        ),
        Err(ValidatedCutInstallError::Persistence(
            CertifiedCutInstallError::AvailabilityQueueStateValueCollision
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
fn nonempty_availability_needs_durable_artifacts_before_installation() {
    let (profile, bundle, nodes) = bundle_and_nodes(RegistrationQueue::default().root());
    let genesis = bundle.descriptor();
    let path = test_directory("availability-history-required");
    let store =
        TraiDagStore::open_with_genesis_state(&path, profile.into(), &bundle, &nodes).unwrap();

    let request = validated_height_one_request_with_availability_queue(
        &store,
        profile,
        &bundle,
        Vec::new(),
        nonempty_availability_queue(profile),
    )
    .unwrap();
    assert!(matches!(
        store.install_validated_cut(
            genesis,
            profile.into(),
            &request,
            validated_install_limits()
        ),
        Err(ValidatedCutInstallError::AvailabilityArtifactsRequired)
    ));

    drop(store);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn availability_artifacts_are_written_with_the_certified_cut() {
    let (profile, bundle, nodes) = bundle_and_nodes(RegistrationQueue::default().root());
    let genesis = bundle.descriptor();
    let path = test_directory("availability-artifact-install");
    let store =
        TraiDagStore::open_with_genesis_state(&path, profile.into(), &bundle, &nodes).unwrap();
    let (transition, work) =
        availability_admission_transition(profile, genesis.finalized_head().cut_id());
    let request = validated_height_one_request_with_availability_queue(
        &store,
        profile,
        &bundle,
        Vec::new(),
        transition.post_queue().clone(),
    )
    .unwrap();
    let finalized = FinalizedHead::decode_record(&request.certified().head().encode()).unwrap();
    let registration = CutRegistrationRecord::from_finalized_cut(
        finalized,
        request.certified().candidate().commitment(),
        Vec::new(),
        profile.admission().registration_limits(),
        MAX_CUT_REGISTRATION_ENTRIES,
    )
    .unwrap();
    let record = CutAvailabilityRecord::from_transition(
        finalized,
        request.certified().candidate(),
        AvailabilityQueue::empty_root(),
        &transition,
        &registration,
        CutAvailabilityRecordLimits::from_profile(profile).unwrap(),
    )
    .unwrap();
    let cut_id = request.certified().head().cut_id();
    let request = request
        .with_history(registration, Vec::new())
        .with_availability_artifacts(transition, record.clone(), vec![work.clone()]);

    store
        .install_validated_cut(
            genesis,
            profile.into(),
            &request,
            validated_install_limits(),
        )
        .unwrap();
    let block_id = work.block_id();
    assert_eq!(
        store
            .available_work_record(profile.into(), block_id)
            .unwrap(),
        Some(work.clone())
    );
    assert_eq!(
        store
            .historical_available_work(profile.into(), block_id)
            .unwrap(),
        Some((work.header().clone(), work.body().clone()))
    );
    assert_eq!(
        store
            .cut_availability_record(profile.into(), cut_id)
            .unwrap(),
        Some(record)
    );

    store
        .db
        .delete_cf(
            &store
                .cf(crate::rocks::schema::CF_WORK_AVAILABILITY)
                .unwrap(),
            block_id.as_bytes(),
        )
        .unwrap();
    assert!(
        store
            .available_work_record(profile.into(), block_id)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        store
            .historical_available_work(profile.into(), block_id)
            .unwrap(),
        Some((work.header().clone(), work.body().clone()))
    );
    assert!(store.forget_history_at(1).unwrap());
    assert!(
        store
            .historical_available_work(profile.into(), block_id)
            .unwrap()
            .is_none()
    );

    drop(store);
    let _ = std::fs::remove_dir_all(path);
}

/// A cut with one admitted block, and the availability records its install writes.
pub(super) fn availability_request(
    store: &TraiDagStore,
    profile: ConsensusProfile,
    bundle: &GenesisStateBundle,
) -> (
    ValidatedCutInstall,
    CutRegistrationRecord,
    AvailabilityTransition,
    CutAvailabilityRecord,
    AvailableWorkRecord,
) {
    let genesis = bundle.descriptor();
    let (transition, work) =
        availability_admission_transition(profile, genesis.finalized_head().cut_id());
    let request = validated_height_one_request_with_availability_queue(
        store,
        profile,
        bundle,
        Vec::new(),
        transition.post_queue().clone(),
    )
    .unwrap();
    let finalized = FinalizedHead::decode_record(&request.certified().head().encode()).unwrap();
    let registration = CutRegistrationRecord::from_finalized_cut(
        finalized,
        request.certified().candidate().commitment(),
        Vec::new(),
        profile.admission().registration_limits(),
        MAX_CUT_REGISTRATION_ENTRIES,
    )
    .unwrap();
    let record = CutAvailabilityRecord::from_transition(
        finalized,
        request.certified().candidate(),
        AvailabilityQueue::empty_root(),
        &transition,
        &registration,
        CutAvailabilityRecordLimits::from_profile(profile).unwrap(),
    )
    .unwrap();
    (request, registration, transition, record, work)
}
