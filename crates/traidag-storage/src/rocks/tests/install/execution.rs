use super::*;

pub(super) const TEST_EXECUTION_WORK_LIMIT: u32 = 8;

#[path = "execution_index.rs"]
mod index;

pub(in crate::rocks) fn genesis(identity: StoreIdentity) -> ExpectedFinalizedHead {
    ExpectedFinalizedHead::new(
        identity.chain_id(),
        VERSION,
        0,
        0,
        hash(4),
        hash(5),
        hash(6),
        identity.params_hash(),
    )
    .unwrap()
}

fn availability_test_profile() -> tenrai_traidag::ConsensusProfile {
    crate::rocks::epoch_snapshot_tests::profile()
}

pub(super) fn available_work(
    profile: tenrai_traidag::ConsensusProfile,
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
        hash(88),
        body.parents_root(),
        body.payload_root(),
        u32::try_from(body.encode().len()).unwrap(),
        rules.work_mass().payload_mass(&body).unwrap(),
        SpendLock::key_mldsa65([77; 40]).unwrap(),
        [76; 32],
        [75; 32],
    )
    .unwrap();
    let mut bytes = [0; tenrai_traidag::AVAILABILITY_QUEUE_ENTRY_BYTES];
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

fn record_with_empty_registration(
    identity: StoreIdentity,
    previous: Hash384,
    height: u64,
    marker: u8,
    profile: tenrai_traidag::ConsensusProfile,
) -> RawCertifiedCutRecord {
    let state = state(height, identity.chain_id(), identity.params_hash(), marker);
    let execution = ExecutionSet::new(Vec::new()).unwrap();
    let availability_receipt = availability_receipt(identity, previous, height, hash(6));
    let parent_precommit_receipt = ParentPrecommitReceipt::not_sampled();
    let registration = RegistrationBatch::build(
        height,
        previous,
        Vec::new(),
        profile.admission().registration_limits(),
    )
    .unwrap();
    let candidate = CutCandidate::new(
        CutCommitment::new(
            identity.chain_id(),
            VERSION,
            height,
            height,
            previous,
            execution.execution_id(identity.chain_id(), VERSION, height, previous),
            registration.root().unwrap(),
            state.root(),
            hash(6),
            identity.params_hash(),
            hash(marker.wrapping_add(13)),
            availability_receipt.outcome().id(),
            availability_receipt.certificate_id(),
            parent_precommit_receipt.id(),
        ),
        state,
    )
    .unwrap();
    let certificate = Certificate::new(
        VoteBody::new(
            identity.chain_id(),
            VERSION,
            hash(6),
            height,
            1,
            VotePhase::Precommit,
            candidate.id(),
        ),
        vec![CertificateSignature {
            signer_index: 0,
            signature: [marker; 3_309],
        }],
    )
    .unwrap();
    RawCertifiedCutRecord::new(
        candidate,
        certificate,
        availability_receipt,
        CutTransitionProof::ordinary(),
        parent_precommit_receipt,
    )
    .unwrap()
}

pub(in crate::rocks) fn head_for(record: &RawCertifiedCutRecord) -> ExpectedFinalizedHead {
    let candidate = record.candidate();
    let commitment = candidate.commitment();
    ExpectedFinalizedHead::new(
        commitment.chain_id(),
        commitment.protocol_version(),
        commitment.height(),
        commitment.pacing_slot(),
        candidate.id(),
        commitment.post_state_root(),
        commitment.validator_set_id(),
        commitment.params_hash(),
    )
    .unwrap()
}

pub(super) fn execution_record(
    record: &RawCertifiedCutRecord,
    work_ids: &[Hash384],
) -> CutExecutionRecord {
    let finalized = FinalizedHead::decode_record(head_for(record).as_bytes()).unwrap();
    CutExecutionRecord::from_finalized_cut(
        finalized,
        record.candidate().commitment(),
        work_ids.to_vec(),
        TEST_EXECUTION_WORK_LIMIT,
    )
    .unwrap()
}

pub(in crate::rocks) fn request(
    record: RawCertifiedCutRecord,
    predecessor: ExpectedFinalizedHead,
    nodes: Vec<StateWrite>,
    values: Vec<StateWrite>,
    application: Vec<ApplicationRecord>,
) -> CertifiedCutInstall {
    let execution = execution_record(&record, &[]);
    request_with_execution(record, predecessor, execution, nodes, values, application)
}

fn request_with_execution(
    record: RawCertifiedCutRecord,
    predecessor: ExpectedFinalizedHead,
    execution: CutExecutionRecord,
    nodes: Vec<StateWrite>,
    values: Vec<StateWrite>,
    application: Vec<ApplicationRecord>,
) -> CertifiedCutInstall {
    let state = record.candidate().state().encode().to_vec();
    let daa_state = daa_state_record(record.candidate().commitment().height());
    let emission_state = emission_state_record(record.candidate().commitment().height());
    let emission_accounting = emission_accounting_record(
        record.candidate().commitment().height(),
        record.candidate().commitment().chain_id(),
    );
    CertifiedCutInstall::test_new(
        record,
        predecessor,
        execution,
        state,
        daa_state,
        emission_state,
        emission_accounting,
        nodes,
        values,
        application,
    )
}

pub(super) fn limits() -> CertifiedCutInstallLimits {
    limits_with_execution_work_limit(TEST_EXECUTION_WORK_LIMIT)
}

fn limits_with_execution_work_limit(maximum_execution_work_ids: u32) -> CertifiedCutInstallLimits {
    let budget = CommitBudgetLimits::new(
        CommitFootprint::new(64, 1_000_000),
        CommitFootprint::new(8, 8_192),
    )
    .unwrap();
    let records = CertifiedCutRecordLimits::new(16, 16, 16, 4_096, 4_096, 128, 4_096).unwrap();
    CertifiedCutInstallLimits::new(budget, records, maximum_execution_work_ids).unwrap()
}

pub(in crate::rocks) fn initialized_store(
    path: &Path,
    store_identity: StoreIdentity,
) -> TraiDagStore {
    let store = TraiDagStore::open(path, store_identity).unwrap();
    store
        .initialize_genesis_head_for_test(genesis(store_identity))
        .unwrap();
    store
}

#[test]
fn cut_install_requires_one_explicit_genesis_head() {
    let path = test_directory("cut-install-genesis-head");
    let store_identity = identity();
    let store = TraiDagStore::open(&path, store_identity).unwrap();
    let first = record(store_identity, hash(4), 1, 10);
    let install = request(
        first,
        genesis(store_identity),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );
    assert!(matches!(
        store.install_certified_cut(&install, limits()),
        Err(CertifiedCutInstallError::GenesisHeadRequired)
    ));
    store
        .initialize_genesis_head_for_test(genesis(store_identity))
        .unwrap();
    assert!(matches!(
        store.initialize_genesis_head_for_test(genesis(store_identity)),
        Err(GenesisBootstrapError::AlreadyInitialized)
    ));
    drop(store);
    remove_test_directory(path);
}

#[test]
fn cut_install_requires_the_next_pacing_slot() {
    let path = test_directory("cut-install-pacing-slot");
    let store_identity = identity();
    let store = initialized_store(&path, store_identity);
    let original = record(store_identity, hash(4), 1, 11);
    let commitment = original.candidate().commitment();
    let candidate = CutCandidate::new(
        CutCommitment::new(
            commitment.chain_id(),
            commitment.protocol_version(),
            commitment.height(),
            commitment.pacing_slot() + 1,
            commitment.previous_cut_id(),
            commitment.execution_id(),
            commitment.registration_root(),
            commitment.post_state_root(),
            commitment.validator_set_id(),
            commitment.params_hash(),
            commitment.transition_id(),
            commitment.availability_outcome_id(),
            commitment.availability_certificate_id(),
            commitment.parent_precommit_receipt_id(),
        ),
        original.candidate().state(),
    )
    .unwrap();
    let certificate = Certificate::new(
        VoteBody::new(
            store_identity.chain_id(),
            VERSION,
            hash(6),
            1,
            1,
            VotePhase::Precommit,
            candidate.id(),
        ),
        vec![CertificateSignature {
            signer_index: 0,
            signature: [11; 3_309],
        }],
    )
    .unwrap();
    let altered = RawCertifiedCutRecord::new(
        candidate,
        certificate,
        original.availability_receipt().clone(),
        original.transition_proof().clone(),
        original.parent_precommit_receipt().clone(),
    )
    .unwrap();
    let install = request(
        altered,
        genesis(store_identity),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );

    assert!(matches!(
        store.install_certified_cut(&install, limits()),
        Err(CertifiedCutInstallError::PredecessorMismatch)
    ));
    drop(store);
    remove_test_directory(path);
}

#[test]
fn genesis_head_requires_an_empty_transition_store() {
    let path = test_directory("cut-install-genesis-clean-store");
    let store_identity = identity();
    let store = TraiDagStore::open(&path, store_identity).unwrap();
    let state_nodes = store.cf(schema::CF_STATE_NODE).unwrap();
    store
        .db
        .put_cf(&state_nodes, hash(91).as_bytes(), b"orphaned-state")
        .unwrap();

    assert!(matches!(
        store.initialize_genesis_head_for_test(genesis(store_identity)),
        Err(GenesisBootstrapError::StatePresent)
    ));
    drop(state_nodes);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn certified_cut_records_commit_together_and_survive_restart() {
    let path = test_directory("cut-install-atomic");
    let store_identity = identity();
    let store = initialized_store(&path, store_identity);
    let first = record(store_identity, hash(4), 1, 20);
    let cut_id = first.cut_id();
    let execution = execution_record(&first, &[]).encode();
    let daa_state = daa_state_record(1);
    let node = StateWrite::new(hash(30), b"node-bytes".to_vec());
    let value = StateWrite::new(hash(31), b"value-bytes".to_vec());
    let application = ApplicationRecord::new(
        ApplicationColumn::Queue,
        b"queue-entry".to_vec(),
        b"queue-value".to_vec(),
    );
    let install = request(
        first.clone(),
        genesis(store_identity),
        vec![node.clone()],
        vec![value.clone()],
        vec![application.clone()],
    );

    let outcome = store.install_certified_cut(&install, limits()).unwrap();
    assert_eq!(outcome.cut_id(), cut_id);
    assert_eq!(outcome.height(), 1);
    assert!(outcome.usage().total().records() >= 10);
    assert_eq!(
        store
            .db
            .get_cf(&store.cf(schema::CF_CUT).unwrap(), cut_id.as_bytes())
            .unwrap(),
        Some(first.encode())
    );
    assert_eq!(
        store
            .db
            .get_cf(
                &store.cf(schema::CF_VERIFIED_FINALITY).unwrap(),
                cut_id.as_bytes(),
            )
            .unwrap(),
        Some(head_for(&first).as_bytes().to_vec())
    );
    assert!(
        store
            .db
            .get_cf(
                &store.cf(schema::CF_META).unwrap(),
                ARCHIVE_VERIFICATION_CHECKPOINT_KEY,
            )
            .unwrap()
            .is_none(),
        "a cut without retained history cannot keep an archive checkpoint"
    );
    assert_eq!(
        store
            .db
            .get_cf(
                &store.cf(schema::CF_CUT_HEIGHT).unwrap(),
                1_u64.to_be_bytes()
            )
            .unwrap(),
        Some(cut_id.as_bytes().to_vec())
    );
    assert_eq!(
        store
            .db
            .get_cf(&store.cf(schema::CF_CUT_STATE).unwrap(), cut_id.as_bytes())
            .unwrap(),
        Some(first.candidate().state().encode().to_vec())
    );
    assert_eq!(
        store
            .db
            .get_cf(
                &store.cf(schema::CF_CUT_EXECUTION).unwrap(),
                cut_id.as_bytes()
            )
            .unwrap(),
        Some(execution.clone())
    );
    assert_eq!(
        store
            .db
            .get_cf(
                &store.cf(schema::CF_DAA_STATE).unwrap(),
                daa_state.commitment().as_bytes()
            )
            .unwrap(),
        Some(daa_state.as_bytes().to_vec())
    );
    let emission_state = emission_state_record(1);
    assert_eq!(
        store
            .db
            .get_cf(
                &store.cf(schema::CF_EMISSION_STATE).unwrap(),
                emission_state.commitment().as_bytes(),
            )
            .unwrap(),
        Some(emission_state.as_bytes().to_vec())
    );
    assert_eq!(
        store
            .db
            .get_cf(
                &store.cf(schema::CF_STATE_NODE).unwrap(),
                node.key().as_bytes()
            )
            .unwrap(),
        Some(node.value().to_vec())
    );
    assert_eq!(
        store
            .db
            .get_cf(
                &store.cf(schema::CF_STATE_VALUE).unwrap(),
                value.key().as_bytes()
            )
            .unwrap(),
        Some(value.value().to_vec())
    );
    assert_eq!(
        store
            .db
            .get_cf(&store.cf(schema::CF_QUEUE).unwrap(), application.key())
            .unwrap(),
        Some(application.value().to_vec())
    );
    assert_eq!(
        store
            .db
            .get_cf(&store.cf(schema::CF_META).unwrap(), b"finalized_head")
            .unwrap(),
        Some(head_for(&first).as_bytes().to_vec())
    );
    drop(store);

    let reopened = TraiDagStore::open(&path, store_identity).unwrap();
    assert_eq!(
        reopened
            .db
            .get_cf(&reopened.cf(schema::CF_CUT).unwrap(), cut_id.as_bytes())
            .unwrap(),
        Some(first.encode())
    );
    assert_eq!(
        reopened
            .db
            .get_cf(
                &reopened.cf(schema::CF_VERIFIED_FINALITY).unwrap(),
                cut_id.as_bytes(),
            )
            .unwrap(),
        Some(head_for(&first).as_bytes().to_vec())
    );
    assert_eq!(
        reopened
            .db
            .get_cf(
                &reopened.cf(schema::CF_CUT_EXECUTION).unwrap(),
                cut_id.as_bytes()
            )
            .unwrap(),
        Some(execution)
    );
    assert_eq!(
        reopened
            .db
            .get_cf(
                &reopened.cf(schema::CF_DAA_STATE).unwrap(),
                daa_state.commitment().as_bytes()
            )
            .unwrap(),
        Some(daa_state.as_bytes().to_vec())
    );
    drop(reopened);
    remove_test_directory(path);
}

/// A snapshot reads the work of its availability entries as its cut held them, also after a later
/// cut selected a block and only the availability history still holds it.
#[test]
fn a_snapshot_reads_the_work_of_a_since_selected_block_from_the_history() {
    use crate::rocks::BootstrapContinuationExportError;
    use crate::rocks::availability_history::AvailabilityHistoryRecord;
    let path = test_directory("snapshot-available-work-history");
    let store = initialized_store(&path, identity());
    let profile = availability_test_profile();
    let (entry, work) = available_work(profile);
    let block_id = entry.descriptor().block_id();
    let mut batch = rocksdb::WriteBatch::default();
    store
        .put_value(
            &mut batch,
            schema::CF_WORK_AVAILABILITY,
            block_id.as_bytes(),
            &work.encode(),
        )
        .unwrap();
    store
        .put_value(
            &mut batch,
            schema::CF_WORK_AVAILABILITY_HISTORY,
            block_id.as_bytes(),
            &AvailabilityHistoryRecord::new(&work).encode(),
        )
        .unwrap();
    store.db.write(batch).unwrap();
    let read = |store: &TraiDagStore| store.snapshot_available_work(profile.into(), entry);
    assert_eq!(
        read(&store).unwrap().encode(),
        work.encode(),
        "the live record"
    );
    store
        .db
        .delete_cf(
            &store.cf(schema::CF_WORK_AVAILABILITY).unwrap(),
            block_id.as_bytes(),
        )
        .unwrap();
    assert_eq!(
        read(&store).unwrap().encode(),
        work.encode(),
        "the same record from the history once the block was selected"
    );
    let mut other = entry.encode();
    let length = u64::from_be_bytes(other[160..168].try_into().unwrap());
    other[160..168].copy_from_slice(&(length + 1).to_be_bytes());
    let other = AvailabilityQueueEntry::from_bytes(&other).unwrap();
    assert!(
        matches!(
            store.snapshot_available_work(profile.into(), other),
            Err(BootstrapContinuationExportError::AvailableWorkHistory { block_id: id, .. })
                if id == block_id
        ),
        "work that does not fit the entry is a data error, not missing work"
    );
    store
        .db
        .delete_cf(
            &store.cf(schema::CF_WORK_AVAILABILITY_HISTORY).unwrap(),
            block_id.as_bytes(),
        )
        .unwrap();
    assert!(matches!(
        read(&store),
        Err(BootstrapContinuationExportError::AvailableWorkMissing { block_id: missing })
            if missing == block_id
    ));
    drop(store);
    remove_test_directory(path);
}

#[test]
fn terminal_availability_work_is_removed_atomically_and_replays() {
    let path = test_directory("cut-install-availability-terminal");
    let store_identity = identity();
    let store = initialized_store(&path, store_identity);
    let profile = availability_test_profile();
    let cut = record_with_empty_registration(store_identity, hash(4), 1, 81, profile);
    let (entry, work) = available_work(profile);
    let predecessor_queue =
        AvailabilityQueue::build(vec![entry], profile.availability_queue_limits()).unwrap();
    let anchors = AvailabilityAnchors::new(vec![
        AvailabilityAnchor::new(
            entry.descriptor().work_ref(),
            0,
            profile.admission().profile_id(),
            1,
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
        &predecessor_queue,
        AvailabilitySelectionContext {
            height: 1,
            previous_cut_id: cut.candidate().commitment().previous_cut_id(),
            anchors: &anchors,
            daa: &daa,
            retained_queue: &[],
            registration_limits: profile.admission().registration_limits(),
            queue_limits: profile.queue_limits(),
        },
        Vec::new(),
        profile.availability_queue_limits(),
        profile.availability_batch_limits(),
    )
    .unwrap();
    assert!(transition.post_queue().entries().is_empty());
    assert_eq!(
        transition.retired_block_ids(),
        &[work.block_id()],
        "the expired entry is terminal in this cut"
    );
    let finalized = FinalizedHead::decode_record(head_for(&cut).as_bytes()).unwrap();
    let registration = CutRegistrationRecord::from_finalized_cut(
        finalized,
        cut.candidate().commitment(),
        Vec::new(),
        profile.admission().registration_limits(),
        MAX_CUT_REGISTRATION_ENTRIES,
    )
    .unwrap();
    let availability = CutAvailabilityRecord::from_transition(
        finalized,
        cut.candidate(),
        predecessor_queue.root().unwrap(),
        &transition,
        &registration,
        CutAvailabilityRecordLimits::from_profile(profile).unwrap(),
    )
    .unwrap();
    let work_cf = store.cf(schema::CF_WORK_AVAILABILITY).unwrap();
    store
        .db
        .put_cf(&work_cf, work.block_id().as_bytes(), work.encode())
        .unwrap();
    let cut_id = cut.cut_id();
    let install = request(
        cut,
        genesis(store_identity),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    )
    .with_test_history(registration, Vec::new())
    .with_test_availability_artifacts(transition, availability.clone(), Vec::new());

    store.install_certified_cut(&install, limits()).unwrap();
    assert!(
        store
            .db
            .get_cf(&work_cf, work.block_id().as_bytes())
            .unwrap()
            .is_none()
    );
    assert_eq!(
        store
            .cut_availability_record(profile.into(), cut_id)
            .unwrap(),
        Some(availability)
    );
    assert!(matches!(
        store.install_certified_cut(&install, limits()),
        Err(CertifiedCutInstallError::Replay)
    ));

    drop(work_cf);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn execution_record_respects_the_active_profile_cap() {
    let path = test_directory("cut-install-execution-cap");
    let store_identity = identity();
    let store = initialized_store(&path, store_identity);
    let work_ids = [hash(20), hash(21)];
    let first = record_with_work_ids(store_identity, hash(4), 1, 22, &work_ids);
    let cut_id = first.cut_id();
    let execution = execution_record(&first, &work_ids);
    let install = request_with_execution(
        first,
        genesis(store_identity),
        execution,
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );

    assert!(matches!(
        store.install_certified_cut(&install, limits_with_execution_work_limit(1)),
        Err(CertifiedCutInstallError::ExecutionRecord(
            CutExecutionRecordError::WorkIdLimit {
                count: 2,
                maximum: 1,
            }
        ))
    ));
    assert!(
        store
            .db
            .get_cf(&store.cf(schema::CF_CUT).unwrap(), cut_id.as_bytes())
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .db
            .get_cf(
                &store.cf(schema::CF_CUT_EXECUTION).unwrap(),
                cut_id.as_bytes()
            )
            .unwrap()
            .is_none()
    );
    drop(store);
    remove_test_directory(path);
}

#[test]
fn execution_record_conflicts_and_replays_are_detected() {
    let path = test_directory("cut-install-execution-conflict");
    let store_identity = identity();
    let store = initialized_store(&path, store_identity);
    let first = record(store_identity, hash(4), 1, 23);
    let cut_id = first.cut_id();
    let execution = execution_record(&first, &[]);
    let encoded = execution.encode();
    let install = request_with_execution(
        first,
        genesis(store_identity),
        execution,
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );
    let execution_cf = store.cf(schema::CF_CUT_EXECUTION).unwrap();
    store
        .db
        .put_cf(&execution_cf, cut_id.as_bytes(), b"conflict")
        .unwrap();
    assert!(matches!(
        store.install_certified_cut(&install, limits()),
        Err(CertifiedCutInstallError::ExecutionRecordConflict)
    ));
    assert!(
        store
            .db
            .get_cf(&store.cf(schema::CF_CUT).unwrap(), cut_id.as_bytes())
            .unwrap()
            .is_none()
    );

    store
        .db
        .delete_cf(&execution_cf, cut_id.as_bytes())
        .unwrap();
    store.install_certified_cut(&install, limits()).unwrap();
    let mut altered = encoded;
    altered[0] ^= 1;
    store
        .db
        .put_cf(&execution_cf, cut_id.as_bytes(), altered)
        .unwrap();
    assert!(matches!(
        store.install_certified_cut(&install, limits()),
        Err(CertifiedCutInstallError::ReplayConflict)
    ));
    drop(execution_cf);
    drop(store);
    remove_test_directory(path);
}
