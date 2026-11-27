use super::*;

#[test]
fn a_cut_from_a_foreign_chain_is_rejected() {
    let mut pair = pair("follow-chain-id");
    let produced = advance_with_receipt(&mut pair.producer);
    let mut payload = produced.payload;
    let commitment = payload.candidate.commitment();
    with_commitment(
        &mut payload,
        CutCommitment::new(
            Hash384([9; 48]),
            commitment.protocol_version(),
            commitment.height(),
            commitment.pacing_slot(),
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
    );
    assert_eq!(
        pair.follower
            .apply_certified_cut(payload)
            .unwrap_err()
            .to_string(),
        FollowError::ChainId.to_string()
    );
    pair.cleanup();
}

#[test]
fn a_certificate_does_not_excuse_a_different_transition() {
    let mut pair = pair("follow-tampered");
    let produced = advance_with_receipt(&mut pair.producer);
    let mut payload = produced.payload;
    let commitment = payload.candidate.commitment();
    with_commitment(
        &mut payload,
        CutCommitment::new(
            commitment.chain_id(),
            commitment.protocol_version(),
            commitment.height(),
            commitment.pacing_slot(),
            commitment.previous_cut_id(),
            Hash384([3; 48]),
            commitment.registration_root(),
            commitment.post_state_root(),
            commitment.validator_set_id(),
            commitment.params_hash(),
            commitment.transition_id(),
            commitment.availability_outcome_id(),
            commitment.availability_certificate_id(),
            commitment.parent_precommit_receipt_id(),
        ),
    );
    let before_pool = pair.follower.pool().len();
    let error = pair
        .follower
        .apply_certified_cut(payload)
        .expect_err("the unchanged certificate cannot authenticate a changed cut");
    assert!(matches!(error, CutEngineError::Verify(_)), "{error}");
    assert_eq!(pair.follower.chain().finalized_head().unwrap().height(), 0);
    assert_eq!(pair.follower.pool().len(), before_pool);
    pair.cleanup();
}

#[test]
fn the_same_availability_work_announced_twice_is_rejected() {
    let mut pair = pair("follow-dup-work");
    let produced = advance_with_receipt(&mut pair.producer);
    pair.follower.apply_certified_cut(produced.payload).unwrap();
    mine_to(&mut pair.producer, 2, [7; 40], 0);
    let produced = advance_with_receipt(&mut pair.producer);
    let mut payload = produced.payload;
    let repeated = payload.availability_admissions[0].clone();
    payload.availability_admissions.push(repeated);
    assert_eq!(
        pair.follower
            .apply_certified_cut(payload)
            .unwrap_err()
            .to_string(),
        FollowError::DuplicateAvailability.to_string()
    );
    pair.cleanup();
}

#[test]
fn raw_work_seen_before_its_cut_survives_into_the_cut_that_runs_it() {
    let mut pair = pair("follow-raw-height");
    let first = advance_with_receipt(&mut pair.producer);
    pair.follower.apply_certified_cut(first.payload).unwrap();

    mine_to(&mut pair.producer, 2, [7; 40], 0);
    let admitted = advance_with_receipt(&mut pair.producer);
    let raw = admitted.payload.availability_admissions[0].clone();
    pair.follower
        .pool_mut()
        .admit_raw_at(2, raw.header, raw.body)
        .expect("the raw block is valid at its availability height");

    pair.follower.apply_certified_cut(admitted.payload).unwrap();
    let executed = advance_with_receipt(&mut pair.producer);
    let followed = pair.follower.apply_certified_cut(executed.payload).unwrap();
    assert_eq!(followed.head.height(), 3);
    assert_same_state(&pair.producer, &pair.follower);
    pair.cleanup();
}

#[test]
fn certified_raw_work_survives_a_follower_restart() {
    let producer_path = directory("follow-availability-restart-a");
    let follower_path = directory("follow-availability-restart-b");
    let mut producer = engine(&producer_path);
    let mut follower = engine(&follower_path);

    let first = advance_with_receipt(&mut producer);
    follower.apply_certified_cut(first.payload).unwrap();
    let block_id = mine_to(&mut producer, 2, [7; 40], 0);
    let admitted = advance_with_receipt(&mut producer);
    follower.apply_certified_cut(admitted.payload).unwrap();
    assert!(follower.pool().get(block_id).is_some());
    drop(follower);

    let mut follower = engine(&follower_path);
    assert!(
        follower.pool().get(block_id).is_some(),
        "startup restores the raw work the registration queue names"
    );
    let executed = advance_with_receipt(&mut producer);
    follower
        .apply_certified_cut(executed.payload)
        .expect("the restored body can be run");
    assert_same_state(&producer, &follower);

    drop(follower);
    drop(producer);
    let _ = std::fs::remove_dir_all(&producer_path);
    let _ = std::fs::remove_dir_all(&follower_path);
}

#[test]
fn a_bad_cut_context_does_not_admit_its_raw_work() {
    let mut pair = pair("follow-context-before-work");
    let first = advance_with_receipt(&mut pair.producer);
    pair.follower.apply_certified_cut(first.payload).unwrap();
    mine_to(&mut pair.producer, 2, [7; 40], 0);
    let mut payload = advance_with_receipt(&mut pair.producer).payload;
    let commitment = payload.candidate.commitment();
    with_commitment(
        &mut payload,
        CutCommitment::new(
            Hash384([9; 48]),
            commitment.protocol_version(),
            commitment.height(),
            commitment.pacing_slot(),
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
    );

    let before = pair.follower.pool().len();
    assert_eq!(
        pair.follower
            .admit_cut_work(&payload)
            .unwrap_err()
            .to_string(),
        FollowError::ChainId.to_string()
    );
    assert_eq!(pair.follower.pool().len(), before);
    pair.cleanup();
}

#[test]
fn a_forged_availability_admission_never_reaches_pool_or_state() {
    let mut pair = pair("follow-staged-work");
    let first = advance_with_receipt(&mut pair.producer);
    pair.follower.apply_certified_cut(first.payload).unwrap();

    let detached_id = mine_to(&mut pair.producer, 2, [7; 40], 0);
    let detached = {
        let held = pair.producer.pool().get(detached_id).unwrap();
        RawWorkPayload {
            header: held.header.clone(),
            body: held.body.clone(),
        }
    };
    pair.producer.pool_mut().release([detached_id]);

    mine_to(&mut pair.producer, 2, [8; 40], 0);
    let produced = advance_with_receipt(&mut pair.producer);
    let mut forged = produced.payload.clone();
    forged.availability_admissions[0] = detached;

    let before_head = pair.follower.chain().finalized_head().unwrap();
    let before_utxo = utxo_root(&pair.follower);
    let before_pool = pair.follower.pool().len();
    assert!(matches!(
        pair.follower.apply_certified_cut(forged),
        Err(CutEngineError::AvailabilityReceiptDescriptorMismatch)
    ));
    assert_eq!(pair.follower.chain().finalized_head().unwrap(), before_head);
    assert_eq!(utxo_root(&pair.follower), before_utxo);
    assert_eq!(pair.follower.pool().len(), before_pool);

    pair.follower.apply_certified_cut(produced.payload).unwrap();
    assert_same_state(&pair.producer, &pair.follower);
    pair.cleanup();
}

#[test]
fn finalized_work_cannot_be_reintroduced_by_a_certified_availability_cut() {
    let mut pair = pair("follow-finalized-availability-replay");
    let first = advance_with_receipt(&mut pair.producer);
    pair.follower.apply_certified_cut(first.payload).unwrap();

    let block_id = mine_to(&mut pair.producer, 2, [7; 40], 0);
    let finalized_raw = {
        let work = pair.producer.pool().get(block_id).unwrap();
        RawWorkPayload {
            header: work.header.clone(),
            body: work.body.clone(),
        }
    };

    for _ in 0..3 {
        let produced = advance_with_receipt(&mut pair.producer);
        pair.follower.apply_certified_cut(produced.payload).unwrap();
    }
    assert_same_state(&pair.producer, &pair.follower);
    assert!(pair.follower.pool().get(block_id).is_none());

    let produced = advance_with_receipt(&mut pair.producer);
    assert!(produced.payload.availability_admissions.is_empty());
    let mut forged = produced.payload.clone();
    forged.availability_admissions.push(finalized_raw);

    let before_head = pair.follower.chain().finalized_head().unwrap();
    let before_utxo = utxo_root(&pair.follower);
    let before_pool = pair.follower.pool().len();
    assert!(matches!(
        pair.follower.apply_certified_cut(forged),
        Err(CutEngineError::AvailabilityReceiptDescriptorMismatch)
    ));
    assert_eq!(pair.follower.chain().finalized_head().unwrap(), before_head);
    assert_eq!(utxo_root(&pair.follower), before_utxo);
    assert_eq!(pair.follower.pool().len(), before_pool);

    pair.follower.apply_certified_cut(produced.payload).unwrap();
    assert_same_state(&pair.producer, &pair.follower);
    pair.cleanup();
}

#[test]
fn a_cut_that_leaves_out_a_registration_its_selection_names_is_rejected() {
    let mut pair = pair("follow-forged-registration");
    let first = advance_with_receipt(&mut pair.producer);
    pair.follower.apply_certified_cut(first.payload).unwrap();

    let block_id = mine_to(&mut pair.producer, 2, [7; 40], 0);
    let produced = advance_with_receipt(&mut pair.producer);
    assert_eq!(block_ids(&produced.payload.registrations), vec![block_id]);
    let mut forged = produced.payload.clone();
    forged.registrations.clear();

    let before_head = pair.follower.chain().finalized_head().unwrap();
    let before_utxo = utxo_root(&pair.follower);
    let before_pool = pair.follower.pool().len();
    assert!(matches!(
        pair.follower.apply_certified_cut(forged),
        Err(CutEngineError::AvailabilityRegistrationMismatch)
    ));
    assert_eq!(pair.follower.chain().finalized_head().unwrap(), before_head);
    assert_eq!(utxo_root(&pair.follower), before_utxo);
    assert_eq!(pair.follower.pool().len(), before_pool);

    pair.follower.apply_certified_cut(produced.payload).unwrap();
    assert_same_state(&pair.producer, &pair.follower);
    pair.cleanup();
}

#[test]
fn invalid_sync_work_cannot_hold_a_competing_cut_stage() {
    let mut pair = pair("follow-invalid-stage");
    let first = advance_with_receipt(&mut pair.producer);
    pair.follower.apply_certified_cut(first.payload).unwrap();

    let alternate_path = directory("follow-invalid-stage-alt");
    let mut alternate = engine(&alternate_path);
    advance_with_receipt(&mut alternate);

    mine_to(&mut pair.producer, 2, [7; 40], 0);
    let first_candidate = advance_with_receipt(&mut pair.producer).payload;
    mine_to(&mut alternate, 2, [8; 40], 0);
    let competing_candidate = advance_with_receipt(&mut alternate).payload;

    let announcement = first_candidate.announcement();
    let missing = pair.follower.missing_work(&announcement).unwrap();
    assert_eq!(missing.len(), 1);
    let raw = first_candidate.availability_admissions[0].clone();
    let malformed = WorkBody::new(
        ParentSet::new(vec![Hash384([0xa5; 48])]).unwrap(),
        Vec::new(),
        pair.follower
            .chain()
            .rules()
            .genesis()
            .execution_rules()
            .work_body(),
    )
    .unwrap();
    let error = pair
        .follower
        .stage_sync_work(
            announcement.candidate.id(),
            announcement.candidate.commitment().height(),
            raw.header,
            malformed,
        )
        .expect_err("a body that does not match its header is rejected");
    assert!(
        matches!(
            error,
            CutEngineError::Pool(WorkPoolError::Registration(WorkRegistrationError::Body(_)))
        ),
        "{error:?}"
    );

    assert!(
        pair.follower
            .missing_work(&competing_candidate.announcement())
            .is_ok(),
        "the invalid candidate must not retain the staging slot"
    );

    drop(alternate);
    let _ = std::fs::remove_dir_all(&alternate_path);
    pair.cleanup();
}

#[test]
fn a_follower_reopens_the_state_it_installed() {
    let mut pair = pair("follow-reopen");
    for _ in 0..3 {
        let produced = advance_with_receipt(&mut pair.producer);
        pair.follower.apply_certified_cut(produced.payload).unwrap();
    }
    let expected = pair.follower.chain().finalized_head().unwrap();
    let path = pair.follower_path.clone();
    let producer_path = pair.producer_path.clone();
    drop(pair.follower);
    drop(pair.producer);

    let reopened = crate::chain::bootstrap::ChainStore::open(&path, &manifest()).unwrap();
    assert_eq!(
        reopened.finalized_head().unwrap(),
        expected,
        "a durable install survives the reopen"
    );
    drop(reopened);
    let _ = std::fs::remove_dir_all(&producer_path);
    let _ = std::fs::remove_dir_all(&path);
}

fn committed_roots(node: &CutEngine) -> impl PartialEq + std::fmt::Debug + use<> {
    let chain = node.chain();
    let view = chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())
        .unwrap();
    (
        view.state(),
        view.emission_accounting_record().unwrap().commitment(),
        view.settlement_record().unwrap().commitment(),
        view.daa_record().unwrap().commitment(),
    )
}

#[test]
fn preparing_a_cut_writes_nothing() {
    let mut pair = pair("follow-prepare-clean");
    let first = advance_with_receipt(&mut pair.producer);
    pair.follower.apply_certified_cut(first.payload).unwrap();
    mine_to(&mut pair.producer, 2, [7; 40], 0);
    let produced = advance_with_receipt(&mut pair.producer);

    pair.follower.admit_cut_work(&produced.payload).unwrap();
    let before_head = pair.follower.chain().finalized_head().unwrap();
    let before_roots = committed_roots(&pair.follower);

    let prepared = pair
        .follower
        .prepare_certified_cut(produced.payload)
        .expect("the cut replays");
    assert_eq!(prepared.predecessor(), &before_head);
    assert_eq!(
        pair.follower.chain().finalized_head().unwrap(),
        before_head,
        "preparing left the head where it was"
    );
    assert_eq!(
        committed_roots(&pair.follower),
        before_roots,
        "preparing touched no committed root"
    );
    pair.cleanup();
}

#[test]
fn a_prepared_cut_cannot_install_on_a_moved_head() {
    let mut pair = pair("follow-stale-prepare");
    let produced = advance_with_receipt(&mut pair.producer);

    pair.follower.admit_cut_work(&produced.payload).unwrap();
    let stale = pair
        .follower
        .prepare_certified_cut(produced.payload.clone())
        .unwrap();
    pair.follower
        .apply_certified_cut(produced.payload)
        .expect("the cut installs once");

    let head = pair.follower.chain().finalized_head().unwrap();
    let roots = committed_roots(&pair.follower);
    let error = pair
        .follower
        .install_prepared_cut(stale)
        .expect_err("a prepared cut is bound to the head it was built on");
    assert!(matches!(error, CutEngineError::HeadMoved), "{error}");
    assert_eq!(pair.follower.chain().finalized_head().unwrap(), head);
    assert_eq!(
        committed_roots(&pair.follower),
        roots,
        "a refused install leaves nothing behind"
    );
    pair.cleanup();
}

#[test]
fn availability_stage_failures_keep_their_role() {
    assert!(matches!(
        stage_insert_failure(CutWorkRole::Availability, CutStageError::Arithmetic),
        CutEngineError::Follow(FollowError::AvailabilityArithmetic)
    ));
    assert!(matches!(
        stage_insert_failure(CutWorkRole::Availability, CutStageError::DuplicateWork),
        CutEngineError::Follow(FollowError::DuplicateAvailability)
    ));
}
