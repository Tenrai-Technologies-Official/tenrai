use super::*;
use crate::rocks::test_support::{remove_test_directory, test_directory};

#[test]
fn malformed_state_or_budget_failure_leaves_no_partial_cut() {
    let path = test_directory("preflight");
    let store_identity = identity();
    let store = initialized_store(&path, store_identity);
    let first = record(store_identity, hash(4), 1, 40);
    let malformed = CertifiedCutInstall::test_new(
        first.clone(),
        genesis(store_identity),
        execution_record(&first, &[]),
        vec![0; 8],
        daa_state_record(1),
        emission_state_record(1),
        emission_accounting_record(1, store_identity.chain_id()),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );
    assert!(matches!(
        store.install_certified_cut(&malformed, limits()),
        Err(CertifiedCutInstallError::StateCommitment(_))
    ));
    assert!(
        store
            .db
            .get_cf(
                &store.cf(schema::CF_CUT).unwrap(),
                first.cut_id().as_bytes()
            )
            .unwrap()
            .is_none()
    );

    let wrong_daa = CertifiedCutInstall::test_new(
        first.clone(),
        genesis(store_identity),
        execution_record(&first, &[]),
        first.candidate().state().encode().to_vec(),
        daa_state_record(2),
        emission_state_record(1),
        emission_accounting_record(1, store_identity.chain_id()),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );
    assert!(matches!(
        store.install_certified_cut(&wrong_daa, limits()),
        Err(CertifiedCutInstallError::DaaStateRootMismatch)
    ));
    assert!(
        store
            .db
            .get_cf(
                &store.cf(schema::CF_DAA_STATE).unwrap(),
                daa_state_record(2).commitment().as_bytes()
            )
            .unwrap()
            .is_none()
    );

    let wrong_emission = CertifiedCutInstall::test_new(
        first.clone(),
        genesis(store_identity),
        execution_record(&first, &[]),
        first.candidate().state().encode().to_vec(),
        daa_state_record(1),
        emission_state_record(2),
        emission_accounting_record(1, store_identity.chain_id()),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );
    assert!(matches!(
        store.install_certified_cut(&wrong_emission, limits()),
        Err(CertifiedCutInstallError::EmissionStateRootMismatch)
    ));

    let constrained = CertifiedCutInstallLimits::new(
        CommitBudgetLimits::new(
            CommitFootprint::new(3, 1_000_000),
            CommitFootprint::new(1, 1),
        )
        .unwrap(),
        CertifiedCutRecordLimits::new(1, 1, 1, 16, 4_096, 16, 16).unwrap(),
        TEST_EXECUTION_WORK_LIMIT,
    )
    .unwrap();
    let valid = request(
        first.clone(),
        genesis(store_identity),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );
    assert!(matches!(
        store.install_certified_cut(&valid, constrained),
        Err(CertifiedCutInstallError::Budget(
            CommitBudgetError::RecordLimit { .. }
        ))
    ));
    assert_eq!(
        store
            .db
            .get_cf(&store.cf(schema::CF_META).unwrap(), b"finalized_head")
            .unwrap(),
        Some(genesis(store_identity).as_bytes().to_vec())
    );
    drop(store);
    remove_test_directory(path);
}

#[test]
fn replay_is_rejected_without_rewriting_the_finalized_head() {
    let path = test_directory("replay");
    let store_identity = identity();
    let store = initialized_store(&path, store_identity);
    let first = record(store_identity, hash(4), 1, 50);
    let install = request(
        first.clone(),
        genesis(store_identity),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );
    store.install_certified_cut(&install, limits()).unwrap();
    let before = store
        .db
        .get_cf(&store.cf(schema::CF_META).unwrap(), b"finalized_head")
        .unwrap();

    assert!(matches!(
        store.install_certified_cut(&install, limits()),
        Err(CertifiedCutInstallError::Replay)
    ));
    assert_eq!(
        store
            .db
            .get_cf(&store.cf(schema::CF_META).unwrap(), b"finalized_head")
            .unwrap(),
        before
    );
    let accounting = emission_accounting_record(1, store_identity.chain_id());
    let accounting_cf = store.cf(schema::CF_STATE_VALUE).unwrap();
    let mut altered = store
        .db
        .get_cf(&accounting_cf, accounting.commitment().as_bytes())
        .unwrap()
        .unwrap();
    altered[0] ^= 1;
    store
        .db
        .put_cf(&accounting_cf, accounting.commitment().as_bytes(), altered)
        .unwrap();
    assert!(matches!(
        store.install_certified_cut(&install, limits()),
        Err(CertifiedCutInstallError::ReplayConflict)
    ));
    drop(accounting_cf);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn replay_accepts_distinct_valid_certificate_bytes_for_the_same_candidate() {
    let path = test_directory("replay-distinct-certificate");
    let store_identity = identity();
    let store = initialized_store(&path, store_identity);
    let template = record(store_identity, hash(4), 1, 54);
    let signer = MlDsa65KeygenSeed::from_bytes([55; 32]);
    let first =
        record_with_signed_certificate(&template, &signer, [56; ML_DSA65_SIGNING_RANDOMNESS_BYTES]);
    let replay =
        record_with_signed_certificate(&template, &signer, [57; ML_DSA65_SIGNING_RANDOMNESS_BYTES]);
    assert_eq!(first.candidate(), replay.candidate());
    assert_ne!(first.certificate().encode(), replay.certificate().encode());

    let first_install = request(
        first,
        genesis(store_identity),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );
    let replay_install = request(
        replay,
        genesis(store_identity),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );
    store
        .install_certified_cut(&first_install, limits())
        .unwrap();
    assert!(matches!(
        store.install_certified_cut(&replay_install, limits()),
        Err(CertifiedCutInstallError::Replay)
    ));

    drop(store);
    remove_test_directory(path);
}

#[test]
fn replay_with_distinct_certificate_rejects_a_state_record_mismatch() {
    let path = test_directory("replay-state-mismatch");
    let store_identity = identity();
    let store = initialized_store(&path, store_identity);
    let template = record(store_identity, hash(4), 1, 58);
    let signer = MlDsa65KeygenSeed::from_bytes([59; 32]);
    let first =
        record_with_signed_certificate(&template, &signer, [60; ML_DSA65_SIGNING_RANDOMNESS_BYTES]);
    let replay =
        record_with_signed_certificate(&template, &signer, [61; ML_DSA65_SIGNING_RANDOMNESS_BYTES]);
    let cut_id = first.cut_id();
    let first_install = request(
        first,
        genesis(store_identity),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );
    let replay_install = request(
        replay,
        genesis(store_identity),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );
    store
        .install_certified_cut(&first_install, limits())
        .unwrap();

    let state_cf = store.cf(schema::CF_CUT_STATE).unwrap();
    let mut altered = store
        .db
        .get_cf(&state_cf, cut_id.as_bytes())
        .unwrap()
        .unwrap();
    altered[0] ^= 1;
    store
        .db
        .put_cf(&state_cf, cut_id.as_bytes(), altered)
        .unwrap();
    assert!(matches!(
        store.install_certified_cut(&replay_install, limits()),
        Err(CertifiedCutInstallError::ReplayConflict)
    ));

    drop(state_cf);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn successor_install_rejects_a_missing_verified_finality_marker() {
    let path = test_directory("verified-finality");
    let store_identity = identity();
    let store = initialized_store(&path, store_identity);
    let first = record(store_identity, hash(4), 1, 52);
    let first_install = request(
        first.clone(),
        genesis(store_identity),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );
    store
        .install_certified_cut(&first_install, limits())
        .unwrap();
    store
        .db
        .delete_cf(
            &store.cf(schema::CF_VERIFIED_FINALITY).unwrap(),
            first.cut_id().as_bytes(),
        )
        .unwrap();

    let successor = record(store_identity, first.cut_id(), 2, 53);
    let successor_id = successor.cut_id();
    let successor_install = request(
        successor,
        head_for(&first),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );
    assert!(matches!(
        store.install_certified_cut(&successor_install, limits()),
        Err(CertifiedCutInstallError::VerifiedFinalityMissing)
    ));
    assert!(
        store
            .db
            .get_cf(&store.cf(schema::CF_CUT).unwrap(), successor_id.as_bytes())
            .unwrap()
            .is_none()
    );
    drop(store);
    remove_test_directory(path);
}

#[test]
fn distinct_same_height_cuts_record_safety_evidence_and_durably_halt() {
    let path = test_directory("conflict");
    let store_identity = identity();
    let store = initialized_store(&path, store_identity);
    let first = record(store_identity, hash(4), 1, 60);
    let first_install = request(
        first.clone(),
        genesis(store_identity),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );
    store
        .install_certified_cut(&first_install, limits())
        .unwrap();
    let head = store
        .db
        .get_cf(&store.cf(schema::CF_META).unwrap(), b"finalized_head")
        .unwrap();

    let competing = record(store_identity, hash(4), 1, 70);
    let competing_install = request(
        competing,
        genesis(store_identity),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );
    assert!(matches!(
        store.install_certified_cut(&competing_install, limits()),
        Err(CertifiedCutInstallError::FinalityConflict { height: 1 })
    ));
    assert_eq!(
        store
            .db
            .get_cf(&store.cf(schema::CF_META).unwrap(), b"finalized_head")
            .unwrap(),
        head
    );
    assert_eq!(
        store
            .db
            .get_cf(&store.cf(schema::CF_META).unwrap(), b"finality_halted")
            .unwrap(),
        Some(vec![1])
    );
    let evidence = store.cf(schema::CF_SAFETY_EVIDENCE).unwrap();
    assert_eq!(
        store.db.iterator_cf(&evidence, IteratorMode::Start).count(),
        1
    );
    assert!(matches!(
        store.install_certified_cut(&competing_install, limits()),
        Err(CertifiedCutInstallError::FinalityHalted)
    ));
    assert_eq!(
        store.db.iterator_cf(&evidence, IteratorMode::Start).count(),
        1
    );
    drop(evidence);

    let successor = record(store_identity, first.cut_id(), 2, 71);
    let successor_id = successor.cut_id();
    let blocked_node = hash(72);
    let successor_install = request(
        successor,
        head_for(&first),
        vec![StateWrite::new(blocked_node, b"blocked-state".to_vec())],
        Vec::new(),
        Vec::new(),
    );
    assert!(matches!(
        store.install_certified_cut(&successor_install, limits()),
        Err(CertifiedCutInstallError::FinalityHalted)
    ));
    assert!(
        store
            .db
            .get_cf(&store.cf(schema::CF_CUT).unwrap(), successor_id.as_bytes())
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .db
            .get_cf(
                &store.cf(schema::CF_STATE_NODE).unwrap(),
                blocked_node.as_bytes(),
            )
            .unwrap()
            .is_none()
    );
    drop(store);

    let reopened = TraiDagStore::open(&path, store_identity).unwrap();
    assert!(matches!(
        reopened.install_certified_cut(&successor_install, limits()),
        Err(CertifiedCutInstallError::FinalityHalted)
    ));
    assert_eq!(
        reopened
            .db
            .get_cf(&reopened.cf(schema::CF_META).unwrap(), b"finalized_head")
            .unwrap(),
        head
    );
    assert!(
        reopened
            .db
            .get_cf(
                &reopened.cf(schema::CF_CUT).unwrap(),
                successor_id.as_bytes()
            )
            .unwrap()
            .is_none()
    );
    assert!(
        reopened
            .db
            .get_cf(
                &reopened.cf(schema::CF_STATE_NODE).unwrap(),
                blocked_node.as_bytes(),
            )
            .unwrap()
            .is_none()
    );
    drop(reopened);
    remove_test_directory(path);
}

#[test]
fn state_address_conflicts_abort_the_next_cut_before_head_update() {
    let path = test_directory("state-conflict");
    let store_identity = identity();
    let store = initialized_store(&path, store_identity);
    let first = record(store_identity, hash(4), 1, 80);
    let node_key = hash(90);
    let first_install = request(
        first.clone(),
        genesis(store_identity),
        vec![StateWrite::new(node_key, b"first".to_vec())],
        Vec::new(),
        Vec::new(),
    );
    store
        .install_certified_cut(&first_install, limits())
        .unwrap();

    let second = record(store_identity, first.cut_id(), 2, 81);
    let second_install = request(
        second.clone(),
        head_for(&first),
        vec![StateWrite::new(node_key, b"different".to_vec())],
        Vec::new(),
        Vec::new(),
    );
    assert!(matches!(
        store.install_certified_cut(&second_install, limits()),
        Err(CertifiedCutInstallError::StateNodeConflict)
    ));
    assert!(
        store
            .db
            .get_cf(
                &store.cf(schema::CF_CUT).unwrap(),
                second.cut_id().as_bytes()
            )
            .unwrap()
            .is_none()
    );
    assert_eq!(
        store
            .db
            .get_cf(&store.cf(schema::CF_META).unwrap(), b"finalized_head")
            .unwrap(),
        Some(head_for(&first).as_bytes().to_vec())
    );
    drop(store);
    remove_test_directory(path);
}
