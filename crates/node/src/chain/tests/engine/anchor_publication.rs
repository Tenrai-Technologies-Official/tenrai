use super::*;
use crate::chain::fees::assert_value_conserved;
use crate::chain::restart_tests::{funded_manifest, reopen_with_manifest};
use std::collections::BTreeSet;
use tenrai_client_api::TransactionLifecycle;
use tenrai_primitives::SpendLock;
use tenrai_traidag::{AnchorIndexError, FinalizedAnchorDescriptor, StateCommitment, UtxoMap};

fn state_and_money(node: &CutEngine) -> (FinalizedHead, StateCommitment, Hash384) {
    let chain = node.chain();
    let view = chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())
        .unwrap();
    assert_value_conserved(&view);
    (
        view.head(),
        view.state(),
        view.emission_accounting_record().unwrap().commitment(),
    )
}

fn amount(node: &CutEngine, outpoint: OutPoint) -> Option<u128> {
    let chain = node.chain();
    let view = chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())
        .unwrap();
    UtxoMap::from_root(view.state().utxo().root())
        .get(&view.state_nodes(), outpoint)
        .unwrap()
        .map(|record| record.amount())
}

#[test]
fn a_follower_rejects_an_anchor_publication_fault_before_wal_and_retries_the_same_cut() {
    let paths = [
        directory("anchor-publication-source"),
        directory("anchor-publication-follower"),
    ];
    let fixture = funded_manifest();
    let mut producer = reopen_with_manifest(&paths[0], &fixture.manifest).unwrap();
    let mut follower = CutEngine::new(
        ChainStore::open(&paths[1], &fixture.manifest).unwrap(),
        Vec::new(),
    )
    .unwrap();
    prepare_signer(&producer);
    let first = advance_with_receipt(&mut producer);
    follower.apply_certified_cut(first.payload).unwrap();
    let payment = signed_payment_at(
        &follower,
        fixture.outpoint,
        fixture.amount,
        &fixture.owner,
        2,
    );
    let id = payment.transaction_id();
    follower
        .admit_transaction_bytes(&payment.canonical_bytes())
        .unwrap();
    let template = follower
        .work_template(SpendLock::key_mldsa65([0x2a; 40]).unwrap(), 10)
        .unwrap();
    assert_eq!(template.registration_height, 2);
    let reserved = (BTreeSet::from([fixture.outpoint]), true, true);
    assert_eq!(follower.mempool().reservation_state_for_test(id), reserved);
    let before = state_and_money(&follower);
    let old_anchor = follower.work_anchor();
    let old_index = follower.pool().anchors().clone();

    let next = advance_with_receipt(&mut producer);
    let expected = producer.work_anchor().unwrap();
    let mut faulty = expected.encode();
    // Inject a contradictory future local cache descriptor through the existing index API.
    // The old ordering advances the durable head before discovering this publication fault.
    faulty[104..136].fill(1);
    let faulty = FinalizedAnchorDescriptor::from_bytes(&faulty).unwrap();
    assert_ne!(faulty, expected);
    follower
        .pool_mut()
        .anchors_mut()
        .restore(next.head, faulty)
        .unwrap();
    assert!(matches!(
        follower.apply_certified_cut(next.payload.clone()),
        Err(CutEngineError::AnchorIndex(
            AnchorIndexError::ConflictingDescriptor
        ))
    ));
    assert_eq!(
        state_and_money(&follower),
        before,
        "publication faults must precede durable changes"
    );
    assert_eq!(follower.work_anchor(), old_anchor);
    assert_eq!(amount(&follower, fixture.outpoint), Some(fixture.amount));
    assert_eq!(follower.mempool().reservation_state_for_test(id), reserved);
    assert_eq!(
        follower.local_transaction_status(id).unwrap().lifecycle,
        TransactionLifecycle::Processing
    );

    *follower.pool_mut().anchors_mut() = old_index;
    let retried = follower.apply_certified_cut(next.payload).unwrap();
    assert_eq!(retried.head, next.head);
    assert_eq!(follower.work_anchor(), Some(expected));
    assert_eq!(
        follower
            .anchor_locator(expected.work_ref())
            .unwrap()
            .height(),
        next.head.height()
    );
    assert_eq!(state_and_money(&follower), state_and_money(&producer));
    assert_eq!(amount(&follower, fixture.outpoint), Some(fixture.amount));
    assert_eq!(follower.mempool().reservation_state_for_test(id), reserved);
    drop(follower);
    let reopened = CutEngine::new(
        ChainStore::open(&paths[1], &fixture.manifest).unwrap(),
        Vec::new(),
    )
    .unwrap();
    assert_eq!(reopened.work_anchor(), Some(expected));
    assert_eq!(state_and_money(&reopened), state_and_money(&producer));
    drop((producer, reopened));
    for path in paths {
        let _ = std::fs::remove_dir_all(path);
    }
}

#[test]
fn a_prepared_anchor_publishes_the_next_upgrade_limits_without_reloading_the_head() {
    let path = directory("prepared-upgrade-anchor");
    let manifest = manifest_with_upgrade(3);
    let mut node = CutEngine::new(ChainStore::open(&path, &manifest).unwrap(), seats()).unwrap();
    prepare_signer(&node);
    advance_with_receipt(&mut node);
    let predecessor = node.chain().finalized_head().unwrap();
    let predecessor_daa = {
        let chain = node.chain();
        chain
            .store()
            .finalized_state(chain.genesis(), chain.rules())
            .unwrap()
            .daa_record()
            .unwrap()
    };
    let prepared = node.build_candidate().unwrap();
    let expected_head = *prepared.head();
    let expected_anchor = prepared.work_anchor.anchor.descriptor;
    let prepared_daa = prepared.work_anchor.successor_daa;
    assert!(matches!(
        node.prepare_work_anchor(&prepared.certified, predecessor_daa),
        Err(CutEngineError::Anchor(
            tenrai_traidag::FinalizedAnchorDerivationError::DaaRoot
        ))
    ));
    assert_eq!(node.chain().finalized_head().unwrap(), predecessor);
    let (profile, fit) = prepared.work_anchor.upgrade.unwrap();
    assert_eq!(profile, node.chain().rules().at(3));
    assert_eq!(prepared_daa.next_finalized_height(), 3);
    assert_eq!(
        prepared_daa.controller_segment_id(),
        profile.controller_segment_id()
    );
    let execution = profile.execution_rules();
    assert_eq!(
        fit,
        transaction_fit(execution.work_body(), execution.work_mass()).unwrap()
    );
    let installed = node.install_candidate(prepared).unwrap();
    assert_eq!(installed.head, expected_head);
    assert_eq!(node.work_anchor(), Some(expected_anchor));
    assert_eq!(
        expected_anchor.registration_profile_id(),
        profile.admission().profile_id()
    );
    assert_eq!(
        expected_anchor.work_profile_id(),
        execution.work_profile_id()
    );
    {
        let chain = node.chain();
        let view = chain
            .store()
            .finalized_state(chain.genesis(), chain.rules())
            .unwrap();
        assert_value_conserved(&view);
        assert_eq!(prepared_daa, view.successor_daa().unwrap());
        assert_eq!(
            derive_finalized_anchor(chain.rules(), view.resolved(), view.daa_record().unwrap())
                .unwrap(),
            expected_anchor
        );
    }
    drop(node);
    let reopened = CutEngine::new(ChainStore::open(&path, &manifest).unwrap(), seats()).unwrap();
    assert_eq!(reopened.work_anchor(), Some(expected_anchor));
    drop(reopened);
    let _ = std::fs::remove_dir_all(path);
}
