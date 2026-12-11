use super::*;
use crate::chain::engine::tests::{
    TEST_MINER_TAG, advance_with_receipt, directory, mine, prepare_signer,
};
use crate::chain::engine::warm_paths::{touched_by, warm_spent_outputs};
use crate::chain::engine::{CutEngine, CutEngineError};
use crate::chain::restart_tests::{
    FundedManifest, funded_manifest, reopen_with_manifest, signed_payment, signed_payment_at,
};
use crate::chain::work_pool::WorkPoolError;
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    ParentSet, RewardLock, WireTransaction, WorkBody, WorkHeader, tag_extranonce,
};

fn funded_node(name: &str) -> (CutEngine, FundedManifest) {
    let fixture = funded_manifest();
    let mut node = reopen_with_manifest(&directory(name), &fixture.manifest).unwrap();
    prepare_signer(&node);
    advance_with_receipt(&mut node);
    (node, fixture)
}

/// The state of the finalized head.
fn head_state(node: &CutEngine) -> tenrai_traidag::StateCommitment {
    let chain = node.chain();
    chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())
        .unwrap()
        .state()
}

/// The store reads the prefix's own warm-up of `outputs` makes at the finalized head.
fn prefix_store_reads(node: &CutEngine, outputs: Vec<OutPoint>) -> u64 {
    let chain = node.chain();
    let store = chain.store();
    let before = store.state_node_reads_for_measurement().store_reads;
    let view = store
        .finalized_state(chain.genesis(), chain.rules())
        .unwrap();
    warm_spent_outputs(&view.state_nodes(), view.state(), outputs);
    store.state_node_reads_for_measurement().store_reads - before
}

/// Checks a block carrying `transaction` as the network would hand it over.
fn check_block(node: &mut CutEngine, transaction: &WireTransaction) {
    let anchor = node.work_anchor().unwrap();
    let registration_height = anchor.finalized_height() + 1;
    let rules = node
        .chain()
        .rules()
        .at(registration_height)
        .execution_rules();
    let body = WorkBody::new(
        ParentSet::new(Vec::new()).unwrap(),
        vec![transaction.clone()],
        rules.work_body(),
    )
    .unwrap();
    for nonce in 0..4_096_u32 {
        let mut nonce_bytes = [0_u8; 32];
        nonce_bytes[..4].copy_from_slice(&nonce.to_be_bytes());
        let header = WorkHeader::new(
            rules.chain_id(),
            anchor.work_ref(),
            body.parents_root(),
            body.payload_root(),
            u32::try_from(body.encode().len()).unwrap(),
            rules.work_mass().payload_mass(&body).unwrap(),
            RewardLock::key_mldsa65([0x5a; 40]).unwrap(),
            nonce_bytes,
            tag_extranonce(TEST_MINER_TAG, [0x33; 32]).unwrap(),
        )
        .unwrap();
        match node.verify_and_authorize_raw(registration_height, header, body.clone()) {
            Ok(_) => return,
            Err(CutEngineError::Pool(WorkPoolError::Registration(_))) => {}
            Err(error) => panic!("the block was refused: {error}"),
        }
    }
    panic!("no nonce met the development target within the probe budget");
}

#[test]
fn outputs_loaded_ahead_leave_nothing_for_the_prefix_to_read() {
    let (node, fixture) = funded_node("warm-ahead-load");
    let payment = signed_payment(&node, fixture.outpoint, fixture.amount, &fixture.owner);
    let outputs = touched_by([&payment]);
    let requests = node.warm_ahead.requests();
    requests.wait_idle();
    let store = node.chain().store();

    store.clear_node_cache_for_measurement();
    assert!(
        prefix_store_reads(&node, outputs.clone()) > 0,
        "with a cold cache the prefix reads the paths from the store"
    );

    store.clear_node_cache_for_measurement();
    requests.request(node.chain(), head_state(&node), outputs.clone());
    requests.wait_idle();
    assert_eq!(prefix_store_reads(&node, outputs), 0);
}

#[test]
fn the_pool_asks_to_load_the_paths_of_each_transaction_it_takes_in() {
    let (mut node, fixture) = funded_node("warm-ahead-pool");
    let payment = signed_payment(&node, fixture.outpoint, fixture.amount, &fixture.owner);
    let requests = node.warm_ahead.requests();
    requests.wait_idle();
    let asked = requests.requested();

    node.admit_transaction_bytes(&payment.canonical_bytes())
        .unwrap();
    assert_eq!(requests.requested() - asked, touched_by([&payment]).len());

    let refused = node.admit_transaction_bytes(&payment.canonical_bytes());
    assert!(refused.is_err(), "the pool holds the payment already");
    assert_eq!(
        requests.requested() - asked,
        touched_by([&payment]).len(),
        "a refused transaction asks for nothing"
    );
    requests.wait_idle();
}

#[test]
fn a_block_asks_only_for_the_transactions_no_check_passed_before() {
    let (mut node, fixture) = funded_node("warm-ahead-block");
    let pooled = signed_payment(&node, fixture.outpoint, fixture.amount, &fixture.owner);
    let unpooled = signed_payment_at(&node, fixture.outpoint, fixture.amount, &fixture.owner, 2);
    assert_ne!(pooled.transaction_id(), unpooled.transaction_id());
    let requests = node.warm_ahead.requests();
    node.admit_transaction_bytes(&pooled.canonical_bytes())
        .unwrap();
    requests.wait_idle();

    let asked = requests.requested();
    check_block(&mut node, &pooled);
    assert_eq!(requests.requested(), asked, "the pool checked this payment");

    check_block(&mut node, &unpooled);
    assert_eq!(requests.requested() - asked, touched_by([&unpooled]).len());
    requests.wait_idle();
}

#[test]
fn requests_past_the_queue_or_after_the_engine_stopped_are_left_to_the_prefix() {
    let (node, _) = funded_node("warm-ahead-limits");
    let outputs = |seed: u8, count: usize| {
        (0..count)
            .map(|index| OutPoint {
                transaction_id: Hash384([seed; 48]),
                output_index: u32::try_from(index).unwrap(),
            })
            .collect::<Vec<_>>()
    };

    let detached = WarmRequests::detached();
    let state = head_state(&node);
    detached.request(node.chain(), state, outputs(7, QUEUED - 2));
    detached.request(node.chain(), state, outputs(8, 5));
    assert_eq!(detached.queued(), QUEUED);

    let warm = WarmAhead::start();
    let requests = warm.requests();
    drop(warm);
    requests.request(node.chain(), state, outputs(9, 3));
    assert_eq!(requests.queued(), 0);
}

#[test]
fn loading_ahead_leaves_the_store_free_for_a_template() {
    let (mut node, fixture) = funded_node("warm-ahead-template");
    let payment = signed_payment(&node, fixture.outpoint, fixture.amount, &fixture.owner);
    let requests = node.warm_ahead.requests();
    requests.wait_idle();
    let chain = node.chain().clone();
    // The expiry job takes the install lock while it deletes what the cut made due.
    assert!(
        chain
            .store()
            .settle_state_expiry_for_measurement(std::time::Duration::from_secs(60))
            .unwrap()
    );
    let held = chain
        .store()
        .try_finalized_state(chain.genesis(), chain.rules());
    assert!(held.is_ok(), "nothing holds the store");
    drop(held);
    node.admit_transaction_bytes(&payment.canonical_bytes())
        .unwrap();
    for _ in 0..200 {
        assert!(
            chain
                .store()
                .try_finalized_state(chain.genesis(), chain.rules())
                .is_ok(),
            "the load ahead takes no install lock"
        );
    }
    requests.wait_idle();
}

/// Checks a block without transactions as the network hands it over; the pool does not take it.
fn check_empty_block(node: &mut CutEngine) {
    let anchor = node.work_anchor().unwrap();
    let registration_height = anchor.finalized_height() + 1;
    let rules = node
        .chain()
        .rules()
        .at(registration_height)
        .execution_rules();
    let body = WorkBody::new(
        ParentSet::new(Vec::new()).unwrap(),
        Vec::new(),
        rules.work_body(),
    )
    .unwrap();
    for nonce in 0..4_096_u32 {
        let mut nonce_bytes = [0_u8; 32];
        nonce_bytes[..4].copy_from_slice(&nonce.to_be_bytes());
        let header = WorkHeader::new(
            rules.chain_id(),
            anchor.work_ref(),
            body.parents_root(),
            body.payload_root(),
            u32::try_from(body.encode().len()).unwrap(),
            rules.work_mass().payload_mass(&body).unwrap(),
            RewardLock::key_mldsa65([0x5b; 40]).unwrap(),
            nonce_bytes,
            tag_extranonce(TEST_MINER_TAG, [0x34; 32]).unwrap(),
        )
        .unwrap();
        match node.verify_and_authorize_raw(registration_height, header, body.clone()) {
            Ok(_) => return,
            Err(CutEngineError::Pool(WorkPoolError::Registration(_))) => {}
            Err(error) => panic!("the block was refused: {error}"),
        }
    }
    panic!("no nonce met the development target within the probe budget");
}

#[test]
fn a_cut_warm_up_asks_to_load_the_rewards_of_the_anchors_after_the_next_ahead() {
    use crate::chain::engine::warm_paths::{LATER_ANCHORS, later_rewards};
    let (mut node, _fixture) = funded_node("warm-ahead-later-rewards");
    let registration_height = node.work_anchor().unwrap().finalized_height() + 1;
    mine(&mut node, registration_height);
    advance_with_receipt(&mut node);
    let later = (0..400)
        .find_map(|_| {
            let chain = node.chain().clone();
            let view = chain
                .store()
                .finalized_state(chain.genesis(), chain.rules())
                .unwrap();
            let later = later_rewards(chain.rules(), &view, &view.state_nodes(), LATER_ANCHORS);
            if later.is_empty() {
                advance_with_receipt(&mut node);
                return None;
            }
            Some(later)
        })
        .expect("the registered block's anchor comes within the anchors after the next");

    let requests = node.warm_ahead.requests();
    let asked = requests.requested();
    node.next_cut_paths().unwrap().warm();
    assert_eq!(requests.requested() - asked, later.len());
}

#[test]
fn a_block_asks_to_load_the_path_of_the_status_record_its_registration_writes() {
    let (mut node, _fixture) = funded_node("warm-ahead-block-status");
    let requests = node.warm_ahead.requests();
    let asked = requests.requested_blocks();
    check_empty_block(&mut node);
    assert_eq!(requests.requested_blocks() - asked, 1);
    requests.wait_idle();
}
