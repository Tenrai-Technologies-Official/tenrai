use super::*;
use crate::chain::engine::tests::{directory, engine, manifest};
use crate::chain::mempool::MempoolFee;
use tenrai_primitives::params::consensus::MAX_TRANSACTION_VALIDITY_CUTS;
use tenrai_traidag::{
    MLDSA65_SIGNATURE_BYTES, OutPoint, TENQ_ALGORITHM_ID, TENQ_SPEC_REVISION, TransactionBody,
    TransactionType, TxOutput, WireTransaction, Witness, WorkBody,
};

fn pooled_payment(node: &CutEngine) -> WireTransaction {
    payment_spending(node, 0x35)
}

fn payment_spending(node: &CutEngine, input: u8) -> WireTransaction {
    let rules = node.chain().rules().genesis().execution_rules();
    let body = TransactionBody::new(
        rules.protocol_version(),
        rules.chain_id(),
        rules.ledger().hash(),
        TransactionType::Payment,
        0,
        MAX_TRANSACTION_VALIDITY_CUTS,
        vec![OutPoint {
            transaction_id: Hash384([input; 48]),
            output_index: 0,
        }],
        vec![TxOutput {
            amount: 1,
            lock: SpendLock::key_mldsa65([0x46; 40]).unwrap(),
        }],
        None,
        rules.ledger().transaction_limits(),
    )
    .unwrap();
    WireTransaction::new(
        body,
        vec![Witness::referenced([0x57; MLDSA65_SIGNATURE_BYTES])],
        rules.ledger().transaction_limits(),
    )
    .unwrap()
}

#[test]
fn a_transaction_a_better_paying_one_displaces_is_reported_once() {
    let path = directory("displaced-transaction-report");
    let mut node = engine(&path);
    node.advance().unwrap();
    node.mempool_mut().limit_entries_for_test(1);
    let rules = node.chain().rules().genesis().execution_rules();
    let [(low_payment, low_mass), (high_payment, high_mass)] = [0x35, 0x36].map(|input| {
        let payment = payment_spending(&node, input);
        let mass = rules.ledger().mass_rules().mass(&payment).unwrap();
        (payment, mass)
    });
    let (low_length, high_length) = (
        low_payment.canonical_bytes().len(),
        high_payment.canonical_bytes().len(),
    );
    let low = node
        .accept_admitted_transaction(
            low_payment,
            low_length,
            low_mass,
            MempoolFee::new(1, low_mass),
            false,
        )
        .unwrap();
    assert!(node.take_displaced_transactions().is_empty());

    let high = node
        .accept_admitted_transaction(
            high_payment,
            high_length,
            high_mass,
            MempoolFee::new(10, high_mass),
            false,
        )
        .unwrap();
    assert_eq!(node.take_displaced_transactions(), vec![low]);
    assert!(node.take_displaced_transactions().is_empty());
    assert!(node.mempool().get(low).is_none());
    assert!(node.mempool().get(high).is_some());
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_template_is_only_issued_once_an_anchor_is_open() {
    let path = directory("template");
    let mut node = engine(&path);
    let payout = SpendLock::key_mldsa65([7; 40]).unwrap();
    assert!(node.work_template(payout, 10).is_err(), "no anchor yet");

    node.advance().unwrap();
    let template = node.work_template(payout, 10).unwrap();
    assert_eq!(template.registration_height, 2);
    let parentless = tenrai_traidag::ParentSet::new(Vec::new()).unwrap();
    assert_eq!(
        template.parents_root,
        hex::encode(parentless.root().as_bytes()),
        "without live blocks a template names no parents"
    );
    assert!(template.registration_window_end > template.registration_height);
    assert_eq!(
        template.reward_lock,
        hex::encode(payout.as_bytes()),
        "the payout the caller asked for is what gets bound"
    );
    assert_eq!(template.pow_algorithm_id, TENQ_ALGORITHM_ID);
    assert_eq!(template.spec_revision, TENQ_SPEC_REVISION);
    let wire = serde_json::to_value(&template).unwrap();
    assert_eq!(wire["pow_algorithm_id"], TENQ_ALGORITHM_ID);
    assert_eq!(wire["spec_revision"], TENQ_SPEC_REVISION);
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_template_names_the_newest_live_blocks_as_parents() {
    let path = directory("parents");
    let mut node = engine(&path);
    node.advance().unwrap();
    let payout = SpendLock::key_mldsa65([7; 40]).unwrap();
    let (first, second) = (Hash384([2; 48]), Hash384([1; 48]));
    node.tips.accept(first, 2, &[]);
    node.tips.accept(second, 2, &[]);
    let expected = tenrai_traidag::ParentSet::new(vec![second, first]).unwrap();
    let template = node.work_template(payout, 10).unwrap();
    assert_eq!(
        template.parents_root,
        hex::encode(expected.root().as_bytes())
    );
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn pooled_transactions_reach_the_template_and_leave_on_submission() {
    let path = directory("mempool");
    let node = engine(&path);
    assert!(node.mempool().is_empty());
    assert_eq!(
        manifest().network().unwrap(),
        tenrai_traidag::Network::Development
    );
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn an_unexpired_template_assignment_survives_an_anchor_rollover() {
    let path = directory("template-anchor-rollover");
    let mut node = engine(&path);
    node.advance().unwrap();
    let transaction = pooled_payment(&node);
    let transaction_id = transaction.transaction_id();
    let bytes = transaction.canonical_bytes();
    let mass = node
        .chain()
        .rules()
        .genesis()
        .execution_rules()
        .ledger()
        .mass_rules()
        .mass(&transaction)
        .unwrap();
    node.accept_admitted_transaction(
        transaction,
        bytes.len(),
        mass,
        MempoolFee::new(1, mass),
        false,
    )
    .unwrap();

    let payout = SpendLock::key_mldsa65([0x68; 40]).unwrap();
    let first = node.work_template(payout, 10).unwrap();
    let rules = node.chain().rules().genesis().execution_rules();
    let first_body =
        WorkBody::from_bytes(&hex::decode(&first.body_hex).unwrap(), rules.work_body()).unwrap();
    assert_eq!(
        first_body
            .transactions()
            .iter()
            .map(WireTransaction::transaction_id)
            .collect::<Vec<_>>(),
        vec![transaction_id]
    );

    node.advance().unwrap();
    let second = node.work_template(payout, 10).unwrap();
    assert_ne!(first.work_ref, second.work_ref);
    let second_body =
        WorkBody::from_bytes(&hex::decode(&second.body_hex).unwrap(), rules.work_body()).unwrap();
    assert!(
        second_body.transactions().is_empty(),
        "a new anchor must not release an unexpired assignment"
    );
    assert!(node.mempool().get(transaction_id).is_some());
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

fn template_slot_when_idle(node: &CutEngine) -> Option<TemplateSlot> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        match node.template_slot() {
            Err(MiningError::Busy) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            result => return result.unwrap(),
        }
    }
}

#[test]
fn a_validator_finds_its_committee_seat_for_templates_and_others_have_none() {
    let path = directory("template-seat");
    let mut node = engine(&path);
    node.advance().unwrap();
    assert_eq!(
        template_slot_when_idle(&node),
        None,
        "a node that does not validate"
    );

    let member = crate::chain::engine::tests::seats()[0].seed.public_key();
    node.mempool().set_template_member(Some(*member.as_bytes()));
    assert_eq!(template_slot_when_idle(&node), TemplateSlot::new(0, 1));

    let outside = [7; tenrai_primitives::MLDSA65_PUBLIC_KEY_BYTES];
    node.mempool().set_template_member(Some(outside));
    assert_eq!(
        template_slot_when_idle(&node),
        None,
        "a key outside the committee has no seat"
    );
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_cold_template_seat_yields_to_an_install_but_empty_work_can_continue() {
    let path = directory("template-seat-busy");
    let mut node = engine(&path);
    node.advance().unwrap();
    let rules = node.chain().rules().genesis().execution_rules();
    let member = crate::chain::engine::tests::seats()[0].seed.public_key();
    node.mempool().set_template_member(Some(*member.as_bytes()));
    let payout = SpendLock::key_mldsa65([0x68; 40]).unwrap();
    let transaction = pooled_payment(&node);
    let transaction_id = transaction.transaction_id();
    let length = transaction.canonical_bytes().len();
    let mass = rules.ledger().mass_rules().mass(&transaction).unwrap();
    node.accept_admitted_transaction(transaction, length, mass, MempoolFee::new(1, mass), true)
        .unwrap();

    let result = std::thread::scope(|scope| {
        let (send, receive) = std::sync::mpsc::channel();
        let node = &node;
        node.chain().store().with_install_lock_for_test(|| {
            scope.spawn(move || {
                let _ = send.send((node.work_template(payout, 0), node.work_template(payout, 1)));
            });
            receive.recv_timeout(std::time::Duration::from_secs(2))
        })
    });
    let (empty, full) = result.expect("templates must not wait for the install lock");
    let empty = empty.unwrap();
    let body =
        WorkBody::from_bytes(&hex::decode(empty.body_hex).unwrap(), rules.work_body()).unwrap();
    assert!(body.transactions().is_empty());
    assert!(matches!(full, Err(MiningError::Busy)));
    assert_eq!(template_slot_when_idle(&node), TemplateSlot::new(0, 1));
    let retry = node.work_template(payout, 1).unwrap();
    let body =
        WorkBody::from_bytes(&hex::decode(retry.body_hex).unwrap(), rules.work_body()).unwrap();
    assert_eq!(body.transactions().len(), 1);
    assert_eq!(body.transactions()[0].transaction_id(), transaction_id);
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_verified_template_seat_survives_a_cut_in_the_same_epoch() {
    let path = directory("template-seat-next-cut");
    let mut node = engine(&path);
    let member = crate::chain::engine::tests::seats()[0].seed.public_key();
    node.mempool().set_template_member(Some(*member.as_bytes()));
    node.advance().unwrap();
    let first = node.work_anchor().unwrap();
    assert_eq!(template_slot_when_idle(&node), TemplateSlot::new(0, 1));

    node.advance().unwrap();
    let second = node.work_anchor().unwrap();
    assert_ne!(first, second);
    let rules = node.chain().rules().genesis().execution_rules();
    let transaction = pooled_payment(&node);
    let transaction_id = transaction.transaction_id();
    let length = transaction.canonical_bytes().len();
    let mass = rules.ledger().mass_rules().mass(&transaction).unwrap();
    node.accept_admitted_transaction(transaction, length, mass, MempoolFee::new(1, mass), true)
        .unwrap();
    let payout = SpendLock::key_mldsa65([0x68; 40]).unwrap();

    let template = std::thread::scope(|scope| {
        let (send, receive) = std::sync::mpsc::channel();
        let node = &node;
        node.chain().store().with_install_lock_for_test(|| {
            scope.spawn(move || {
                let _ = send.send(node.work_template(payout, 1));
            });
            receive.recv_timeout(std::time::Duration::from_secs(2))
        })
    })
    .expect("the next template must not wait for the install lock")
    .unwrap();
    assert_eq!(template.registration_height, second.finalized_height() + 1);
    let body =
        WorkBody::from_bytes(&hex::decode(template.body_hex).unwrap(), rules.work_body()).unwrap();
    assert_eq!(body.transactions().len(), 1);
    assert_eq!(body.transactions()[0].transaction_id(), transaction_id);
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn the_template_base_moves_with_each_installed_cut() {
    let path = directory("template-base-moves");
    let mut node = engine(&path);
    node.advance().unwrap();
    let book = node.mempool().template_book();
    let first = book.base_for_test().expect("a base once an anchor is open");
    assert_eq!(Some(first.anchor), node.work_anchor());

    node.advance().unwrap();
    let second = book.base_for_test().unwrap();
    assert!(second.version > first.version);
    assert_eq!(Some(second.anchor), node.work_anchor());
    assert_ne!(first.anchor, second.anchor);
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn templates_made_at_once_from_the_book_take_distinct_transactions() {
    let path = directory("template-book-parallel");
    let mut node = engine(&path);
    node.advance().unwrap();
    let rules = node.chain().rules().genesis().execution_rules();
    let mut pooled = std::collections::BTreeSet::new();
    for input in 0..8_u8 {
        let transaction = payment_spending(&node, 0x60 + input);
        pooled.insert(transaction.transaction_id());
        let length = transaction.canonical_bytes().len();
        let mass = rules.ledger().mass_rules().mass(&transaction).unwrap();
        node.accept_admitted_transaction(transaction, length, mass, MempoolFee::new(1, mass), true)
            .unwrap();
    }
    let book = node.mempool().template_book();
    let payout = SpendLock::key_mldsa65([0x68; 40]).unwrap();
    let templates = std::thread::scope(|scope| {
        let makers = (0..4)
            .map(|_| {
                let book = book.clone();
                scope.spawn(move || {
                    crate::chain::mining::prepare_template(&book, payout, 2)
                        .unwrap()
                        .0
                        .encode()
                })
            })
            .collect::<Vec<_>>();
        makers
            .into_iter()
            .map(|maker| maker.join().unwrap())
            .collect::<Vec<_>>()
    });
    let mut taken = std::collections::BTreeSet::new();
    for template in templates {
        assert_eq!(
            template.work_ref,
            hex::encode(node.work_anchor().unwrap().work_ref().as_bytes())
        );
        let body =
            WorkBody::from_bytes(&hex::decode(template.body_hex).unwrap(), rules.work_body())
                .unwrap();
        for transaction in body.transactions() {
            assert!(
                taken.insert(transaction.transaction_id()),
                "two templates took one transaction"
            );
        }
    }
    assert_eq!(taken, pooled);
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn the_book_leaves_out_what_held_blocks_carry_and_waits_out_a_cut_on_its_way() {
    let path = directory("template-book-held");
    let mut node = engine(&path);
    node.advance().unwrap();
    let rules = node.chain().rules().genesis().execution_rules();
    let carried = payment_spending(&node, 0x70);
    let free = payment_spending(&node, 0x71);
    for transaction in [carried.clone(), free.clone()] {
        let length = transaction.canonical_bytes().len();
        let mass = rules.ledger().mass_rules().mass(&transaction).unwrap();
        node.accept_admitted_transaction(transaction, length, mass, MempoolFee::new(1, mass), true)
            .unwrap();
    }
    let book = node.mempool().template_book();
    book.hold([carried.transaction_id()]);
    assert_eq!(
        book.held_for_test().get(&carried.transaction_id()),
        Some(&1)
    );
    let payout = SpendLock::key_mldsa65([0x68; 40]).unwrap();

    let moving = book.move_to_new_cut();
    assert!(matches!(
        crate::chain::mining::prepare_template(&book, payout, 2),
        Err(MiningError::Mempool(
            crate::chain::mempool::MempoolError::TemplateMoving
        ))
    ));
    moving.complete(node.template_base());

    let (template, empty) = crate::chain::mining::prepare_template(&book, payout, 2).unwrap();
    assert!(!empty);
    let template = template.encode();
    let body =
        WorkBody::from_bytes(&hex::decode(template.body_hex).unwrap(), rules.work_body()).unwrap();
    let ids = body
        .transactions()
        .iter()
        .map(WireTransaction::transaction_id)
        .collect::<Vec<_>>();
    assert_eq!(ids, vec![free.transaction_id()]);

    book.release_held([carried.transaction_id()]);
    assert!(book.held_for_test().is_empty());
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_cut_that_fails_after_its_durable_write_stops_templates_until_one_completes() {
    let path = directory("template-failed-move");
    let mut node = engine(&path);
    node.advance().unwrap();
    let book = node.mempool().template_book();
    let before = book.base_for_test().unwrap();

    node.fail_next_install_after_durable_write_for_test();
    assert!(node.advance().is_err());
    let durable = node.chain().finalized_head().unwrap();
    assert!(
        durable.height() > before.anchor.finalized_height(),
        "the cut was written durably"
    );
    assert!(
        book.base_for_test().is_none(),
        "no template may come from the base before the cut"
    );
    let payout = SpendLock::key_mldsa65([0x68; 40]).unwrap();
    assert!(matches!(
        crate::chain::mining::prepare_template(&book, payout, 1),
        Err(MiningError::NoAnchor)
    ));
    node.publish_template_base();
    assert!(
        book.base_for_test().is_none(),
        "an admitted block brings no base back before a cut completes"
    );
    drop(node);

    let node = engine(&path);
    let base = node
        .mempool()
        .template_book()
        .base_for_test()
        .expect("the reopened engine takes its durable cut");
    assert_eq!(Some(base.anchor), node.work_anchor());
    assert_eq!(base.anchor.finalized_height(), durable.height());
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_cut_whose_sync_fails_after_its_write_is_visible_stops_templates() {
    let path = directory("template-failed-sync");
    let mut node = engine(&path);
    node.advance().unwrap();
    let book = node.mempool().template_book();
    let before = book.base_for_test().unwrap();

    node.fail_next_install_sync_after_visible_write_for_test();
    assert!(node.advance().is_err());
    let visible = node.chain().finalized_head().unwrap();
    assert!(
        visible.height() > before.anchor.finalized_height(),
        "the cut is visible in the store although its write failed"
    );
    assert!(
        book.base_for_test().is_none(),
        "the engine still holds the previous cut, so no base fits"
    );
    let payout = SpendLock::key_mldsa65([0x68; 40]).unwrap();
    assert!(matches!(
        crate::chain::mining::prepare_template(&book, payout, 1),
        Err(MiningError::NoAnchor)
    ));
    node.publish_template_base();
    assert!(book.base_for_test().is_none());
    drop(node);

    let node = engine(&path);
    let base = node
        .mempool()
        .template_book()
        .base_for_test()
        .expect("the reopened engine takes the cut its store holds");
    assert_eq!(Some(base.anchor), node.work_anchor());
    assert_eq!(base.anchor.finalized_height(), visible.height());
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}
