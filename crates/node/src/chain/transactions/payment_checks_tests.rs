use super::*;
use crate::chain::engine::tests::directory;
use crate::chain::restart_tests::{
    funded_manifest, mine_live, reopen_with_manifest, signed_payment,
};
use tenrai_primitives::SpendLock;
use tenrai_traidag::{WireTransaction, WorkBody};

/// The rules and two anchors of a development engine that differ only in their UTXO root.
fn contexts() -> (PaymentRules, PaymentAnchor, PaymentAnchor) {
    let path = directory("payment-checks-contexts");
    let fixture = funded_manifest();
    let mut node = reopen_with_manifest(&path, &fixture.manifest).unwrap();
    node.advance().unwrap();
    let rules =
        PaymentRules::from_execution_rules(node.chain().rules().genesis().execution_rules());
    let anchor = node.work_anchor().unwrap();
    let resolved = node
        .pool()
        .anchors()
        .resolve(
            anchor.work_ref(),
            anchor.finalized_height().saturating_add(1),
        )
        .unwrap();
    let first = PaymentAnchor::new(resolved, Hash384([1; 48]), Hash384([2; 48])).unwrap();
    let second = PaymentAnchor::new(resolved, Hash384([3; 48]), Hash384([2; 48])).unwrap();
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
    (rules, first, second)
}

#[test]
fn a_payment_passes_again_only_under_the_same_rules_and_anchor() {
    let (rules, first, second) = contexts();
    let other_rules = PaymentRules::new(
        rules.chain_id(),
        rules.protocol_version() + 1,
        rules.ledger(),
    )
    .unwrap();
    let other_registry =
        PaymentAnchor::new(first.resolved(), first.utxo_root(), Hash384([4; 48])).unwrap();
    let checks = PaymentChecks::default();
    let witness = Hash384([7; 48]);
    checks.note(witness, rules, first, None);
    assert!(checks.passed(witness, rules, first));
    assert!(
        !checks.passed(witness, rules, second),
        "another UTXO root is another check"
    );
    assert!(
        !checks.passed(Hash384([8; 48]), rules, first),
        "another witness is another check"
    );
    assert!(!checks.passed(witness, other_rules, first));
    assert!(!checks.passed(witness, rules, other_registry));
    assert_eq!(checks.counts(), (1, 4));
}

#[test]
fn a_fee_is_reused_only_where_a_check_computed_it() {
    let (rules, first, _) = contexts();
    let checks = PaymentChecks::default();
    let witness = Hash384([9; 48]);
    checks.note(witness, rules, first, None);
    assert!(checks.passed(witness, rules, first));
    assert_eq!(checks.fee(witness, rules, first), None);
}

#[test]
fn the_oldest_transactions_leave_first_at_capacity() {
    let (rules, first, _) = contexts();
    let checks = PaymentChecks::default();
    let witness = |index: usize| {
        let mut bytes = [0; 48];
        bytes[..8].copy_from_slice(&u64::try_from(index).unwrap().to_be_bytes());
        Hash384(bytes)
    };
    for index in 0..=CAPACITY {
        checks.note(witness(index), rules, first, None);
    }
    assert!(!checks.passed(witness(0), rules, first));
    assert!(checks.passed(witness(1), rules, first));
    assert!(checks.passed(witness(CAPACITY), rules, first));
}

#[test]
fn a_payment_the_pool_checked_is_not_checked_again_for_a_block_on_the_same_anchor() {
    let path = directory("payment-checks-block");
    let fixture = funded_manifest();
    let mut node = reopen_with_manifest(&path, &fixture.manifest).unwrap();
    node.advance().unwrap();
    let transaction = signed_payment(&node, fixture.outpoint, fixture.amount, &fixture.owner);
    node.admit_transaction_bytes(&transaction.canonical_bytes())
        .unwrap();
    let (hits, _) = node.payment_checks().counts();
    let template = node
        .work_template(SpendLock::key_mldsa65([0x72; 40]).unwrap(), 1)
        .unwrap();
    let rules = node.chain().rules().genesis().execution_rules();
    let body =
        WorkBody::from_bytes(&hex::decode(template.body_hex).unwrap(), rules.work_body()).unwrap();
    assert_eq!(
        body.transactions()
            .iter()
            .map(WireTransaction::witness_id)
            .collect::<Vec<_>>(),
        vec![transaction.witness_id()]
    );
    let (_, misses) = node.payment_checks().counts();
    mine_live(&mut node, body);
    assert_eq!(
        node.payment_checks().counts(),
        (hits + 1, misses),
        "the block reused the check of the pool"
    );
    node.advance().unwrap();
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}
