use super::{materialize_work_reward, work_reward_outpoint};
use crate::{BlockStatusRecord, ReadyPayment};
use tenrai_primitives::{Hash384, SPEND_LOCK_COMMITMENT_BYTES, SpendLock};

fn queued_record(block_id: Hash384, fee: u128, subsidy: u128) -> BlockStatusRecord {
    BlockStatusRecord::test_registered_with(
        block_id,
        SpendLock::key_mldsa65([7; SPEND_LOCK_COMMITMENT_BYTES]).unwrap(),
    )
    .mark_executed(7, fee)
    .unwrap()
    .mark_anchor_closed(0, subsidy)
    .unwrap()
    .enqueue_payment(8)
    .unwrap()
}

#[test]
fn zero_claim_binds_a_receipt_without_creating_an_output() {
    let chain_id = Hash384([1; 48]);
    let block_id = Hash384([2; 48]);
    let payment = ReadyPayment {
        readiness_height: 8,
        block_id,
    };

    let (receipt, output, paid) =
        materialize_work_reward(chain_id, 8, payment, queued_record(block_id, 0, 0), 1).unwrap();
    assert_eq!(receipt.block_id(), block_id);
    assert_eq!(receipt.amount(), 0);
    assert!(output.is_none());
    assert_eq!(paid.block_id, block_id);
    assert_eq!(paid.amount, 0);
    assert_eq!(paid.fee_claim, 0);
    assert_eq!(paid.subsidy_claim, 0);
    assert_eq!(paid.execution_height, 7);
    assert_eq!(paid.payable_from_height, 8);
}

#[test]
fn nonzero_claim_binds_the_receipt_and_reward_output() {
    let chain_id = Hash384([3; 48]);
    let block_id = Hash384([4; 48]);
    let payment = ReadyPayment {
        readiness_height: 8,
        block_id,
    };
    let (receipt, output, paid) =
        materialize_work_reward(chain_id, 9, payment, queued_record(block_id, 11, 13), 1).unwrap();
    let output = output.unwrap();

    let outpoint = work_reward_outpoint(chain_id, block_id);
    assert_eq!(receipt.outpoint(), outpoint);
    assert_eq!(receipt.amount(), 24);
    assert_eq!(receipt.fee_claim(), 11);
    assert_eq!(receipt.subsidy_claim(), 13);
    assert_eq!(receipt.execution_height(), 7);
    assert_eq!(receipt.settlement_height(), 9);
    assert_eq!(output.outpoint(), outpoint);
    assert_eq!(output.amount(), 24);
    assert_eq!(paid.block_id, block_id);
    assert_eq!(paid.outpoint, outpoint);
    assert_eq!(paid.amount, 24);
    assert_eq!(paid.fee_claim, 11);
    assert_eq!(paid.subsidy_claim, 13);
    assert_eq!(paid.execution_height, 7);
    assert_eq!(paid.payable_from_height, 8);
}

#[test]
fn protocol_two_burn_claim_retains_exact_receipt_without_a_utxo() {
    let chain_id = Hash384([3; 48]);
    let block_id = Hash384([4; 48]);
    let payment = ReadyPayment {
        readiness_height: 8,
        block_id,
    };
    let record = BlockStatusRecord::test_registered_with(block_id, SpendLock::BURN)
        .mark_executed(7, 11)
        .unwrap()
        .mark_anchor_closed(0, 13)
        .unwrap()
        .enqueue_payment(8)
        .unwrap();
    let (receipt, output, paid) = materialize_work_reward(chain_id, 9, payment, record, 2).unwrap();
    assert!(output.is_none());
    assert_eq!(receipt.amount(), 24);
    assert_eq!(receipt.fee_claim(), 11);
    assert_eq!(receipt.subsidy_claim(), 13);
    assert_eq!(receipt.reward_lock(), SpendLock::BURN);
    assert_eq!(paid.amount, 24);
    assert_eq!(paid.outpoint, work_reward_outpoint(chain_id, block_id));
}

#[test]
fn protocol_one_burn_claim_keeps_its_unspendable_output() {
    let chain_id = Hash384([3; 48]);
    let block_id = Hash384([4; 48]);
    let payment = ReadyPayment {
        readiness_height: 8,
        block_id,
    };
    let record = BlockStatusRecord::test_registered_with(block_id, SpendLock::BURN)
        .mark_executed(7, 11)
        .unwrap()
        .mark_anchor_closed(0, 13)
        .unwrap()
        .enqueue_payment(8)
        .unwrap();
    let (receipt, output, paid) = materialize_work_reward(chain_id, 9, payment, record, 1).unwrap();
    let output = output.unwrap();
    assert_eq!(output.lock(), SpendLock::BURN);
    assert_eq!(output.amount(), 24);
    assert_eq!(receipt.amount(), paid.amount);
}
