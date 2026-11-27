use super::*;
use tenrai_primitives::{SPEND_LOCK_COMMITMENT_BYTES, SpendLock};

fn receipt(marker: u8, amount: u128) -> PaidWorkReceipt {
    let chain = Hash384([1; 48]);
    let block = Hash384([marker; 48]);
    PaidWorkReceipt::new(
        chain,
        11,
        10,
        10,
        block,
        crate::work_reward_outpoint(chain, block),
        amount,
        amount,
        0,
        SpendLock::key_mldsa65([marker; SPEND_LOCK_COMMITMENT_BYTES]).unwrap(),
    )
    .unwrap()
}

#[test]
fn receipt_accumulator_binds_order_and_count() {
    let chain = Hash384([1; 48]);
    let first = receipt(2, 7);
    let (root, count) = append_paid_work_receipt(Hash384::ZERO, 0, first, chain).unwrap();
    assert_eq!(count, 1);
    let (next_root, next_count) =
        append_paid_work_receipt(root, count, receipt(3, 8), chain).unwrap();
    assert_eq!(next_count, 2);
    assert_ne!(root, Hash384::ZERO);
    assert_ne!(root, next_root);
}

#[test]
fn zero_value_receipts_remain_committed() {
    let chain = Hash384([1; 48]);
    let block = Hash384([2; 48]);
    let receipt = PaidWorkReceipt::new(
        chain,
        11,
        10,
        10,
        block,
        crate::work_reward_outpoint(chain, block),
        0,
        0,
        0,
        SpendLock::key_mldsa65([3; SPEND_LOCK_COMMITMENT_BYTES]).unwrap(),
    )
    .unwrap();
    assert_ne!(receipt.id(chain), Hash384::ZERO);
}

#[test]
fn receipt_rejects_a_claim_total_mismatch() {
    let chain = Hash384([1; 48]);
    let block = Hash384([2; 48]);
    assert_eq!(
        PaidWorkReceipt::new(
            chain,
            11,
            10,
            10,
            block,
            crate::work_reward_outpoint(chain, block),
            9,
            4,
            4,
            SpendLock::key_mldsa65([3; SPEND_LOCK_COMMITMENT_BYTES]).unwrap(),
        ),
        Err(PaidWorkReceiptError::ClaimMismatch)
    );
}

#[test]
fn receipt_id_binds_the_fee_and_subsidy_split() {
    let chain = Hash384([1; 48]);
    let block = Hash384([2; 48]);
    let lock = SpendLock::key_mldsa65([3; SPEND_LOCK_COMMITMENT_BYTES]).unwrap();
    let outpoint = crate::work_reward_outpoint(chain, block);
    let fee_only = PaidWorkReceipt::new(chain, 11, 10, 10, block, outpoint, 9, 9, 0, lock).unwrap();
    let mixed = PaidWorkReceipt::new(chain, 11, 10, 10, block, outpoint, 9, 4, 5, lock).unwrap();
    assert_ne!(fee_only.id(chain), mixed.id(chain));
}

#[test]
fn receipt_rejects_a_readiness_height_before_execution() {
    let chain = Hash384([1; 48]);
    let block = Hash384([2; 48]);
    assert_eq!(
        PaidWorkReceipt::new(
            chain,
            11,
            10,
            9,
            block,
            crate::work_reward_outpoint(chain, block),
            0,
            0,
            0,
            SpendLock::key_mldsa65([3; SPEND_LOCK_COMMITMENT_BYTES]).unwrap(),
        ),
        Err(PaidWorkReceiptError::HeightOrder)
    );
}
