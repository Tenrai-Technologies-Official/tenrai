use super::*;
use crate::{
    INLINE_WITNESS_BYTES, OutPoint, REFERENCED_WITNESS_BYTES, TransactionBody, TransactionLimits,
    TransactionType, TxOutput, Witness,
};
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_primitives::{
    Hash384, MLDSA65_PUBLIC_KEY_BYTES, SpendLock,
    params::consensus::{WORK_AUTHORIZATIONS, WORK_BODY_BYTES},
};

fn limits() -> TransactionLimits {
    TransactionLimits {
        max_wire_bytes: 65_536,
        max_inputs: 8,
        max_outputs: 8,
        max_operation_bytes: 10_000,
        max_witnesses: 10,
        max_signature_checks: 10,
    }
}

fn key(marker: u8) -> MlDsa65KeygenSeed {
    MlDsa65KeygenSeed::from_bytes([marker; 32])
}

fn payment(inputs: usize, outputs: usize, referenced: bool) -> WireTransaction {
    let keys: Vec<_> = (0..inputs).map(|index| key(index as u8 + 1)).collect();
    let outpoints: Vec<_> = (0..inputs)
        .map(|index| OutPoint {
            transaction_id: Hash384([index as u8 + 40; 48]),
            output_index: index as u32,
        })
        .collect();
    let txouts: Vec<_> = (0..outputs)
        .map(|index| TxOutput {
            amount: 1_000 + index as u128,
            lock: SpendLock::key_mldsa65([index as u8 + 70; 40]).unwrap(),
        })
        .collect();

    let body = TransactionBody::new(
        1,
        Hash384([2; 48]),
        Hash384([3; 48]),
        TransactionType::Payment,
        7,
        9,
        outpoints,
        txouts,
        None,
        limits(),
    )
    .expect("fixed measurement body is valid");

    let witnesses = keys
        .iter()
        .enumerate()
        .map(|(index, seed)| {
            let public_key = seed.public_key();
            let lock = SpendLock::for_mldsa65(public_key.as_bytes());
            let message = body
                .spend_message(index as u32, 5_000, lock)
                .expect("input index is in range");
            let signature = seed
                .sign(
                    message.as_bytes(),
                    SPEND_CONTEXT,
                    [index as u8 + 11; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
                )
                .expect("fixed measurement inputs sign");
            if referenced {
                Witness::referenced(signature.to_bytes())
            } else {
                Witness::new(public_key.to_bytes(), signature.to_bytes())
            }
        })
        .collect();

    WireTransaction::new(body, witnesses, limits()).expect("fixed measurement transaction is valid")
}

fn size(transaction: &WireTransaction) -> usize {
    transaction.canonical_bytes().len()
}

#[test]
fn witness_profiles_have_the_documented_widths() {
    assert_eq!(INLINE_WITNESS_BYTES, 5_262);
    assert_eq!(REFERENCED_WITNESS_BYTES, 3_310);
    assert_eq!(
        INLINE_WITNESS_BYTES - REFERENCED_WITNESS_BYTES,
        MLDSA65_PUBLIC_KEY_BYTES
    );
}

#[test]
fn a_reference_witness_saves_exactly_the_public_key() {
    for inputs in 1..=4 {
        let inline = size(&payment(inputs, 2, false));
        let referenced = size(&payment(inputs, 2, true));
        assert_eq!(
            inline - referenced,
            inputs * MLDSA65_PUBLIC_KEY_BYTES,
            "reference saving drifted at {inputs} inputs"
        );
    }
}

#[test]
fn measured_payment_sizes_are_pinned() {
    let one_in_two_out_inline = size(&payment(1, 2, false));
    let one_in_two_out_referenced = size(&payment(1, 2, true));

    assert_eq!(one_in_two_out_inline, 5_563);
    assert_eq!(one_in_two_out_referenced, 3_611);

    assert_eq!(size(&payment(2, 2, false)), 10_877);
    assert_eq!(size(&payment(2, 2, true)), 6_973);
    assert_eq!(size(&payment(4, 2, true)), 13_697);
    assert_eq!(size(&payment(8, 2, true)), 27_145);
    assert_eq!(size(&payment(8, 1, true)), 27_088);
}

#[test]
fn the_authorization_budget_does_not_fit_ten_first_use_spends() {
    let inline = size(&payment(1, 2, false));
    let referenced = size(&payment(1, 2, true));

    let inline_total = inline * WORK_AUTHORIZATIONS as usize;
    let referenced_total = referenced * WORK_AUTHORIZATIONS as usize;

    assert!(
        inline_total > WORK_BODY_BYTES,
        "ten inline payments unexpectedly fit in {WORK_BODY_BYTES} bytes"
    );
    assert!(
        referenced_total < WORK_BODY_BYTES,
        "ten referenced payments no longer fit in {WORK_BODY_BYTES} bytes"
    );

    assert_eq!(WORK_BODY_BYTES / inline, 8);
    assert_eq!(WORK_BODY_BYTES / referenced, 13);
}

#[test]
fn per_second_payload_at_one_hundred_blocks_is_bounded_by_the_body_limit() {
    let referenced = size(&payment(1, 2, true));
    let per_block = WORK_AUTHORIZATIONS as usize * referenced;
    let per_second = per_block * 100;

    assert!(
        per_second < 5_000_000,
        "{per_second} bytes/s exceeds 5 MB/s"
    );
    assert_eq!(per_second, 3_611_000);
}
