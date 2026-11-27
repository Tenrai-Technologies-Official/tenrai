use super::*;
use crate::{
    EquivocationEvidence, INLINE_WITNESS_BYTES, IndexedSignature, NativeOperation, OutPoint,
    REFERENCED_WITNESS_BYTES, TransactionType, TxOutput,
};
use tenrai_primitives::{SpendLock, ThresholdDescriptor, ThresholdPolicy};

fn limits() -> TransactionLimits {
    TransactionLimits {
        max_wire_bytes: 20_000,
        max_inputs: 8,
        max_outputs: 8,
        max_operation_bytes: 10_000,
        max_witnesses: 10,
        max_signature_checks: 10,
    }
}

fn witness(marker: u8) -> Witness {
    Witness::new(
        [marker; MLDSA65_PUBLIC_KEY_BYTES],
        [marker; MLDSA65_SIGNATURE_BYTES],
    )
}

fn payment_body() -> TransactionBody {
    TransactionBody::new(
        1,
        Hash384([1; 48]),
        Hash384([3; 48]),
        TransactionType::Payment,
        1,
        1,
        vec![OutPoint {
            transaction_id: Hash384([2; 48]),
            output_index: 3,
        }],
        vec![TxOutput {
            amount: 4,
            lock: SpendLock::key_mldsa65([5; 40]).unwrap(),
        }],
        None,
        limits(),
    )
    .unwrap()
}

#[test]
fn witness_id_binds_the_full_witness_list() {
    let first = WireTransaction::new(payment_body(), vec![witness(6)], limits()).unwrap();
    let second = WireTransaction::new(payment_body(), vec![witness(7)], limits()).unwrap();
    assert_eq!(first.transaction_id(), second.transaction_id());
    assert_ne!(first.witness_id(), second.witness_id());
    assert_eq!(first.authorization_count(), 1);
}

#[test]
fn referenced_witness_omits_exactly_the_public_key_bytes() {
    let inline = WireTransaction::new(payment_body(), vec![witness(6)], limits()).unwrap();
    let referenced = WireTransaction::new(
        payment_body(),
        vec![Witness::referenced([6; MLDSA65_SIGNATURE_BYTES])],
        limits(),
    )
    .unwrap();

    assert_eq!(
        inline.canonical_bytes().len() - referenced.canonical_bytes().len(),
        MLDSA65_PUBLIC_KEY_BYTES
    );
    assert_eq!(
        INLINE_WITNESS_BYTES - REFERENCED_WITNESS_BYTES,
        MLDSA65_PUBLIC_KEY_BYTES
    );
    assert!(!inline.witnesses()[0].is_referenced());
    assert!(referenced.witnesses()[0].is_referenced());
    assert_eq!(
        WireTransaction::from_bytes(&referenced.canonical_bytes(), limits()),
        Ok(referenced)
    );
}

#[test]
fn witness_count_follows_native_authorities() {
    let operation = NativeOperation::Exit {
        validator_id: Hash384([9; 48]),
        expected_owner_nonce: 1,
    };
    let body = TransactionBody::new(
        1,
        Hash384([1; 48]),
        Hash384([3; 48]),
        TransactionType::Exit,
        1,
        1,
        payment_body().inputs().to_vec(),
        Vec::new(),
        Some(operation),
        limits(),
    )
    .unwrap();
    assert_eq!(
        WireTransaction::new(body.clone(), vec![witness(1)], limits()),
        Err(TransactionError::WitnessCount)
    );
    assert!(WireTransaction::new(body, vec![witness(1), witness(2)], limits()).is_ok());
}

#[test]
fn unknown_witness_profile_is_rejected_before_key_parsing() {
    let transaction = WireTransaction::new(payment_body(), vec![witness(6)], limits()).unwrap();
    let mut bytes = transaction.canonical_bytes();
    let witness_offset = bytes.len() - super::super::super::WITNESS_BYTES;
    bytes[witness_offset] = 6;
    assert_eq!(
        WireTransaction::from_bytes(&bytes, limits()),
        Err(TransactionError::UnsupportedWitnessProfile)
    );
}

#[test]
fn truncated_witness_forms_are_rejected() {
    let inline = WireTransaction::new(payment_body(), vec![witness(6)], limits()).unwrap();
    let referenced = WireTransaction::new(
        payment_body(),
        vec![Witness::referenced([6; MLDSA65_SIGNATURE_BYTES])],
        limits(),
    )
    .unwrap();

    let mut inline_bytes = inline.canonical_bytes();
    let _ = inline_bytes.pop();
    assert_eq!(
        WireTransaction::from_bytes(&inline_bytes, limits()),
        Err(TransactionError::Decode(
            crate::CanonicalDecodeError::UnexpectedEof
        ))
    );

    let mut referenced_bytes = referenced.canonical_bytes();
    let _ = referenced_bytes.pop();
    assert_eq!(
        WireTransaction::from_bytes(&referenced_bytes, limits()),
        Err(TransactionError::NonCanonicalEncoding)
    );
}

#[test]
fn witness_count_uses_the_smallest_canonical_form() {
    let mut bytes = payment_body().canonical_bytes();
    bytes.extend_from_slice(&2_u32.to_be_bytes());
    bytes.push(MLDSA65_REFERENCED_WITNESS_PROFILE);
    bytes.extend_from_slice(&[0; MLDSA65_SIGNATURE_BYTES]);

    assert_eq!(
        WireTransaction::from_bytes(&bytes, limits()),
        Err(TransactionError::NonCanonicalEncoding)
    );
}

#[test]
fn witness_count_is_bounded_by_the_remaining_wire_bytes() {
    let mut bytes = payment_body().canonical_bytes();
    bytes.extend_from_slice(&10_u32.to_be_bytes());
    assert_eq!(
        WireTransaction::from_bytes(&bytes, limits()),
        Err(TransactionError::NonCanonicalEncoding)
    );
}

#[test]
fn constructors_recheck_the_active_limits() {
    let mut loose = limits();
    loose.max_inputs = 2;
    let body = TransactionBody::new(
        1,
        Hash384([1; 48]),
        Hash384([3; 48]),
        TransactionType::Payment,
        1,
        1,
        vec![
            OutPoint {
                transaction_id: Hash384([2; 48]),
                output_index: 0,
            },
            OutPoint {
                transaction_id: Hash384([3; 48]),
                output_index: 0,
            },
        ],
        vec![TxOutput {
            amount: 1,
            lock: SpendLock::key_mldsa65([4; 40]).unwrap(),
        }],
        None,
        loose,
    )
    .unwrap();
    let mut strict = limits();
    strict.max_inputs = 1;
    assert_eq!(
        WireTransaction::new(body, vec![witness(5), witness(6)], strict),
        Err(TransactionError::TooManyInputs)
    );
}

#[test]
fn constructors_enforce_the_signature_verification_limit() {
    let mut restricted = limits();
    restricted.max_signature_checks = 0;

    assert_eq!(
        WireTransaction::new(payment_body(), vec![witness(6)], restricted),
        Err(TransactionError::TooManySignatureChecks)
    );
}

#[test]
fn embedded_evidence_signatures_count_toward_the_verification_limit() {
    let body = TransactionBody::new(
        1,
        Hash384([1; 48]),
        Hash384([3; 48]),
        TransactionType::Evidence,
        1,
        1,
        payment_body().inputs().to_vec(),
        Vec::new(),
        Some(NativeOperation::Evidence {
            evidence: EquivocationEvidence::vote(
                [1; crate::EQUIVOCATION_VOTE_BYTES],
                [2; crate::EQUIVOCATION_VOTE_BYTES],
            ),
        }),
        limits(),
    )
    .unwrap();
    let transaction = WireTransaction::new(body.clone(), vec![witness(6)], limits()).unwrap();

    assert_eq!(transaction.authorization_count(), 1);
    assert_eq!(transaction.signature_check_count(), 3);

    let mut restricted = limits();
    restricted.max_signature_checks = 2;
    assert_eq!(
        WireTransaction::new(body, vec![witness(6)], restricted),
        Err(TransactionError::TooManySignatureChecks)
    );
}

#[test]
fn threshold_witness_binds_a_canonical_descriptor_and_signature_budget() {
    let descriptor = ThresholdDescriptor::new(
        2,
        vec![
            [1; MLDSA65_PUBLIC_KEY_BYTES],
            [2; MLDSA65_PUBLIC_KEY_BYTES],
            [3; MLDSA65_PUBLIC_KEY_BYTES],
        ],
    )
    .unwrap();
    let witness = Witness::threshold_inline(
        descriptor,
        vec![
            IndexedSignature::new(0, [4; MLDSA65_SIGNATURE_BYTES]),
            IndexedSignature::new(2, [5; MLDSA65_SIGNATURE_BYTES]),
        ],
    );
    let transaction = WireTransaction::new(payment_body(), vec![witness], limits()).unwrap();

    assert_eq!(transaction.authorization_count(), 2);
    assert_eq!(
        WireTransaction::from_bytes(&transaction.canonical_bytes(), limits()),
        Ok(transaction)
    );

    let invalid = Witness::threshold_referenced(
        ThresholdPolicy::TwoOfThree,
        vec![
            SpendLock::key_mldsa65([1; 40]).unwrap(),
            SpendLock::key_mldsa65([2; 40]).unwrap(),
            SpendLock::key_mldsa65([3; 40]).unwrap(),
        ],
        vec![
            IndexedSignature::new(1, [4; MLDSA65_SIGNATURE_BYTES]),
            IndexedSignature::new(1, [5; MLDSA65_SIGNATURE_BYTES]),
        ],
    );
    assert_eq!(
        WireTransaction::new(payment_body(), vec![invalid], limits()),
        Err(TransactionError::InvalidThresholdWitness)
    );

    let mut restricted = limits();
    restricted.max_signature_checks = 1;
    assert_eq!(
        WireTransaction::new(
            payment_body(),
            vec![Witness::threshold_inline(
                ThresholdDescriptor::new(
                    2,
                    vec![
                        [1; MLDSA65_PUBLIC_KEY_BYTES],
                        [2; MLDSA65_PUBLIC_KEY_BYTES],
                        [3; MLDSA65_PUBLIC_KEY_BYTES],
                    ],
                )
                .unwrap(),
                vec![
                    IndexedSignature::new(0, [4; MLDSA65_SIGNATURE_BYTES]),
                    IndexedSignature::new(2, [5; MLDSA65_SIGNATURE_BYTES]),
                ],
            )],
            restricted,
        ),
        Err(TransactionError::TooManySignatureChecks)
    );
}
