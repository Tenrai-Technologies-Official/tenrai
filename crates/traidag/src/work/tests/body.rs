use super::*;
use crate::transaction::{EQUIVOCATION_VOTE_BYTES, EquivocationEvidence};
use crate::{
    NativeOperation, OpaquePayload, OutPoint, RewardLock, TransactionBody, TransactionType,
    TxOutput, Witness, WorkHeader,
};
use tenrai_primitives::{Hash384, MLDSA65_PUBLIC_KEY_BYTES, SpendLock};

fn transaction_limits() -> TransactionLimits {
    TransactionLimits {
        max_wire_bytes: 20_000,
        max_inputs: 8,
        max_outputs: 8,
        max_operation_bytes: 10_000,
        max_witnesses: 10,
        max_signature_checks: 10,
    }
}

fn body_limits() -> WorkBodyLimits {
    WorkBodyLimits {
        max_body_bytes: 40_000,
        max_transactions: 8,
        max_authorizations: 8,
        max_transparent_payload_bytes: 8_192,
        transaction_limits: transaction_limits(),
    }
}

fn mass_rules() -> WorkMassRules {
    WorkMassRules {
        base_body_mass: 1,
        parent_mass: 2,
        max_payload_mass: 100_000,
        transaction: crate::TransactionMassRules {
            wire_byte_mass: 1,
            input_mass: 2,
            output_mass: 3,
            witness_mass: 4,
            operation_byte_mass: 5,
            payload_byte_mass: 6,
        },
    }
}

fn transaction(marker: u8) -> WireTransaction {
    transaction_with_payload(marker, Vec::new())
}

fn transaction_with_payload(marker: u8, payload: Vec<u8>) -> WireTransaction {
    let body = TransactionBody::with_payload(
        1,
        Hash384([1; 48]),
        Hash384([3; 48]),
        TransactionType::Payment,
        1,
        1,
        vec![OutPoint {
            transaction_id: Hash384([marker; 48]),
            output_index: 0,
        }],
        vec![TxOutput {
            amount: 1,
            lock: SpendLock::key_mldsa65([2; 40]).unwrap(),
        }],
        OpaquePayload::new(payload).unwrap(),
        None,
        transaction_limits(),
    )
    .unwrap();
    WireTransaction::new(
        body,
        vec![Witness::new(
            [3; MLDSA65_PUBLIC_KEY_BYTES],
            [4; crate::MLDSA65_SIGNATURE_BYTES],
        )],
        transaction_limits(),
    )
    .unwrap()
}

fn referenced_transaction(marker: u8, payload: Vec<u8>) -> WireTransaction {
    let body = TransactionBody::with_payload(
        1,
        Hash384([1; 48]),
        Hash384([3; 48]),
        TransactionType::Payment,
        1,
        1,
        vec![OutPoint {
            transaction_id: Hash384([marker; 48]),
            output_index: 0,
        }],
        vec![TxOutput {
            amount: 1,
            lock: SpendLock::key_mldsa65([2; 40]).unwrap(),
        }],
        OpaquePayload::new(payload).unwrap(),
        None,
        transaction_limits(),
    )
    .unwrap();
    WireTransaction::new(
        body,
        vec![Witness::referenced(
            [marker; crate::MLDSA65_SIGNATURE_BYTES],
        )],
        transaction_limits(),
    )
    .unwrap()
}

#[test]
fn body_recomputes_all_header_commitments() {
    let body = WorkBody::new(
        ParentSet::new(vec![Hash384([2; 48])]).unwrap(),
        vec![transaction(5)],
        body_limits(),
    )
    .unwrap();
    let header = WorkHeader::new(
        Hash384([1; 48]),
        Hash384([6; 48]),
        body.parents_root(),
        body.payload_root(),
        u32::try_from(body.encode().len()).unwrap(),
        mass_rules().payload_mass(&body).unwrap(),
        RewardLock::key_mldsa65([7; 40]).unwrap(),
        [8; 32],
        [9; 32],
    )
    .unwrap();

    assert_eq!(body.validate_header(&header, mass_rules()), Ok(()));
    assert_eq!(
        WorkBody::from_bytes(&body.encode(), body_limits()),
        Ok(body)
    );
}

#[test]
fn duplicate_transaction_ids_are_rejected() {
    let duplicate = transaction(5);
    assert_eq!(
        WorkBody::new(
            ParentSet::new(Vec::new()).unwrap(),
            vec![duplicate.clone(), duplicate],
            body_limits(),
        ),
        Err(WorkBodyError::DuplicateTransaction)
    );
}

#[test]
fn transaction_count_is_bounded_by_the_remaining_body_bytes() {
    let bytes = [0, 0, 0, 0, 8];
    assert_eq!(
        WorkBody::from_bytes(&bytes, body_limits()),
        Err(WorkBodyError::NonCanonicalEncoding)
    );
}

#[test]
fn oversized_transaction_count_is_rejected_before_allocation() {
    let bytes = [0, u8::MAX, u8::MAX, u8::MAX, u8::MAX];
    assert_eq!(
        WorkBody::from_bytes(&bytes, body_limits()),
        Err(WorkBodyError::TooManyTransactions)
    );
}

#[test]
fn aggregate_authorization_and_payload_limits_are_inclusive() {
    let mut limits = body_limits();
    limits.max_authorizations = 2;
    limits.max_transparent_payload_bytes = 3;
    let body = WorkBody::new(
        ParentSet::new(Vec::new()).unwrap(),
        vec![
            transaction_with_payload(5, vec![1]),
            transaction_with_payload(6, vec![2, 3]),
        ],
        limits,
    )
    .unwrap();

    assert_eq!(WorkBody::from_bytes(&body.encode(), limits), Ok(body));
}

#[test]
fn aggregate_authorization_and_payload_limits_reject_one_over() {
    let body = WorkBody::new(
        ParentSet::new(Vec::new()).unwrap(),
        vec![
            transaction_with_payload(5, vec![1]),
            transaction_with_payload(6, vec![2, 3]),
        ],
        body_limits(),
    )
    .unwrap();
    let bytes = body.encode();

    let mut authorization_limits = body_limits();
    authorization_limits.max_authorizations = 1;
    assert_eq!(
        WorkBody::from_bytes(&bytes, authorization_limits),
        Err(WorkBodyError::TooManyAuthorizations)
    );

    let mut payload_limits = body_limits();
    payload_limits.max_transparent_payload_bytes = 2;
    assert_eq!(
        WorkBody::from_bytes(&bytes, payload_limits),
        Err(WorkBodyError::TransparentPayloadTooLarge)
    );
}

#[test]
fn embedded_evidence_signatures_count_toward_the_work_limit() {
    let body = TransactionBody::new(
        1,
        Hash384([1; 48]),
        Hash384([3; 48]),
        TransactionType::Evidence,
        1,
        1,
        vec![OutPoint {
            transaction_id: Hash384([5; 48]),
            output_index: 0,
        }],
        vec![TxOutput {
            amount: 1,
            lock: SpendLock::key_mldsa65([2; 40]).unwrap(),
        }],
        Some(NativeOperation::Evidence {
            evidence: EquivocationEvidence::vote(
                [1; EQUIVOCATION_VOTE_BYTES],
                [2; EQUIVOCATION_VOTE_BYTES],
            ),
        }),
        transaction_limits(),
    )
    .unwrap();
    let transaction = WireTransaction::new(
        body,
        vec![Witness::new(
            [3; MLDSA65_PUBLIC_KEY_BYTES],
            [4; crate::MLDSA65_SIGNATURE_BYTES],
        )],
        transaction_limits(),
    )
    .unwrap();
    let mut limits = body_limits();
    limits.max_authorizations = 2;

    assert_eq!(
        WorkBody::new(
            ParentSet::new(Vec::new()).unwrap(),
            vec![transaction],
            limits
        ),
        Err(WorkBodyError::TooManyAuthorizations)
    );
}

#[test]
fn referenced_payment_mix_fits_the_public_work_envelope() {
    let limits = WorkBodyLimits {
        max_body_bytes: 46 * 1024,
        max_transactions: 10,
        max_authorizations: 10,
        max_transparent_payload_bytes: 8 * 1024,
        transaction_limits: transaction_limits(),
    };
    let parents =
        ParentSet::new((1_u8..=16).map(|marker| Hash384([marker; 48])).collect()).unwrap();
    let transactions = (0_u8..10)
        .map(|marker| {
            let payload = if marker < 8 {
                vec![marker; 1_024]
            } else {
                Vec::new()
            };
            referenced_transaction(marker.wrapping_add(32), payload)
        })
        .collect();
    let body = WorkBody::new(parents, transactions, limits).unwrap();
    let mass = WorkMassRules {
        base_body_mass: 1,
        parent_mass: 2,
        max_payload_mass: 96_000,
        transaction: crate::TransactionMassRules {
            wire_byte_mass: 1,
            input_mass: 2,
            output_mass: 3,
            witness_mass: 4,
            operation_byte_mass: 5,
            payload_byte_mass: 6,
        },
    }
    .payload_mass(&body)
    .unwrap();

    assert_eq!(body.transactions().len(), 10);
    assert!(body.encode().len() <= limits.max_body_bytes);
    assert!(mass <= 96_000);
}
