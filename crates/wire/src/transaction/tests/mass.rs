use super::*;
use crate::{
    EquivocationEvidence, IndexedSignature, NativeOperation, OpaquePayload, OutPoint,
    TransactionBody, TransactionLimits, TransactionType, TxOutput, Witness,
};
use tenrai_primitives::{Hash384, MLDSA65_PUBLIC_KEY_BYTES, SpendLock, ThresholdDescriptor};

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

fn transaction() -> WireTransaction {
    transaction_with_payload(OpaquePayload::empty())
}

fn transaction_with_payload(payload: OpaquePayload) -> WireTransaction {
    let body = TransactionBody::with_payload(
        1,
        Hash384([1; 48]),
        Hash384([3; 48]),
        TransactionType::Payment,
        1,
        1,
        vec![OutPoint {
            transaction_id: Hash384([2; 48]),
            output_index: 0,
        }],
        vec![TxOutput {
            amount: 1,
            lock: SpendLock::key_mldsa65([3; 40]).unwrap(),
        }],
        payload,
        None,
        limits(),
    )
    .unwrap();
    WireTransaction::new(
        body,
        vec![Witness::new(
            [4; MLDSA65_PUBLIC_KEY_BYTES],
            [5; crate::MLDSA65_SIGNATURE_BYTES],
        )],
        limits(),
    )
    .unwrap()
}

fn threshold_transaction() -> WireTransaction {
    let descriptor = ThresholdDescriptor::new(
        2,
        vec![
            [1; MLDSA65_PUBLIC_KEY_BYTES],
            [2; MLDSA65_PUBLIC_KEY_BYTES],
            [3; MLDSA65_PUBLIC_KEY_BYTES],
        ],
    )
    .unwrap();
    let body = TransactionBody::new(
        1,
        Hash384([1; 48]),
        Hash384([3; 48]),
        TransactionType::Payment,
        1,
        1,
        vec![OutPoint {
            transaction_id: Hash384([2; 48]),
            output_index: 0,
        }],
        vec![TxOutput {
            amount: 1,
            lock: SpendLock::key_mldsa65([3; 40]).unwrap(),
        }],
        None,
        limits(),
    )
    .unwrap();
    WireTransaction::new(
        body,
        vec![Witness::threshold_inline(
            descriptor,
            vec![
                IndexedSignature::new(0, [4; crate::MLDSA65_SIGNATURE_BYTES]),
                IndexedSignature::new(2, [5; crate::MLDSA65_SIGNATURE_BYTES]),
            ],
        )],
        limits(),
    )
    .unwrap()
}

fn evidence_transaction() -> WireTransaction {
    let body = TransactionBody::new(
        1,
        Hash384([1; 48]),
        Hash384([3; 48]),
        TransactionType::Evidence,
        1,
        1,
        vec![OutPoint {
            transaction_id: Hash384([2; 48]),
            output_index: 0,
        }],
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
    WireTransaction::new(
        body,
        vec![Witness::new(
            [4; MLDSA65_PUBLIC_KEY_BYTES],
            [5; crate::MLDSA65_SIGNATURE_BYTES],
        )],
        limits(),
    )
    .unwrap()
}

fn commission_transaction() -> WireTransaction {
    let body = TransactionBody::new(
        1,
        Hash384([1; 48]),
        Hash384([3; 48]),
        TransactionType::Commission,
        1,
        1,
        vec![OutPoint {
            transaction_id: Hash384([2; 48]),
            output_index: 0,
        }],
        Vec::new(),
        Some(NativeOperation::Commission {
            validator_id: Hash384([6; 48]),
            expected_owner_nonce: 7,
            commission_bps: 250,
        }),
        limits(),
    )
    .unwrap();
    WireTransaction::new(
        body,
        vec![
            Witness::new(
                [4; MLDSA65_PUBLIC_KEY_BYTES],
                [5; crate::MLDSA65_SIGNATURE_BYTES],
            ),
            Witness::new(
                [6; MLDSA65_PUBLIC_KEY_BYTES],
                [7; crate::MLDSA65_SIGNATURE_BYTES],
            ),
        ],
        limits(),
    )
    .unwrap()
}

#[test]
fn mass_charges_wire_and_execution_resources() {
    let transaction = transaction();
    let rules = TransactionMassRules {
        wire_byte_mass: 1,
        input_mass: 10,
        output_mass: 20,
        witness_mass: 30,
        operation_byte_mass: 40,
        payload_byte_mass: 50,
    };
    let expected = u64::try_from(transaction.canonical_bytes().len()).unwrap() + 60;
    assert_eq!(rules.mass(&transaction), Ok(expected));
}

#[test]
fn payload_bytes_receive_their_own_surcharge() {
    let transaction = transaction_with_payload(OpaquePayload::new(vec![6; 3]).unwrap());
    let rules = TransactionMassRules {
        wire_byte_mass: 1,
        input_mass: 10,
        output_mass: 20,
        witness_mass: 30,
        operation_byte_mass: 40,
        payload_byte_mass: 50,
    };
    let expected = u64::try_from(transaction.canonical_bytes().len()).unwrap() + 60 + 150;
    assert_eq!(rules.mass(&transaction), Ok(expected));
}

#[test]
fn threshold_inputs_pay_for_every_signature_check() {
    let transaction = threshold_transaction();
    let rules = TransactionMassRules {
        wire_byte_mass: 1,
        input_mass: 10,
        output_mass: 20,
        witness_mass: 30,
        operation_byte_mass: 40,
        payload_byte_mass: 50,
    };
    let expected = u64::try_from(transaction.canonical_bytes().len()).unwrap() + 90;

    assert_eq!(transaction.authorization_count(), 2);
    assert_eq!(rules.mass(&transaction), Ok(expected));
}

#[test]
fn embedded_evidence_signatures_receive_the_same_surcharge() {
    let transaction = evidence_transaction();
    let rules = TransactionMassRules {
        wire_byte_mass: 1,
        input_mass: 10,
        output_mass: 20,
        witness_mass: 30,
        operation_byte_mass: 40,
        payload_byte_mass: 50,
    };
    let expected = u64::try_from(transaction.canonical_bytes().len()).unwrap()
        + 10
        + 90
        + u64::try_from(transaction.body().operation_length()).unwrap() * 40;

    assert_eq!(transaction.authorization_count(), 1);
    assert_eq!(transaction.signature_check_count(), 3);
    assert_eq!(rules.mass(&transaction), Ok(expected));
}

#[test]
fn commission_pays_for_its_operation_and_owner_witness() {
    let transaction = commission_transaction();
    let rules = TransactionMassRules {
        wire_byte_mass: 1,
        input_mass: 10,
        output_mass: 20,
        witness_mass: 30,
        operation_byte_mass: 40,
        payload_byte_mass: 50,
    };
    let expected = u64::try_from(transaction.canonical_bytes().len()).unwrap()
        + 10
        + 60
        + u64::try_from(transaction.body().operation_length()).unwrap() * 40;
    assert_eq!(transaction.authorization_count(), 2);
    assert_eq!(rules.mass(&transaction), Ok(expected));
}

#[test]
fn zero_cost_resources_are_rejected() {
    let rules = TransactionMassRules {
        wire_byte_mass: 1,
        input_mass: 1,
        output_mass: 1,
        witness_mass: 0,
        operation_byte_mass: 1,
        payload_byte_mass: 1,
    };
    assert_eq!(
        rules.mass(&transaction()),
        Err(TransactionMassError::InvalidRules)
    );
}
