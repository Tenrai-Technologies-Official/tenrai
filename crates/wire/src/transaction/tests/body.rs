use super::{
    NativeOperation, OpaquePayload, OutPoint, TransactionBody, TransactionError, TransactionLimits,
    TransactionType, TxOutput, operation_authority_count,
};
use crate::{Decoder, ValidatorOverlayEndpoint};
use tenrai_primitives::{Hash384, SpendLock, params::consensus::MAX_TRANSACTION_VALIDITY_CUTS};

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

fn output() -> TxOutput {
    TxOutput {
        amount: 1,
        lock: SpendLock::key_mldsa65([7; 40]).unwrap(),
    }
}

fn payment() -> TransactionBody {
    TransactionBody::new(
        1,
        Hash384([1; 48]),
        Hash384([3; 48]),
        TransactionType::Payment,
        2,
        3,
        vec![OutPoint {
            transaction_id: Hash384([2; 48]),
            output_index: 4,
        }],
        vec![output()],
        None,
        limits(),
    )
    .unwrap()
}

fn endpoint(marker: u8) -> ValidatorOverlayEndpoint {
    let mut peer_id = vec![0, 32];
    peer_id.extend([marker; 32]);
    ValidatorOverlayEndpoint::new(vec![marker; 32], peer_id, Vec::new()).unwrap()
}

#[test]
fn payment_body_has_a_stable_big_endian_identifier() {
    let body = payment();
    let bytes = body.canonical_bytes();
    assert_eq!(&bytes[0..2], &[0, 1]);
    assert_eq!(bytes[98], TransactionType::Payment as u8);
    assert_eq!(&bytes[99..107], &[0, 0, 0, 0, 0, 0, 0, 2]);
    assert_eq!(
        body.transaction_id().to_hex(),
        "01161c9a5a329e5873767835cd07cb1725032aad1d19b6541ae0502740db818d4384aa5d3e3e921a59de0ec881f3fbf8"
    );
}

#[test]
fn opaque_payload_changes_the_transaction_and_spend_commitments() {
    let plain = payment();
    let payload = OpaquePayload::new(vec![0x91, 0x92]).unwrap();
    let payloaded = TransactionBody::with_payload(
        1,
        Hash384([1; 48]),
        Hash384([3; 48]),
        TransactionType::Payment,
        2,
        3,
        plain.inputs().to_vec(),
        plain.outputs().to_vec(),
        payload.clone(),
        None,
        limits(),
    )
    .unwrap();
    let lock = SpendLock::key_mldsa65([8; 40]).unwrap();

    assert_eq!(payloaded.payload(), &payload);
    assert_ne!(plain.transaction_id(), payloaded.transaction_id());
    assert_ne!(
        plain.spend_message(0, 9, lock).unwrap(),
        payloaded.spend_message(0, 9, lock).unwrap()
    );
}

#[test]
fn native_operations_reject_opaque_payloads() {
    assert_eq!(
        TransactionBody::with_payload(
            1,
            Hash384([1; 48]),
            Hash384([3; 48]),
            TransactionType::Exit,
            2,
            3,
            payment().inputs().to_vec(),
            Vec::new(),
            OpaquePayload::new(vec![1]).unwrap(),
            Some(NativeOperation::Exit {
                validator_id: Hash384([9; 48]),
                expected_owner_nonce: 1,
            }),
            limits(),
        ),
        Err(TransactionError::NativePayload)
    );
}

#[test]
fn body_rejects_an_empty_rules_hash() {
    assert_eq!(
        TransactionBody::new(
            1,
            Hash384([1; 48]),
            Hash384::ZERO,
            TransactionType::Payment,
            2,
            3,
            payment().inputs().to_vec(),
            vec![output()],
            None,
            limits(),
        ),
        Err(TransactionError::ZeroRulesHash)
    );
}

#[test]
fn duplicate_inputs_and_invalid_intervals_are_rejected() {
    let input = OutPoint {
        transaction_id: Hash384([2; 48]),
        output_index: 4,
    };
    assert_eq!(
        TransactionBody::new(
            1,
            Hash384([1; 48]),
            Hash384([3; 48]),
            TransactionType::Payment,
            3,
            2,
            vec![input],
            vec![output()],
            None,
            limits(),
        ),
        Err(TransactionError::EmptyValidityInterval)
    );
    assert_eq!(
        TransactionBody::new(
            1,
            Hash384([1; 48]),
            Hash384([3; 48]),
            TransactionType::Payment,
            2,
            3,
            vec![input, input],
            vec![output()],
            None,
            limits(),
        ),
        Err(TransactionError::DuplicateInput)
    );
}

#[test]
fn validity_interval_is_bounded() {
    assert_eq!(
        TransactionBody::new(
            1,
            Hash384([1; 48]),
            Hash384([3; 48]),
            TransactionType::Payment,
            2,
            2 + MAX_TRANSACTION_VALIDITY_CUTS + 1,
            payment().inputs().to_vec(),
            vec![output()],
            None,
            limits(),
        ),
        Err(TransactionError::ValidityWindowTooLong)
    );
}

#[test]
fn inputs_must_be_strictly_ascending() {
    let first = OutPoint {
        transaction_id: Hash384([2; 48]),
        output_index: 4,
    };
    let second = OutPoint {
        transaction_id: Hash384([3; 48]),
        output_index: 0,
    };

    assert_eq!(
        TransactionBody::new(
            1,
            Hash384([1; 48]),
            Hash384([3; 48]),
            TransactionType::Payment,
            2,
            3,
            vec![second, first],
            vec![output()],
            None,
            limits(),
        ),
        Err(TransactionError::InputOrder)
    );
}

#[test]
fn operation_witness_roles_are_fixed() {
    assert_eq!(operation_authority_count(TransactionType::Payment), 0);
    assert_eq!(operation_authority_count(TransactionType::Register), 2);
    assert_eq!(operation_authority_count(TransactionType::Rotate), 2);
    assert_eq!(operation_authority_count(TransactionType::Endpoint), 2);
    assert_eq!(operation_authority_count(TransactionType::Commission), 1);
    assert_eq!(operation_authority_count(TransactionType::Evidence), 0);
    assert_eq!(operation_authority_count(TransactionType::Heartbeat), 1);
}

#[test]
fn endpoint_update_round_trips_with_the_expected_validator_key() {
    let body = TransactionBody::new(
        1,
        Hash384([1; 48]),
        Hash384([3; 48]),
        TransactionType::Endpoint,
        2,
        3,
        payment().inputs().to_vec(),
        Vec::new(),
        Some(NativeOperation::Endpoint {
            validator_id: Hash384([9; 48]),
            expected_owner_nonce: 4,
            expected_consensus_key_version: 5,
            consensus_public_key: [6; tenrai_primitives::MLDSA65_PUBLIC_KEY_BYTES],
            endpoint: endpoint(7),
        }),
        limits(),
    )
    .unwrap();
    let bytes = body.canonical_bytes();
    let mut decoder = Decoder::new(&bytes);
    assert_eq!(TransactionBody::decode(&mut decoder, limits()), Ok(body));
}

#[test]
fn commission_wire_accepts_profile_selected_rates_within_one_hundred_percent() {
    let body = TransactionBody::new(
        1,
        Hash384([1; 48]),
        Hash384([3; 48]),
        TransactionType::Commission,
        2,
        3,
        payment().inputs().to_vec(),
        Vec::new(),
        Some(NativeOperation::Commission {
            validator_id: Hash384([9; 48]),
            expected_owner_nonce: 4,
            commission_bps: 1_000,
        }),
        limits(),
    )
    .unwrap();
    let bytes = body.canonical_bytes();
    let mut decoder = Decoder::new(&bytes);
    assert_eq!(TransactionBody::decode(&mut decoder, limits()), Ok(body));

    let future_profile_rate = TransactionBody::new(
        1,
        Hash384([1; 48]),
        Hash384([3; 48]),
        TransactionType::Commission,
        2,
        3,
        payment().inputs().to_vec(),
        Vec::new(),
        Some(NativeOperation::Commission {
            validator_id: Hash384([9; 48]),
            expected_owner_nonce: 4,
            commission_bps: 1_001,
        }),
        limits(),
    )
    .unwrap();
    let future_profile_bytes = future_profile_rate.canonical_bytes();
    let mut future_profile_decoder = Decoder::new(&future_profile_bytes);
    assert_eq!(
        TransactionBody::decode(&mut future_profile_decoder, limits()),
        Ok(future_profile_rate)
    );

    assert_eq!(
        TransactionBody::new(
            1,
            Hash384([1; 48]),
            Hash384([3; 48]),
            TransactionType::Commission,
            2,
            3,
            payment().inputs().to_vec(),
            Vec::new(),
            Some(NativeOperation::Commission {
                validator_id: Hash384([9; 48]),
                expected_owner_nonce: 4,
                commission_bps: 10_001,
            }),
            limits(),
        ),
        Err(TransactionError::InvalidOperation)
    );
}

#[test]
fn decoder_bounds_input_counts_by_the_remaining_wire_bytes() {
    let mut bytes = payment().canonical_bytes();
    let input_count_offset = 2 + 48 + 48 + 1 + 8 + 8;
    bytes[input_count_offset..input_count_offset + 4].copy_from_slice(&8_u32.to_be_bytes());
    let mut decoder = Decoder::new(&bytes);
    assert_eq!(
        TransactionBody::decode(&mut decoder, limits()),
        Err(TransactionError::NonCanonicalEncoding)
    );
}

#[test]
fn decoder_rejects_noncanonical_input_order() {
    let first = OutPoint {
        transaction_id: Hash384([2; 48]),
        output_index: 4,
    };
    let second = OutPoint {
        transaction_id: Hash384([3; 48]),
        output_index: 0,
    };
    let body = TransactionBody::new(
        1,
        Hash384([1; 48]),
        Hash384([3; 48]),
        TransactionType::Payment,
        2,
        3,
        vec![first, second],
        vec![output()],
        None,
        limits(),
    )
    .unwrap();
    let mut bytes = body.canonical_bytes();
    let inputs_offset = 2 + 48 + 48 + 1 + 8 + 8 + 4;
    let (_, inputs_and_tail) = bytes.split_at_mut(inputs_offset);
    let (first_encoded, rest) = inputs_and_tail.split_at_mut(52);
    first_encoded.swap_with_slice(&mut rest[..52]);

    let mut decoder = Decoder::new(&bytes);
    assert_eq!(
        TransactionBody::decode(&mut decoder, limits()),
        Err(TransactionError::InputOrder)
    );
}
