use super::*;

fn hash(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

fn nonce(marker: u8) -> Tsp2TransferIntentNonce {
    Tsp2TransferIntentNonce::from_bytes([marker; 32]).unwrap()
}

fn intent() -> Tsp2TransferIntent {
    Tsp2TransferIntent::new(
        2,
        0x1234,
        hash(0x11),
        hash(0x12),
        hash(0x13),
        100,
        107,
        1_234_567_890,
        nonce(0x14),
        [hash(0x15), hash(0x16)],
    )
    .unwrap()
}

#[test]
fn fixed_vectors_are_reproducible_and_domain_separated() {
    let intent_id = intent().id().unwrap();
    assert_eq!(
        intent_id.as_hash384().to_hex(),
        "52905c16ec7291b2e6a435dc14bdfa7d4c2041950453893b4430ed51acb8e38258bd0f4e7b1ec573a0e8a027a8f77fc3"
    );
    assert_eq!(
        tsp2_note_id(intent_id, 0).unwrap().as_hash384().to_hex(),
        "6b6c729de65ce4e52e08822479bd570eec32e4a2b191e10abe0d96159f9e94c2f268576afcb742f4fb1f10565ccad230"
    );
    assert_eq!(
        tsp2_note_id(intent_id, 1).unwrap().as_hash384().to_hex(),
        "411d6e45e26234e8bb6bc349e7563209044b859251fa08a851aff0be126d73cf15f9364f5f03e4f5ce6ebd9ef729bc52"
    );
    assert_ne!(
        intent_id.as_hash384(),
        tsp2_note_id(intent_id, 0).unwrap().as_hash384()
    );
}

#[test]
fn every_intent_field_is_cryptographically_bound() {
    let expected = intent().id().unwrap();
    let variants = [
        Tsp2TransferIntent::new(
            3,
            0x1234,
            hash(0x11),
            hash(0x12),
            hash(0x13),
            100,
            107,
            1_234_567_890,
            nonce(0x14),
            [hash(0x15), hash(0x16)],
        ),
        Tsp2TransferIntent::new(
            2,
            0x1235,
            hash(0x11),
            hash(0x12),
            hash(0x13),
            100,
            107,
            1_234_567_890,
            nonce(0x14),
            [hash(0x15), hash(0x16)],
        ),
        Tsp2TransferIntent::new(
            2,
            0x1234,
            hash(0x21),
            hash(0x12),
            hash(0x13),
            100,
            107,
            1_234_567_890,
            nonce(0x14),
            [hash(0x15), hash(0x16)],
        ),
        Tsp2TransferIntent::new(
            2,
            0x1234,
            hash(0x11),
            hash(0x22),
            hash(0x13),
            100,
            107,
            1_234_567_890,
            nonce(0x14),
            [hash(0x15), hash(0x16)],
        ),
        Tsp2TransferIntent::new(
            2,
            0x1234,
            hash(0x11),
            hash(0x12),
            hash(0x23),
            100,
            107,
            1_234_567_890,
            nonce(0x14),
            [hash(0x15), hash(0x16)],
        ),
        Tsp2TransferIntent::new(
            2,
            0x1234,
            hash(0x11),
            hash(0x12),
            hash(0x13),
            99,
            107,
            1_234_567_890,
            nonce(0x14),
            [hash(0x15), hash(0x16)],
        ),
        Tsp2TransferIntent::new(
            2,
            0x1234,
            hash(0x11),
            hash(0x12),
            hash(0x13),
            100,
            108,
            1_234_567_890,
            nonce(0x14),
            [hash(0x15), hash(0x16)],
        ),
        Tsp2TransferIntent::new(
            2,
            0x1234,
            hash(0x11),
            hash(0x12),
            hash(0x13),
            100,
            107,
            1_234_567_891,
            nonce(0x14),
            [hash(0x15), hash(0x16)],
        ),
        Tsp2TransferIntent::new(
            2,
            0x1234,
            hash(0x11),
            hash(0x12),
            hash(0x13),
            100,
            107,
            1_234_567_890,
            nonce(0x24),
            [hash(0x15), hash(0x16)],
        ),
        Tsp2TransferIntent::new(
            2,
            0x1234,
            hash(0x11),
            hash(0x12),
            hash(0x13),
            100,
            107,
            1_234_567_890,
            nonce(0x14),
            [hash(0x14), hash(0x16)],
        ),
        Tsp2TransferIntent::new(
            2,
            0x1234,
            hash(0x11),
            hash(0x12),
            hash(0x13),
            100,
            107,
            1_234_567_890,
            nonce(0x14),
            [hash(0x15), hash(0x17)],
        ),
    ];

    for variant in variants {
        assert_ne!(expected, variant.unwrap().id().unwrap());
    }
}

#[test]
fn rejects_zero_and_noncanonical_intent_fields() {
    assert_eq!(
        Tsp2TransferIntentNonce::from_bytes([0; 32]),
        Err(Tsp2TransferIdentityError::ZeroIntentNonce)
    );
    assert_ne!(Tsp2TransferIntentNonce::random().as_bytes(), [0; 32]);

    let cases = [
        (
            Tsp2TransferIntent::new(
                0,
                1,
                hash(1),
                hash(2),
                hash(3),
                1,
                1,
                1,
                nonce(4),
                [hash(5), hash(6)],
            ),
            Tsp2TransferIdentityError::ZeroStatementVersion,
        ),
        (
            Tsp2TransferIntent::new(
                1,
                0,
                hash(1),
                hash(2),
                hash(3),
                1,
                1,
                1,
                nonce(4),
                [hash(5), hash(6)],
            ),
            Tsp2TransferIdentityError::ZeroProtocolVersion,
        ),
        (
            Tsp2TransferIntent::new(
                1,
                1,
                Hash384::ZERO,
                hash(2),
                hash(3),
                1,
                1,
                1,
                nonce(4),
                [hash(5), hash(6)],
            ),
            Tsp2TransferIdentityError::ZeroChainId,
        ),
        (
            Tsp2TransferIntent::new(
                1,
                1,
                hash(1),
                Hash384::ZERO,
                hash(3),
                1,
                1,
                1,
                nonce(4),
                [hash(5), hash(6)],
            ),
            Tsp2TransferIdentityError::ZeroRulesHash,
        ),
        (
            Tsp2TransferIntent::new(
                1,
                1,
                hash(1),
                hash(2),
                Hash384::ZERO,
                1,
                1,
                1,
                nonce(4),
                [hash(5), hash(6)],
            ),
            Tsp2TransferIdentityError::ZeroSuiteBindingDigest,
        ),
        (
            Tsp2TransferIntent::new(
                1,
                1,
                hash(1),
                hash(2),
                hash(3),
                2,
                1,
                1,
                nonce(4),
                [hash(5), hash(6)],
            ),
            Tsp2TransferIdentityError::EmptyValidityInterval,
        ),
        (
            Tsp2TransferIntent::new(
                1,
                1,
                hash(1),
                hash(2),
                hash(3),
                1,
                1 + MAX_TRANSACTION_VALIDITY_CUTS + 1,
                1,
                nonce(4),
                [hash(5), hash(6)],
            ),
            Tsp2TransferIdentityError::ValidityWindowTooLong,
        ),
        (
            Tsp2TransferIntent::new(
                1,
                1,
                hash(1),
                hash(2),
                hash(3),
                1,
                1,
                0,
                nonce(4),
                [hash(5), hash(6)],
            ),
            Tsp2TransferIdentityError::ZeroPublicFee,
        ),
        (
            Tsp2TransferIntent::new(
                1,
                1,
                hash(1),
                hash(2),
                hash(3),
                1,
                1,
                1,
                nonce(4),
                [Hash384::ZERO, hash(6)],
            ),
            Tsp2TransferIdentityError::ZeroFirstNullifier,
        ),
        (
            Tsp2TransferIntent::new(
                1,
                1,
                hash(1),
                hash(2),
                hash(3),
                1,
                1,
                1,
                nonce(4),
                [hash(5), Hash384::ZERO],
            ),
            Tsp2TransferIdentityError::ZeroSecondNullifier,
        ),
        (
            Tsp2TransferIntent::new(
                1,
                1,
                hash(1),
                hash(2),
                hash(3),
                1,
                1,
                1,
                nonce(4),
                [hash(6), hash(5)],
            ),
            Tsp2TransferIdentityError::NullifiersNotStrictlyAscending,
        ),
    ];

    for (result, expected) in cases {
        assert_eq!(result, Err(expected));
    }
}

#[test]
fn note_id_binds_the_intent_and_exact_output_position() {
    let first_intent = intent().id().unwrap();
    let second_intent = Tsp2TransferIntent::new(
        2,
        0x1234,
        hash(0x11),
        hash(0x12),
        hash(0x13),
        100,
        107,
        1_234_567_890,
        nonce(0x24),
        [hash(0x15), hash(0x16)],
    )
    .unwrap()
    .id()
    .unwrap();

    let first = tsp2_note_id(first_intent, 0).unwrap();
    let second = tsp2_note_id(first_intent, 1).unwrap();
    assert_ne!(first, second);
    assert_ne!(first, tsp2_note_id(second_intent, 0).unwrap());
    assert_eq!(
        tsp2_note_id(first_intent, 2),
        Err(Tsp2TransferIdentityError::InvalidOutputIndex(2))
    );
    assert_eq!(
        tsp2_note_id(first_intent, u8::MAX),
        Err(Tsp2TransferIdentityError::InvalidOutputIndex(u8::MAX))
    );
}

#[test]
fn descriptor_commits_the_cycle_free_boundary() {
    let descriptor = std::str::from_utf8(TSP2_TRANSFER_IDENTITY_DESCRIPTOR).unwrap();
    assert!(descriptor.contains("intent_id:sha384"));
    assert!(descriptor.contains("note_id:sha384"));
    assert!(descriptor.contains("transaction_id:exactly_the_complete_v4_public_statement_digest"));
    assert!(descriptor.contains("excludes:anchor+outputs+proof_bytes+capsules+arena_references"));
    assert!(descriptor.contains("derivation_order:intent_id_then_note_id_then_private_opening"));
    assert_ne!(tsp2_transfer_identity_descriptor_digest(), Hash384::ZERO);
}
