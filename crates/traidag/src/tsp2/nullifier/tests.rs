use super::*;

fn hash(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

fn secret(marker: u8) -> Tsp2OwnerAuthorizationSecret {
    Tsp2OwnerAuthorizationSecret::from_bytes([marker; 32]).unwrap()
}

fn context() -> Tsp2NoteNullifierContext {
    Tsp2NoteNullifierContext::from_suite_namespace_digest(hash(0x11), hash(0x13)).unwrap()
}

fn binding() -> Tsp2NoteNullifierBinding {
    Tsp2NoteNullifierBinding::new(
        0x2122_2324_2526_2728,
        hash(0x21),
        hash(0x22),
        hash(0x23),
        Tsp2OwnerAuthorizationCommitment::from_hash384(hash(0x24)).unwrap(),
    )
    .unwrap()
}

fn derive_with_default_secret(binding: Tsp2NoteNullifierBinding) -> Tsp2NoteNullifier {
    context().derive(&secret(1), binding).unwrap()
}

#[test]
fn fixed_vector_binds_the_recipient_secret_and_note_identity() {
    let nullifier = context().derive(&secret(0xa5), binding()).unwrap();

    assert_eq!(
        nullifier.as_hash384().to_hex(),
        "58d9e21b6c694339726bed61d149fb4b9894e424e25466d419f8282a74ed1fd1c4f5e2b32d58a520e89094b944b1722a"
    );
    assert_eq!(
        tsp2_note_nullifier(context(), &secret(0xa5), binding()),
        Ok(nullifier)
    );
}

#[test]
fn every_secret_context_and_note_binding_field_is_cryptographically_bound() {
    let expected = context().derive(&secret(1), binding()).unwrap();

    assert_ne!(expected, context().derive(&secret(2), binding()).unwrap());
    assert_ne!(
        expected,
        Tsp2NoteNullifierContext::from_suite_namespace_digest(hash(2), hash(0x13))
            .unwrap()
            .derive(&secret(1), binding())
            .unwrap()
    );
    assert_ne!(
        expected,
        Tsp2NoteNullifierContext::from_suite_namespace_digest(hash(0x11), hash(4))
            .unwrap()
            .derive(&secret(1), binding())
            .unwrap()
    );
    assert_ne!(
        expected,
        derive_with_default_secret(
            Tsp2NoteNullifierBinding::new(
                9,
                hash(0x21),
                hash(0x22),
                hash(0x23),
                Tsp2OwnerAuthorizationCommitment::from_hash384(hash(0x24)).unwrap(),
            )
            .unwrap()
        )
    );
    assert_ne!(
        expected,
        derive_with_default_secret(
            Tsp2NoteNullifierBinding::new(
                0x2122_2324_2526_2728,
                hash(5),
                hash(0x22),
                hash(0x23),
                Tsp2OwnerAuthorizationCommitment::from_hash384(hash(0x24)).unwrap(),
            )
            .unwrap()
        )
    );
    assert_ne!(
        expected,
        derive_with_default_secret(
            Tsp2NoteNullifierBinding::new(
                0x2122_2324_2526_2728,
                hash(0x21),
                hash(6),
                hash(0x23),
                Tsp2OwnerAuthorizationCommitment::from_hash384(hash(0x24)).unwrap(),
            )
            .unwrap()
        )
    );
    assert_ne!(
        expected,
        derive_with_default_secret(
            Tsp2NoteNullifierBinding::new(
                0x2122_2324_2526_2728,
                hash(0x21),
                hash(0x22),
                hash(7),
                Tsp2OwnerAuthorizationCommitment::from_hash384(hash(0x24)).unwrap(),
            )
            .unwrap()
        )
    );
    assert_ne!(
        expected,
        derive_with_default_secret(
            Tsp2NoteNullifierBinding::new(
                0x2122_2324_2526_2728,
                hash(0x21),
                hash(0x22),
                hash(0x23),
                Tsp2OwnerAuthorizationCommitment::from_hash384(hash(8)).unwrap(),
            )
            .unwrap()
        )
    );
}

#[test]
fn zero_or_untyped_public_values_are_rejected_at_the_boundary() {
    assert_eq!(
        Tsp2NoteNullifierContext::from_suite_namespace_digest(Hash384::ZERO, hash(3)),
        Err(Tsp2NoteNullifierError::ZeroChainId)
    );
    assert_eq!(
        Tsp2NoteNullifierContext::from_suite_namespace_digest(hash(1), Hash384::ZERO),
        Err(Tsp2NoteNullifierError::ZeroSuiteNamespaceDigest)
    );
    assert!(matches!(
        Tsp2NoteNullifierBinding::new(
            0,
            Hash384::ZERO,
            hash(2),
            hash(3),
            Tsp2OwnerAuthorizationCommitment::from_hash384(hash(4)).unwrap(),
        ),
        Err(Tsp2NoteNullifierError::ZeroNoteId)
    ));
    assert!(matches!(
        Tsp2NoteNullifierBinding::new(
            0,
            hash(1),
            Hash384::ZERO,
            hash(3),
            Tsp2OwnerAuthorizationCommitment::from_hash384(hash(4)).unwrap(),
        ),
        Err(Tsp2NoteNullifierError::ZeroNoteCommitment)
    ));
    assert!(matches!(
        Tsp2NoteNullifierBinding::new(
            0,
            hash(1),
            hash(2),
            Hash384::ZERO,
            Tsp2OwnerAuthorizationCommitment::from_hash384(hash(4)).unwrap(),
        ),
        Err(Tsp2NoteNullifierError::ZeroRecipientRecordDigest)
    ));
    assert_eq!(
        Tsp2NoteNullifier::from_hash384(Hash384::ZERO),
        Err(Tsp2NoteNullifierError::ZeroNullifier)
    );
}

#[test]
fn zero_note_leaf_index_is_a_canonical_private_witness_value() {
    assert!(
        Tsp2NoteNullifierBinding::new(
            0,
            hash(1),
            hash(2),
            hash(3),
            Tsp2OwnerAuthorizationCommitment::from_hash384(hash(4)).unwrap(),
        )
        .is_ok()
    );
}

#[test]
fn generic_suite_descriptor_maps_to_its_namespace_digest() {
    let descriptor = Tsp2SuiteDescriptor::new(
        1,
        2,
        3,
        4,
        5,
        hash(6),
        hash(7),
        hash(8),
        hash(9),
        hash(10),
        hash(11),
    )
    .unwrap();
    let context = Tsp2NoteNullifierContext::from_suite_descriptor(hash(12), descriptor).unwrap();

    assert_eq!(context.suite_namespace_digest(), descriptor.digest());
}
