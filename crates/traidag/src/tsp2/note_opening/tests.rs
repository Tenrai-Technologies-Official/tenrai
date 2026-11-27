use super::*;
use crate::tsp2::{Tsp2OwnerAuthorizationSecret, Tsp2SuiteBinding, Tsp2SuiteDescriptor};

fn hash(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

fn context() -> Tsp2NoteCommitmentContext {
    Tsp2NoteCommitmentContext::new(hash(0x11), hash(0x12)).unwrap()
}

fn later_context() -> Tsp2NoteCommitmentContext {
    Tsp2NoteCommitmentContext::new(hash(0x11), hash(0x13)).unwrap()
}

fn opening_for(creation_context: Tsp2NoteCommitmentContext) -> Tsp2NoteOpening {
    Tsp2NoteOpening::new(
        creation_context,
        hash(0x21),
        9_876_543_210,
        hash(0x22),
        Tsp2OwnerAuthorizationCommitment::from_hash384(hash(0x23)).unwrap(),
        Tsp2NoteBlinding::for_test([0x24; 32]).unwrap(),
    )
    .unwrap()
}

fn opening() -> Tsp2NoteOpening {
    opening_for(context())
}

fn owner_secret() -> Tsp2OwnerAuthorizationSecret {
    Tsp2OwnerAuthorizationSecret::from_bytes([0x25; 32]).unwrap()
}

#[test]
fn fixed_vector_is_domain_separated_and_reproducible() {
    let generated = Tsp2NoteBlinding::random();
    assert_ne!(generated.as_bytes(), &[0; 32]);

    let opening = opening();
    assert_eq!(
        opening.commitment().unwrap().as_hash384().to_hex(),
        "c049fbe5f40c13060442c31b679dcfd4c06094ca6f668b4c9e70305b6ffb5826214e03082d3814f738648569512670fa"
    );
}

#[test]
fn creation_context_and_every_opening_field_change_the_commitment() {
    let expected = opening().commitment().unwrap();
    assert_ne!(
        expected,
        opening_for(Tsp2NoteCommitmentContext::new(hash(1), hash(0x12)).unwrap())
            .commitment()
            .unwrap()
    );
    assert_ne!(
        expected,
        opening_for(Tsp2NoteCommitmentContext::new(hash(0x11), hash(2)).unwrap())
            .commitment()
            .unwrap()
    );

    for changed in [
        Tsp2NoteOpening::new(
            context(),
            hash(3),
            9_876_543_210,
            hash(0x22),
            Tsp2OwnerAuthorizationCommitment::from_hash384(hash(0x23)).unwrap(),
            Tsp2NoteBlinding::for_test([0x24; 32]).unwrap(),
        )
        .unwrap(),
        Tsp2NoteOpening::new(
            context(),
            hash(0x21),
            9_876_543_211,
            hash(0x22),
            Tsp2OwnerAuthorizationCommitment::from_hash384(hash(0x23)).unwrap(),
            Tsp2NoteBlinding::for_test([0x24; 32]).unwrap(),
        )
        .unwrap(),
        Tsp2NoteOpening::new(
            context(),
            hash(0x21),
            9_876_543_210,
            hash(4),
            Tsp2OwnerAuthorizationCommitment::from_hash384(hash(0x23)).unwrap(),
            Tsp2NoteBlinding::for_test([0x24; 32]).unwrap(),
        )
        .unwrap(),
        Tsp2NoteOpening::new(
            context(),
            hash(0x21),
            9_876_543_210,
            hash(0x22),
            Tsp2OwnerAuthorizationCommitment::from_hash384(hash(5)).unwrap(),
            Tsp2NoteBlinding::for_test([0x24; 32]).unwrap(),
        )
        .unwrap(),
        Tsp2NoteOpening::new(
            context(),
            hash(0x21),
            9_876_543_210,
            hash(0x22),
            Tsp2OwnerAuthorizationCommitment::from_hash384(hash(0x23)).unwrap(),
            Tsp2NoteBlinding::for_test([6; 32]).unwrap(),
        )
        .unwrap(),
    ] {
        assert_ne!(expected, changed.commitment().unwrap());
    }
}

#[test]
fn source_note_keeps_its_creation_nullifier_namespace_across_a_later_suite() {
    let opening = opening_for(context());
    let commitment = opening.commitment().unwrap();
    let binding = opening
        .nullifier_binding(17, commitment.as_hash384())
        .unwrap();

    let historical = opening
        .nullifier_context()
        .unwrap()
        .derive(&owner_secret(), binding)
        .unwrap();
    let retained_creation_context = opening.nullifier_context().unwrap();
    let accidental_current_context = Tsp2NoteNullifierContext::from_creation_binding_digest(
        later_context().chain_id(),
        later_context().suite_binding_digest(),
    )
    .unwrap();
    let accidental_current = accidental_current_context
        .derive(&owner_secret(), binding)
        .unwrap();

    assert_eq!(retained_creation_context.chain_id(), context().chain_id());
    assert_eq!(
        retained_creation_context.suite_namespace_digest(),
        context().suite_binding_digest()
    );
    assert_ne!(
        retained_creation_context.suite_namespace_digest(),
        accidental_current_context.suite_namespace_digest()
    );
    assert_ne!(historical, accidental_current);
}

#[test]
fn nullifier_namespace_is_the_captured_binding_not_its_generic_descriptor() {
    let descriptor = Tsp2SuiteDescriptor::new(
        1,
        4,
        0x0101,
        0x0102,
        0x0103,
        hash(0x31),
        hash(0x32),
        hash(0x33),
        hash(0x34),
        hash(0x35),
        hash(0x36),
    )
    .unwrap();
    let binding = Tsp2SuiteBinding::new(descriptor).unwrap();
    let opening = opening_for(
        Tsp2NoteCommitmentContext::from_captured_namespace(hash(0x11), binding.digest()).unwrap(),
    );
    let commitment = opening.commitment().unwrap();
    let note_binding = opening
        .nullifier_binding(17, commitment.as_hash384())
        .unwrap();
    let nullifier_context = opening.nullifier_context().unwrap();
    let generic_context =
        Tsp2NoteNullifierContext::from_suite_descriptor(hash(0x11), descriptor).unwrap();

    assert_eq!(nullifier_context.suite_namespace_digest(), binding.digest());
    assert_ne!(
        nullifier_context.suite_namespace_digest(),
        descriptor.digest()
    );
    assert_ne!(
        nullifier_context
            .derive(&owner_secret(), note_binding)
            .unwrap(),
        generic_context
            .derive(&owner_secret(), note_binding)
            .unwrap()
    );
}

#[test]
fn rejects_untyped_or_unsafe_openings() {
    assert!(matches!(
        Tsp2NoteCommitmentContext::new(Hash384::ZERO, hash(1)),
        Err(Tsp2NoteOpeningError::ZeroChainId)
    ));
    assert!(matches!(
        Tsp2NoteCommitmentContext::new(hash(1), Hash384::ZERO),
        Err(Tsp2NoteOpeningError::ZeroSuiteBindingDigest)
    ));
    assert!(matches!(
        Tsp2NoteOpening::new(
            context(),
            Hash384::ZERO,
            1,
            hash(2),
            Tsp2OwnerAuthorizationCommitment::from_hash384(hash(3)).unwrap(),
            Tsp2NoteBlinding::for_test([4; 32]).unwrap(),
        ),
        Err(Tsp2NoteOpeningError::ZeroNoteId)
    ));
    assert!(matches!(
        Tsp2NoteOpening::new(
            context(),
            hash(1),
            0,
            hash(2),
            Tsp2OwnerAuthorizationCommitment::from_hash384(hash(3)).unwrap(),
            Tsp2NoteBlinding::for_test([4; 32]).unwrap(),
        ),
        Err(Tsp2NoteOpeningError::ZeroValue)
    ));
    assert!(matches!(
        Tsp2NoteOpening::new(
            context(),
            hash(1),
            1,
            Hash384::ZERO,
            Tsp2OwnerAuthorizationCommitment::from_hash384(hash(3)).unwrap(),
            Tsp2NoteBlinding::for_test([4; 32]).unwrap(),
        ),
        Err(Tsp2NoteOpeningError::ZeroRecipientRecordDigest)
    ));
    assert!(matches!(
        Tsp2NoteBlinding::for_test([0; 32]),
        Err(Tsp2NoteOpeningError::ZeroBlinding)
    ));
}

#[test]
fn matching_is_exact() {
    let opening = opening();
    let expected = opening.commitment().unwrap().as_hash384();
    assert_eq!(opening.require_commitment(expected), Ok(()));
    assert_eq!(
        opening.require_commitment(hash(7)),
        Err(Tsp2NoteOpeningError::CommitmentMismatch)
    );
}
