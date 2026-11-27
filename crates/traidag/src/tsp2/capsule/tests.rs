use super::*;
use crate::tsp2::note_opening::{Tsp2NoteBlinding, Tsp2NoteCommitmentContext};
use rand_core::OsRng;
use tenrai_primitives::MLDSA65_PUBLIC_KEY_BYTES;

const CAPSULE_GRAMMAR_VECTOR: &str =
    include_str!("../../../../../protocol/test-vectors/tsp2-capsule-grammar-v1.fixture");

/// Parsed only by this test module. The checked-in vector is synthetic public data, not a KEM/AEAD
/// test vector or executable proof.
struct CapsuleGrammarVector {
    chain_id: [u8; 48],
    note_commitment: [u8; 48],
    creation_suite_binding_digest: [u8; 48],
    capsule: [u8; TSP2_CAPSULE_BYTES],
    context: [u8; ML_KEM768_AEAD_BINDING_BYTES],
    aad: [u8; ML_KEM768_AEAD_BINDING_BYTES],
    capsule_digest: [u8; 48],
}

fn capsule_grammar_vector() -> CapsuleGrammarVector {
    assert_eq!(
        vector_field(CAPSULE_GRAMMAR_VECTOR, "format"),
        "tsp2-capsule-grammar-v1"
    );
    CapsuleGrammarVector {
        chain_id: decode_hex_array(vector_field(CAPSULE_GRAMMAR_VECTOR, "chain_id")),
        note_commitment: decode_hex_array(vector_field(CAPSULE_GRAMMAR_VECTOR, "note_commitment")),
        creation_suite_binding_digest: decode_hex_array(vector_field(
            CAPSULE_GRAMMAR_VECTOR,
            "creation_suite_binding_digest",
        )),
        capsule: decode_hex_array(vector_field(CAPSULE_GRAMMAR_VECTOR, "capsule")),
        context: decode_hex_array(vector_field(CAPSULE_GRAMMAR_VECTOR, "context")),
        aad: decode_hex_array(vector_field(CAPSULE_GRAMMAR_VECTOR, "aad")),
        capsule_digest: decode_hex_array(vector_field(CAPSULE_GRAMMAR_VECTOR, "capsule_digest")),
    }
}

fn vector_field<'a>(fixture: &'a str, name: &str) -> &'a str {
    let prefix = format!("{name}=");
    let mut values = fixture
        .lines()
        .filter_map(|line| line.strip_prefix(&prefix));
    let value = values
        .next()
        .unwrap_or_else(|| panic!("missing {name} in capsule grammar vector"));
    assert!(
        values.next().is_none(),
        "duplicate {name} in capsule grammar vector"
    );
    value
}

fn decode_hex_array<const N: usize>(encoded: &str) -> [u8; N] {
    assert_eq!(
        encoded.len(),
        N * 2,
        "capsule grammar vector field has wrong hex width"
    );
    std::array::from_fn(|index| {
        let offset = index * 2;
        let pair = &encoded.as_bytes()[offset..offset + 2];
        let high = hex_nibble(pair[0]);
        let low = hex_nibble(pair[1]);
        (high << 4) | low
    })
}

fn hex_nibble(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        _ => panic!("capsule grammar vector is not lowercase hexadecimal"),
    }
}

fn hash(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

fn owner(marker: u8) -> SpendLock {
    SpendLock::for_mldsa65(&[marker; MLDSA65_PUBLIC_KEY_BYTES])
}

fn recipient(
    owner: SpendLock,
    marker: u8,
) -> (
    MlKem768KeyPair,
    Tsp2OwnerAuthorizationSecret,
    Tsp2RecipientRecord,
) {
    let key_pair = MlKem768KeyPair::generate(&mut OsRng);
    let secret = Tsp2OwnerAuthorizationSecret::from_bytes([marker; 32]).unwrap();
    let record = Tsp2RecipientRecord::new(
        key_pair.public_key().to_bytes(),
        secret
            .commitment(owner, key_pair.public_key().as_bytes())
            .unwrap(),
    )
    .unwrap();
    (key_pair, secret, record)
}

fn opening_and_context(
    owner: SpendLock,
    record: &Tsp2RecipientRecord,
) -> (Tsp2NoteOpening, Tsp2CapsuleContext) {
    let creation_context = Tsp2NoteCommitmentContext::for_test(hash(0x11), hash(0x12)).unwrap();
    let opening = Tsp2NoteOpening::new(
        creation_context,
        hash(0x13),
        9_876_543_210,
        record.digest_for_owner(owner).unwrap(),
        record.owner_auth_commitment(),
        Tsp2NoteBlinding::for_test([0x14; 32]).unwrap(),
    )
    .unwrap();
    let context =
        Tsp2CapsuleContext::new(creation_context, opening.commitment().unwrap().as_hash384())
            .unwrap();
    (opening, context)
}

#[test]
fn exact_capsule_round_trips_only_for_the_registered_recipient() {
    let recipient_owner = owner(0x21);
    let (recipient_key_pair, recipient_secret, recipient_record) = recipient(recipient_owner, 0x22);
    let (opening, context) = opening_and_context(recipient_owner, &recipient_record);
    let capsule = Tsp2Capsule::seal(
        context,
        &opening,
        recipient_owner,
        &recipient_record,
        &mut OsRng,
    )
    .unwrap();

    assert_eq!(capsule.canonical_bytes().len(), TSP2_CAPSULE_BYTES);
    let digest = capsule.digest(context).unwrap();
    assert_ne!(digest, Hash384::ZERO);
    let recovered = capsule
        .open(
            context,
            recipient_owner,
            &recipient_record,
            &recipient_key_pair,
            &recipient_secret,
        )
        .unwrap();
    assert_eq!(
        recovered.commitment().unwrap().as_hash384(),
        context.note_commitment()
    );
    let decoded = Tsp2Capsule::from_canonical_bytes(capsule.canonical_bytes()).unwrap();
    assert_eq!(decoded.canonical_bytes(), capsule.canonical_bytes());
}

#[test]
fn proving_capsule_witness_binds_one_exact_recipient_and_capsule_without_changing_recovery() {
    let recipient_owner = owner(0x26);
    let (recipient_key_pair, recipient_secret, recipient_record) = recipient(recipient_owner, 0x27);
    let (opening, context) = opening_and_context(recipient_owner, &recipient_record);
    let (capsule, witness) = Tsp2Capsule::seal_for_proving(
        context,
        &opening,
        recipient_owner,
        &recipient_record,
        &mut OsRng,
    )
    .unwrap();

    let recipient_record_digest = recipient_record.digest_for_owner(recipient_owner).unwrap();
    witness
        .require_capsule(context, &capsule, recipient_record_digest)
        .unwrap();
    let wrong_context =
        Tsp2CapsuleContext::new(context.creation_context(), Hash384([0x28; 48])).unwrap();
    assert!(
        witness
            .require_capsule(wrong_context, &capsule, recipient_record_digest)
            .is_err()
    );
    assert_eq!(
        capsule
            .open(
                context,
                recipient_owner,
                &recipient_record,
                &recipient_key_pair,
                &recipient_secret,
            )
            .unwrap()
            .commitment()
            .unwrap()
            .as_hash384(),
        context.note_commitment()
    );

    let (other_capsule, _) = Tsp2Capsule::seal_for_proving(
        context,
        &opening,
        recipient_owner,
        &recipient_record,
        &mut OsRng,
    )
    .unwrap();
    assert!(matches!(
        witness.require_capsule(context, &other_capsule, recipient_record_digest),
        Err(Tsp2CapsuleError::ConstructionWitnessMismatch)
    ));

    let (_, _, other_record) = recipient(recipient_owner, 0x29);
    assert!(matches!(
        witness.require_capsule(
            context,
            &capsule,
            other_record.digest_for_owner(recipient_owner).unwrap(),
        ),
        Err(Tsp2CapsuleError::ConstructionWitnessRecipientMismatch)
    ));
    assert!(matches!(
        witness.require_capsule(
            context,
            &capsule,
            recipient_record.digest_for_owner(owner(0x2A)).unwrap(),
        ),
        Err(Tsp2CapsuleError::ConstructionWitnessRecipientMismatch)
    ));
}

#[test]
fn capsule_rejects_tampering_wrong_recipient_and_wrong_owner_secret() {
    let recipient_owner = owner(0x31);
    let (recipient_key_pair, recipient_secret, recipient_record) = recipient(recipient_owner, 0x32);
    let (opening, context) = opening_and_context(recipient_owner, &recipient_record);
    let capsule = Tsp2Capsule::seal(
        context,
        &opening,
        recipient_owner,
        &recipient_record,
        &mut OsRng,
    )
    .unwrap();
    let (other_key_pair, other_secret, _) = recipient(owner(0x33), 0x34);
    let wrong_secret = Tsp2OwnerAuthorizationSecret::from_bytes([0x35; 32]).unwrap();
    let wrong_context = Tsp2CapsuleContext::new(
        Tsp2NoteCommitmentContext::for_test(hash(0x11), hash(0x36)).unwrap(),
        context.note_commitment(),
    )
    .unwrap();

    let mut tampered = *capsule.canonical_bytes();
    *tampered.last_mut().unwrap() ^= 1;
    let tampered = Tsp2Capsule::from_canonical_bytes(&tampered).unwrap();
    for result in [
        tampered.open(
            context,
            recipient_owner,
            &recipient_record,
            &recipient_key_pair,
            &recipient_secret,
        ),
        capsule.open(
            context,
            recipient_owner,
            &recipient_record,
            &other_key_pair,
            &recipient_secret,
        ),
        capsule.open(
            context,
            recipient_owner,
            &recipient_record,
            &recipient_key_pair,
            &wrong_secret,
        ),
        capsule.open(
            context,
            recipient_owner,
            &recipient_record,
            &other_key_pair,
            &other_secret,
        ),
        capsule.open(
            wrong_context,
            recipient_owner,
            &recipient_record,
            &recipient_key_pair,
            &recipient_secret,
        ),
    ] {
        assert!(matches!(result, Err(Tsp2CapsuleError::Open)));
    }
}

#[test]
fn capsule_digest_binds_every_context_and_raw_byte() {
    let recipient_owner = owner(0x41);
    let (_, _, recipient_record) = recipient(recipient_owner, 0x42);
    let (opening, context) = opening_and_context(recipient_owner, &recipient_record);
    let capsule = Tsp2Capsule::seal(
        context,
        &opening,
        recipient_owner,
        &recipient_record,
        &mut OsRng,
    )
    .unwrap();
    let digest = capsule.digest(context).unwrap();
    let changed_commitment =
        Tsp2CapsuleContext::new(context.creation_context(), hash(0x43)).unwrap();
    assert_ne!(digest, capsule.digest(changed_commitment).unwrap());

    let mut changed_bytes = *capsule.canonical_bytes();
    changed_bytes[TSP2_CAPSULE_HEADER_BYTES] ^= 1;
    let changed = Tsp2Capsule::from_canonical_bytes(&changed_bytes).unwrap();
    assert_ne!(digest, changed.digest(context).unwrap());
}

#[test]
fn shared_capsule_grammar_vector_pins_exact_public_transcript_without_claiming_crypto() {
    let vector = capsule_grammar_vector();
    let creation_context = Tsp2NoteCommitmentContext::for_test(
        Hash384(vector.chain_id),
        Hash384(vector.creation_suite_binding_digest),
    )
    .unwrap();
    let context =
        Tsp2CapsuleContext::new(creation_context, Hash384(vector.note_commitment)).unwrap();
    let capsule = Tsp2Capsule::from_canonical_bytes(&vector.capsule).unwrap();

    assert_eq!(capsule.canonical_bytes(), &vector.capsule);
    assert_eq!(
        capsule.creation_suite_binding_digest().unwrap(),
        Hash384(vector.creation_suite_binding_digest)
    );
    assert_eq!(
        capsule.digest(context).unwrap(),
        Hash384(vector.capsule_digest)
    );

    let raw = capsule.canonical_bytes();
    let kem_end = TSP2_CAPSULE_HEADER_BYTES + ML_KEM768_CIPHERTEXT_BYTES;
    let nonce_end = kem_end + ML_KEM768_AEAD_NONCE_BYTES;
    let nonce: &[u8; ML_KEM768_AEAD_NONCE_BYTES] = raw[kem_end..nonce_end]
        .try_into()
        .expect("the fixed capsule nonce has its declared width");
    let transcript_context = capsule_context(
        capsule.header().unwrap(),
        context,
        &raw[TSP2_CAPSULE_HEADER_BYTES..kem_end],
        nonce,
    );
    assert_eq!(transcript_context, vector.context);
    assert_eq!(capsule_aad(&transcript_context), vector.aad);

    // The fixture uses arbitrary KEM/AEAD bytes. Parsing and transcript checks must never be
    // mistaken for cryptographic validation or a TSP-2 proof.
    assert_eq!(raw.len(), 1_420);
}

#[test]
fn parser_rejects_noncanonical_version_suite_and_length() {
    assert!(matches!(
        Tsp2Capsule::from_canonical_bytes(&[0; TSP2_CAPSULE_BYTES - 1]),
        Err(Tsp2CapsuleError::WrongLength)
    ));
    let mut bytes = [0; TSP2_CAPSULE_BYTES];
    bytes[..2].copy_from_slice(&TSP2_CAPSULE_VERSION.to_be_bytes());
    bytes[2..4].copy_from_slice(&TSP2_CAPSULE_SUITE_ID.to_be_bytes());
    bytes[4..52].fill(1);
    bytes[..2].copy_from_slice(&2_u16.to_be_bytes());
    assert!(matches!(
        Tsp2Capsule::from_canonical_bytes(&bytes),
        Err(Tsp2CapsuleError::UnsupportedVersion(2))
    ));
    bytes[..2].copy_from_slice(&TSP2_CAPSULE_VERSION.to_be_bytes());
    bytes[2..4].copy_from_slice(&2_u16.to_be_bytes());
    assert!(matches!(
        Tsp2Capsule::from_canonical_bytes(&bytes),
        Err(Tsp2CapsuleError::UnsupportedSuiteId(2))
    ));
}

#[test]
fn descriptor_commits_the_exact_opaque_recipient_boundary() {
    let descriptor = std::str::from_utf8(TSP2_CAPSULE_DESCRIPTOR).unwrap();
    assert_eq!(TSP2_CAPSULE_BYTES, 1_420);
    assert!(descriptor.contains("owner_authorization_secret"));
    assert!(descriptor.contains("exact_kem_encapsulation"));
    assert!(descriptor.contains("sender_local_unexported_encapsulation_seed"));
    assert!(descriptor.contains("exact_owner_bound_recipient_record_digest_from_record_log"));
    assert!(descriptor.contains("requires_consuming_prover_boundary"));
    assert!(descriptor.contains("activation:rules_with_private_transfers"));
    assert_ne!(tsp2_capsule_descriptor_digest(), Hash384::ZERO);
}
