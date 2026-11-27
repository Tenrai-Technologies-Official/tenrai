use super::*;
use rand_core::OsRng;

fn generated_key(seed: u8) -> [u8; ML_KEM768_PUBLIC_KEY_BYTES] {
    *mlkem768::generate_key_pair([seed; ML_KEM768_KEYGEN_SEED_BYTES]).pk()
}

#[test]
fn accepts_a_generated_canonical_key() {
    let bytes = generated_key(7);
    let key = MlKem768PublicKey::try_from_bytes(bytes).unwrap();

    assert_eq!(key.as_bytes(), &bytes);
    assert_eq!(key.to_bytes(), bytes);
}

#[test]
fn rejects_a_noncanonical_coefficient_encoding() {
    let mut bytes = generated_key(9);
    bytes[..2].copy_from_slice(&[0xff, 0x0f]);

    assert_eq!(
        MlKem768PublicKey::try_from_bytes(bytes),
        Err(MlKem768PublicKeyError::InvalidEncoding)
    );
}

#[test]
fn opaque_key_pair_round_trips_an_encapsulated_secret() {
    let recipient = MlKem768KeyPair::from_test_keygen_seed([7; ML_KEM768_KEYGEN_SEED_BYTES]);
    let (ciphertext, sender_secret) = recipient
        .public_key()
        .encapsulate_from_test_seed([9; ML_KEM768_SHARED_SECRET_BYTES]);
    let recipient_secret = recipient.decapsulate(&ciphertext);

    assert_eq!(&sender_secret.0, &recipient_secret.0);
    assert_eq!(ciphertext.as_bytes().len(), ML_KEM768_CIPHERTEXT_BYTES);
}

#[test]
fn tampered_or_wrong_recipient_ciphertexts_do_not_match() {
    let recipient = MlKem768KeyPair::from_test_keygen_seed([11; ML_KEM768_KEYGEN_SEED_BYTES]);
    let other_recipient = MlKem768KeyPair::from_test_keygen_seed([12; ML_KEM768_KEYGEN_SEED_BYTES]);
    let (ciphertext, sender_secret) = recipient
        .public_key()
        .encapsulate_from_test_seed([13; ML_KEM768_SHARED_SECRET_BYTES]);

    let mut tampered = ciphertext.to_bytes();
    tampered[17] ^= 0x80;
    let tampered_secret = recipient.decapsulate(&MlKem768Ciphertext::from_bytes(tampered));
    let wrong_recipient_secret = other_recipient.decapsulate(&ciphertext);

    assert_ne!(&sender_secret.0, &tampered_secret.0);
    assert_ne!(&sender_secret.0, &wrong_recipient_secret.0);
}

#[test]
fn ciphertext_parser_requires_the_exact_fips_width() {
    assert_eq!(
        MlKem768Ciphertext::try_from_slice(&[0; ML_KEM768_CIPHERTEXT_BYTES - 1]),
        Err(MlKem768CiphertextError::InvalidLength)
    );
}

#[test]
fn explicit_csprng_generation_round_trips() {
    let mut rng = OsRng;
    let recipient = MlKem768KeyPair::generate(&mut rng);
    let (ciphertext, sender_secret) = recipient.public_key().encapsulate(&mut rng);

    let recipient_secret = recipient.decapsulate(&ciphertext);
    assert_eq!(&sender_secret.0, &recipient_secret.0);
}

#[test]
fn transcript_witness_is_bound_to_one_exact_public_sealed_payload() {
    let recipient = MlKem768KeyPair::from_test_keygen_seed([19; ML_KEM768_KEYGEN_SEED_BYTES]);
    let mut rng = OsRng;
    let (sealed, witness) = recipient
        .public_key()
        .seal_bound_payload_with_transcript_and_witness(
            &mut rng,
            b"TRAI_TEST_MLKEM768_BOUND_AEAD_V1",
            b"private proof construction payload",
            |_, _| {
                (
                    [0x31; ML_KEM768_AEAD_BINDING_BYTES],
                    [0x32; ML_KEM768_AEAD_BINDING_BYTES],
                )
            },
        )
        .unwrap();

    assert!(witness.matches_sealed_payload(&sealed));
    let mut changed_ciphertext = sealed.ciphertext().to_vec();
    *changed_ciphertext.last_mut().unwrap() ^= 1;
    let changed = MlKem768SealedPayload::from_parts(
        sealed.kem_ciphertext().clone(),
        *sealed.nonce(),
        changed_ciphertext,
    )
    .unwrap();
    assert!(!witness.matches_sealed_payload(&changed));
}

#[test]
fn bound_payload_round_trips_without_exporting_a_shared_secret() {
    let recipient = MlKem768KeyPair::from_test_keygen_seed([21; ML_KEM768_KEYGEN_SEED_BYTES]);
    let kdf_domain = b"TRAI_TEST_MLKEM768_BOUND_AEAD_V1";
    let context = [0x41; ML_KEM768_AEAD_BINDING_BYTES];
    let aad = [0x42; ML_KEM768_AEAD_BINDING_BYTES];
    let sealed = recipient
        .public_key()
        .seal_from_test_randomness(
            kdf_domain,
            &context,
            &aad,
            b"private TSP-2 capsule payload",
            [0x43; ML_KEM768_SHARED_SECRET_BYTES],
            [0x44; ML_KEM768_AEAD_NONCE_BYTES],
        )
        .unwrap();

    assert_eq!(
        sealed.ciphertext().len(),
        b"private TSP-2 capsule payload".len() + 16
    );
    assert_eq!(sealed.nonce(), &[0x44; ML_KEM768_AEAD_NONCE_BYTES]);
    assert_eq!(
        &*recipient
            .open_bound_payload(kdf_domain, &context, &aad, &sealed)
            .unwrap(),
        b"private TSP-2 capsule payload"
    );
}

#[test]
fn bound_payload_rejects_tampering_wrong_key_context_and_aad_identically() {
    let recipient = MlKem768KeyPair::from_test_keygen_seed([31; ML_KEM768_KEYGEN_SEED_BYTES]);
    let other = MlKem768KeyPair::from_test_keygen_seed([32; ML_KEM768_KEYGEN_SEED_BYTES]);
    let kdf_domain = b"TRAI_TEST_MLKEM768_BOUND_AEAD_V1";
    let context = [0x51; ML_KEM768_AEAD_BINDING_BYTES];
    let aad = [0x52; ML_KEM768_AEAD_BINDING_BYTES];
    let sealed = recipient
        .public_key()
        .seal_from_test_randomness(
            kdf_domain,
            &context,
            &aad,
            b"authenticated payload",
            [0x53; ML_KEM768_SHARED_SECRET_BYTES],
            [0x54; ML_KEM768_AEAD_NONCE_BYTES],
        )
        .unwrap();

    let mut tampered_bytes = sealed.ciphertext().to_vec();
    *tampered_bytes.last_mut().unwrap() ^= 1;
    let tampered = MlKem768SealedPayload::from_parts(
        sealed.kem_ciphertext().clone(),
        *sealed.nonce(),
        tampered_bytes,
    )
    .unwrap();

    for result in [
        recipient.open_bound_payload(kdf_domain, &context, &aad, &tampered),
        other.open_bound_payload(kdf_domain, &context, &aad, &sealed),
        recipient.open_bound_payload(
            kdf_domain,
            &[0x55; ML_KEM768_AEAD_BINDING_BYTES],
            &aad,
            &sealed,
        ),
        recipient.open_bound_payload(
            kdf_domain,
            &context,
            &[0x56; ML_KEM768_AEAD_BINDING_BYTES],
            &sealed,
        ),
    ] {
        assert_eq!(result.unwrap_err(), MlKem768SealedPayloadError::Open);
    }
}

#[test]
fn bound_payload_rejects_oversized_public_framing_before_decryption() {
    let recipient = MlKem768KeyPair::from_test_keygen_seed([41; ML_KEM768_KEYGEN_SEED_BYTES]);
    let payload = MlKem768SealedPayload::from_parts(
        MlKem768Ciphertext::from_bytes([0; ML_KEM768_CIPHERTEXT_BYTES]),
        [0; ML_KEM768_AEAD_NONCE_BYTES],
        vec![0; ML_KEM768_AEAD_MAX_PLAINTEXT_BYTES + ML_KEM768_AEAD_TAG_BYTES + 1],
    );
    assert_eq!(payload, Err(MlKem768SealedPayloadError::PayloadTooLarge));

    let mut rng = OsRng;
    assert_eq!(
        recipient.public_key().seal_bound_payload(
            &mut rng,
            b"TRAI_TEST_MLKEM768_BOUND_AEAD_V1",
            &[1; ML_KEM768_AEAD_BINDING_BYTES],
            &[2; ML_KEM768_AEAD_BINDING_BYTES],
            &vec![3; ML_KEM768_AEAD_MAX_PLAINTEXT_BYTES + 1],
        ),
        Err(MlKem768SealedPayloadError::PayloadTooLarge)
    );
}

#[test]
fn bound_payload_requires_a_bounded_nonempty_kdf_domain() {
    let recipient = MlKem768KeyPair::from_test_keygen_seed([51; ML_KEM768_KEYGEN_SEED_BYTES]);
    let context = [0x61; ML_KEM768_AEAD_BINDING_BYTES];
    let aad = [0x62; ML_KEM768_AEAD_BINDING_BYTES];
    let sealed = recipient
        .public_key()
        .seal_from_test_randomness(
            b"TRAI_TEST_MLKEM768_BOUND_AEAD_V1",
            &context,
            &aad,
            b"payload",
            [0x63; ML_KEM768_SHARED_SECRET_BYTES],
            [0x64; ML_KEM768_AEAD_NONCE_BYTES],
        )
        .unwrap();

    for domain in [
        b"".as_slice(),
        &[0; MAX_ML_KEM768_AEAD_KDF_DOMAIN_BYTES + 1][..],
    ] {
        assert_eq!(
            recipient.open_bound_payload(domain, &context, &aad, &sealed),
            Err(MlKem768SealedPayloadError::InvalidKdfDomain)
        );
    }
}
