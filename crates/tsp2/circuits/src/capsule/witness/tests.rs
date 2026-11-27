use super::*;

const CAPSULE_GRAMMAR_VECTOR: &str =
    include_str!("../../../../../../protocol/test-vectors/tsp2-capsule-grammar-v1.fixture");

/// Parsed only by this isolated the test. This shared fixture contains synthetic public capsule
/// bytes, never a valid KEM/AEAD construction or a proof witness.
struct CapsuleGrammarVector {
    chain_id: [u8; SHA384_DIGEST_BYTES],
    note_commitment: [u8; SHA384_DIGEST_BYTES],
    creation_suite_binding_digest: [u8; SHA384_DIGEST_BYTES],
    capsule: [u8; TSP2_CAPSULE_BYTES],
    context: [u8; SHA384_DIGEST_BYTES],
    aad: [u8; SHA384_DIGEST_BYTES],
    capsule_digest: [u8; SHA384_DIGEST_BYTES],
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
        (hex_nibble(pair[0]) << 4) | hex_nibble(pair[1])
    })
}

fn hex_nibble(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        _ => panic!("capsule grammar vector is not lowercase hexadecimal"),
    }
}

fn fixture() -> Tsp2CapsuleCryptoWitness {
    let recipient_membership = RecipientMembershipWitness {
        record_index: 17,
        owner_spend_lock: [0x11; OWNER_SPEND_LOCK_BYTES],
        ml_kem768_public_key: [0x12; ML_KEM768_PUBLIC_KEY_BYTES],
        owner_authorization_commitment: [0x13; SHA384_DIGEST_BYTES],
        siblings: [[0x14; SHA384_DIGEST_BYTES]; 64],
    };
    let recipient_record_digest = recipient_record_digest_reference(&recipient_membership);
    let chain_id = [0x21; SHA384_DIGEST_BYTES];
    let creation_suite_binding_digest = [0x22; SHA384_DIGEST_BYTES];
    let mut note_opening = [0_u8; TSP2_NOTE_OPENING_BYTES];
    note_opening[TSP2_NOTE_OPENING_CHAIN_ID_OFFSET
        ..TSP2_NOTE_OPENING_CHAIN_ID_OFFSET + TSP2_NOTE_OPENING_CHAIN_ID_BYTES]
        .copy_from_slice(&chain_id);
    note_opening[TSP2_NOTE_OPENING_NOTE_ID_OFFSET
        ..TSP2_NOTE_OPENING_NOTE_ID_OFFSET + TSP2_NOTE_OPENING_NOTE_ID_BYTES]
        .copy_from_slice(&[0x23; SHA384_DIGEST_BYTES]);
    note_opening[TSP2_NOTE_OPENING_VALUE_OFFSET
        ..TSP2_NOTE_OPENING_VALUE_OFFSET + TSP2_NOTE_OPENING_VALUE_BYTES]
        .copy_from_slice(&9_876_543_210_u128.to_be_bytes());
    note_opening[TSP2_NOTE_OPENING_RECIPIENT_RECORD_DIGEST_OFFSET
        ..TSP2_NOTE_OPENING_RECIPIENT_RECORD_DIGEST_OFFSET
            + TSP2_NOTE_OPENING_RECIPIENT_RECORD_DIGEST_BYTES]
        .copy_from_slice(&recipient_record_digest);
    note_opening[TSP2_NOTE_OPENING_OWNER_AUTHORIZATION_OFFSET
        ..TSP2_NOTE_OPENING_OWNER_AUTHORIZATION_OFFSET
            + TSP2_NOTE_OPENING_OWNER_AUTHORIZATION_BYTES]
        .copy_from_slice(&recipient_membership.owner_authorization_commitment);
    note_opening[TSP2_NOTE_OPENING_BLINDING_OFFSET
        ..TSP2_NOTE_OPENING_BLINDING_OFFSET + TSP2_NOTE_OPENING_BLINDING_BYTES]
        .copy_from_slice(&[0x24; TSP2_NOTE_OPENING_BLINDING_BYTES]);
    let opening = NoteOpeningParts::parse(&note_opening).unwrap();
    let note_commitment =
        note_commitment_reference(&chain_id, &creation_suite_binding_digest, &opening);

    let mut capsule = [0_u8; TSP2_CAPSULE_BYTES];
    capsule[TSP2_CAPSULE_VERSION_OFFSET..TSP2_CAPSULE_VERSION_OFFSET + TSP2_CAPSULE_VERSION_BYTES]
        .copy_from_slice(&TSP2_CAPSULE_VERSION.to_be_bytes());
    capsule[TSP2_CAPSULE_SUITE_OFFSET..TSP2_CAPSULE_SUITE_OFFSET + TSP2_CAPSULE_SUITE_BYTES]
        .copy_from_slice(&TSP2_CAPSULE_SUITE_ID.to_be_bytes());
    capsule[TSP2_CAPSULE_CREATION_SUITE_OFFSET
        ..TSP2_CAPSULE_CREATION_SUITE_OFFSET + TSP2_CAPSULE_CREATION_SUITE_BYTES]
        .copy_from_slice(&creation_suite_binding_digest);
    capsule[TSP2_CAPSULE_KEM_CIPHERTEXT_OFFSET
        ..TSP2_CAPSULE_KEM_CIPHERTEXT_OFFSET + TSP2_CAPSULE_KEM_CIPHERTEXT_BYTES]
        .copy_from_slice(&[0x25; TSP2_CAPSULE_KEM_CIPHERTEXT_BYTES]);
    capsule[TSP2_CAPSULE_NONCE_OFFSET..TSP2_CAPSULE_NONCE_OFFSET + TSP2_CAPSULE_NONCE_BYTES]
        .copy_from_slice(&[0x26; TSP2_CAPSULE_NONCE_BYTES]);
    capsule[TSP2_CAPSULE_SEALED_OPENING_OFFSET..]
        .copy_from_slice(&[0x27; TSP2_CAPSULE_SEALED_OPENING_BYTES]);
    let capsule_digest = capsule_digest_reference(&chain_id, &note_commitment, &capsule);
    Tsp2CapsuleCryptoWitness::new(
        Tsp2CapsuleCryptoPublicInputs::new(chain_id, note_commitment, capsule_digest, capsule),
        Tsp2CapsuleCryptoPrivateWitness::new(
            recipient_membership,
            note_opening,
            [0x28; TSP2_ML_KEM768_ENCAPSULATION_SEED_BYTES],
        ),
    )
}

fn refresh_capsule_digest(witness: &mut Tsp2CapsuleCryptoWitness) {
    witness.public.capsule_digest = capsule_digest_reference(
        &witness.public.chain_id,
        &witness.public.note_commitment,
        &witness.public.capsule,
    );
}

#[test]
fn layouts_are_contiguous_and_match_the_exact_widths() {
    let mut end = 0;
    for field in TSP2_CAPSULE_LAYOUT {
        assert_eq!(field.offset, end, "capsule field {} has a gap", field.name);
        end += field.bytes;
    }
    assert_eq!(end, TSP2_CAPSULE_BYTES);
    assert_eq!(TSP2_CAPSULE_BYTES, 1_420);
    assert_eq!(
        TSP2_CAPSULE_AEAD_TAG_OFFSET + TSP2_CAPSULE_AEAD_TAG_BYTES,
        end
    );

    let mut opening_end = 0;
    for field in TSP2_NOTE_OPENING_LAYOUT {
        assert_eq!(
            field.offset, opening_end,
            "opening field {} has a gap",
            field.name
        );
        opening_end += field.bytes;
    }
    assert_eq!(opening_end, TSP2_NOTE_OPENING_BYTES);
    assert_eq!(TSP2_NOTE_OPENING_BYTES, 240);
}

#[test]
fn preflight_binds_the_production_byte_grammar_without_claiming_crypto() {
    let witness = fixture();
    let transcript = witness.preflight().unwrap();
    assert_eq!(
        transcript.kem_ciphertext,
        [0x25; TSP2_CAPSULE_KEM_CIPHERTEXT_BYTES]
    );
    assert_eq!(transcript.nonce, [0x26; TSP2_CAPSULE_NONCE_BYTES]);
    assert_eq!(
        transcript.sealed_opening,
        [0x27; TSP2_CAPSULE_SEALED_OPENING_BYTES]
    );
    assert_eq!(
        transcript.context,
        capsule_context_reference(
            &witness.public.chain_id,
            &transcript.creation_suite_binding_digest,
            &witness.public.note_commitment,
            &transcript.kem_ciphertext,
            &transcript.nonce,
        )
    );
    assert_eq!(transcript.aad, capsule_aad_reference(&transcript.context));
    assert_eq!(
        witness.private.encapsulation_seed_for_air_input(),
        &[0x28; TSP2_ML_KEM768_ENCAPSULATION_SEED_BYTES],
        "the encapsulation seed is a distinct future AIR input, never the shared secret"
    );
    assert_ne!(
        capsule_aead_key_reference(
            &[0x41; TSP2_ML_KEM768_SHARED_SECRET_BYTES],
            &transcript.context,
        ),
        capsule_aead_key_reference(
            &[0x42; TSP2_ML_KEM768_SHARED_SECRET_BYTES],
            &transcript.context,
        )
    );
}

#[test]
fn shared_capsule_grammar_vector_matches_core_public_derivations_without_claiming_crypto() {
    let vector = capsule_grammar_vector();
    let capsule = CapsuleParts::parse(&vector.capsule).unwrap();
    assert_eq!(
        capsule.creation_suite_binding_digest,
        vector.creation_suite_binding_digest
    );
    let context = capsule_context_reference(
        &vector.chain_id,
        &capsule.creation_suite_binding_digest,
        &vector.note_commitment,
        &capsule.kem_ciphertext,
        &capsule.nonce,
    );
    assert_eq!(context, vector.context);
    assert_eq!(capsule_aad_reference(&context), vector.aad);
    assert_eq!(
        capsule_digest_reference(&vector.chain_id, &vector.note_commitment, &vector.capsule),
        vector.capsule_digest
    );
    assert_eq!(vector.capsule.len(), 1_420);

    // The synthetic KEM and AEAD fields exercise capsule parsing.
    // Cryptographic checks have their own fixtures.
}

#[test]
fn public_kem_nonce_and_sealed_bytes_cannot_be_substituted_without_changing_bound_values() {
    let original = fixture();
    let original_transcript = original.preflight().unwrap();

    let mut changed_kem = fixture();
    changed_kem.public.capsule[TSP2_CAPSULE_KEM_CIPHERTEXT_OFFSET] ^= 1;
    assert_eq!(
        changed_kem.preflight(),
        Err(Tsp2CapsuleCryptoError::CapsuleDigestMismatch)
    );
    refresh_capsule_digest(&mut changed_kem);
    let changed_kem_transcript = changed_kem.preflight().unwrap();
    assert_ne!(original_transcript.context, changed_kem_transcript.context);
    assert_ne!(original_transcript.aad, changed_kem_transcript.aad);

    let mut changed_nonce = fixture();
    changed_nonce.public.capsule[TSP2_CAPSULE_NONCE_OFFSET] ^= 1;
    refresh_capsule_digest(&mut changed_nonce);
    assert_ne!(
        original_transcript.context,
        changed_nonce.preflight().unwrap().context
    );

    let mut changed_tag = fixture();
    changed_tag.public.capsule[TSP2_CAPSULE_AEAD_TAG_OFFSET] ^= 1;
    assert_eq!(
        changed_tag.preflight(),
        Err(Tsp2CapsuleCryptoError::CapsuleDigestMismatch)
    );
    refresh_capsule_digest(&mut changed_tag);
    let changed_tag_transcript = changed_tag.preflight().unwrap();
    assert_eq!(original_transcript.context, changed_tag_transcript.context);
    assert_eq!(original_transcript.aad, changed_tag_transcript.aad);
    assert_ne!(
        original_transcript.sealed_opening, changed_tag_transcript.sealed_opening,
        "the future XChaCha constraint, not this preflight, must reject this forgery"
    );
}

#[test]
fn recipient_record_and_opening_joins_reject_substitution_before_crypto() {
    let mut changed_public_key = fixture();
    changed_public_key
        .private
        .recipient_membership
        .ml_kem768_public_key[0] ^= 1;
    assert_eq!(
        changed_public_key.preflight(),
        Err(Tsp2CapsuleCryptoError::RecipientRecordDigestMismatch)
    );

    let mut changed_owner_commitment = fixture();
    changed_owner_commitment
        .private
        .recipient_membership
        .owner_authorization_commitment[0] ^= 1;
    assert_eq!(
        changed_owner_commitment.preflight(),
        Err(Tsp2CapsuleCryptoError::RecipientRecordDigestMismatch)
    );

    let mut changed_opening_chain = fixture();
    changed_opening_chain.private.note_opening[TSP2_NOTE_OPENING_CHAIN_ID_OFFSET] ^= 1;
    assert_eq!(
        changed_opening_chain.preflight(),
        Err(Tsp2CapsuleCryptoError::OpeningChainIdMismatch)
    );
}

#[test]
fn invalid_fixed_header_and_secret_debug_output_are_fail_closed() {
    let mut wrong_version = fixture();
    wrong_version.public.capsule[TSP2_CAPSULE_VERSION_OFFSET..2]
        .copy_from_slice(&2_u16.to_be_bytes());
    assert_eq!(
        wrong_version.preflight(),
        Err(Tsp2CapsuleCryptoError::UnsupportedCapsuleVersion(2))
    );

    let witness = fixture();
    let debug = format!("{witness:?}");
    assert!(debug.contains("[SECRET]"));
    assert!(!debug.contains("40, 40, 40"));
}
