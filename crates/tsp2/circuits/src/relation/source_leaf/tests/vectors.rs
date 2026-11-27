use super::*;

pub(in crate::relation::source_leaf) fn fixture() -> (SourceSpendWitness, SourceSpendPublicInputs) {
    let owner_spend_lock = std::array::from_fn(|index| 0x21_u8.wrapping_add(index as u8));
    let ml_kem768_public_key = std::array::from_fn(|index| 0x52_u8.wrapping_add(index as u8));
    let owner_authorization_secret = [0x73; OWNER_AUTHORIZATION_SECRET_BYTES];
    let mut witness = SourceSpendWitness {
        membership: NoteMembershipWitness {
            leaf: NoteLeafWitness {
                leaf_index: 37,
                note_commitment: [0; SHA384_DIGEST_BYTES],
                capsule_digest: [0xa4; SHA384_DIGEST_BYTES],
                creation_lineage_commitment: [0; SHA384_DIGEST_BYTES],
            },
            siblings: std::array::from_fn(|level| {
                [0x83_u8.wrapping_add(level as u8); SHA384_DIGEST_BYTES]
            }),
        },
        creation_chain_id: [0x15; SHA384_DIGEST_BYTES],
        creation_suite_binding_digest: [0x26; SHA384_DIGEST_BYTES],
        note_id: [0x37; SHA384_DIGEST_BYTES],
        value_atoms: [4_000, 0, 0, 0, 0, 0, 0, 0],
        recipient_record_digest: [0; SHA384_DIGEST_BYTES],
        owner_authorization_commitment: [0; SHA384_DIGEST_BYTES],
        note_blinding: [0x48; NOTE_BLINDING_BYTES],
        owner_authorization_secret,
        owner_spend_lock,
        ml_kem768_public_key,
        creation_admission_anchor_height: 42,
        creation_admission_anchor_digest: [0x59; SHA384_DIGEST_BYTES],
        recipient_membership: RecipientMembershipWitness {
            record_index: 11,
            owner_spend_lock,
            ml_kem768_public_key,
            owner_authorization_commitment: [0; SHA384_DIGEST_BYTES],
            siblings: std::array::from_fn(|level| {
                [0x6a_u8.wrapping_add(level as u8); SHA384_DIGEST_BYTES]
            }),
        },
        note_segment_input_link_blinding: [0x6B; SEGMENT_LINK_BLINDING_BYTES],
        recipient_segment_input_link_blinding: [0xD8; SEGMENT_LINK_BLINDING_BYTES],
    };
    witness.owner_authorization_commitment =
        source_owner_authorization_commitment_reference(witness);
    witness.recipient_membership.owner_authorization_commitment =
        witness.owner_authorization_commitment;
    witness.recipient_record_digest =
        recipient_record_digest_reference(&witness.recipient_membership);
    witness.membership.leaf.creation_lineage_commitment =
        source_creation_lineage_reference(witness);
    witness.membership.leaf.note_commitment = source_note_commitment_reference(witness);

    let public = SourceSpendPublicInputs {
        transfer_statement_digest: [0x7b; SHA384_DIGEST_BYTES],
        note_tree_root: note_membership_root_reference(witness.membership),
        recipient_record_log_root: recipient_record_membership_root_reference(
            &witness.recipient_membership,
        ),
        nullifier: source_nullifier_reference(witness),
    };
    (witness, public)
}

pub(in crate::relation::source_leaf) fn core_public(
    witness: SourceSpendWitness,
    transfer_statement_digest: [u8; SHA384_DIGEST_BYTES],
    shared_opaque_k: [u8; SHA384_DIGEST_BYTES],
) -> SourceSpendCorePublicInputs {
    SourceSpendCorePublicInputs {
        transfer_statement_digest,
        shared_opaque_k,
        nullifier: source_nullifier_reference(witness),
        note_segment_input_link_commitment: initial_segment_link_reference(
            MerkleSegmentTree::Note,
            transfer_statement_digest,
            shared_opaque_k,
            witness.membership.leaf.leaf_index,
            note_leaf_hash_reference(witness.membership.leaf),
            witness.note_segment_input_link_blinding,
        ),
        recipient_segment_input_link_commitment: initial_segment_link_reference(
            MerkleSegmentTree::RecipientRecordLog,
            transfer_statement_digest,
            shared_opaque_k,
            witness.recipient_membership.record_index,
            recipient_record_leaf_reference(&witness.recipient_membership),
            witness.recipient_segment_input_link_blinding,
        ),
    }
}

/// Independent ML-KEM/XChaCha fixture whose retained leaf and paths match
/// a synthetic finalized-root value. It is not an on-chain fixture.
pub(super) fn received_fixture() -> (
    [u8; TSP2_CAPSULE_BYTES],
    mlkem768::MlKem768KeyPair,
    [u8; OWNER_AUTHORIZATION_SECRET_BYTES],
    ReceivedSourceContext,
) {
    let (mut source, _) = fixture();
    let key_pair = mlkem768::generate_key_pair([0x46; libcrux_ml_kem::KEY_GENERATION_SEED_SIZE]);
    source.ml_kem768_public_key = *key_pair.pk();
    source.recipient_membership.ml_kem768_public_key = *key_pair.pk();
    source.owner_authorization_commitment = source_owner_authorization_commitment_reference(source);
    source.recipient_membership.owner_authorization_commitment =
        source.owner_authorization_commitment;
    source.recipient_record_digest =
        recipient_record_digest_reference(&source.recipient_membership);
    source.membership.leaf.note_commitment = source_note_commitment_reference(source);

    let mut opening = Zeroizing::new([0_u8; TSP2_NOTE_OPENING_BYTES]);
    opening[..TSP2_NOTE_OPENING_NOTE_ID_OFFSET].copy_from_slice(&source.creation_chain_id);
    opening[TSP2_NOTE_OPENING_NOTE_ID_OFFSET..TSP2_NOTE_OPENING_VALUE_OFFSET]
        .copy_from_slice(&source.note_id);
    opening[TSP2_NOTE_OPENING_VALUE_OFFSET..TSP2_NOTE_OPENING_RECIPIENT_RECORD_DIGEST_OFFSET]
        .copy_from_slice(&source_value_bytes(source.value_atoms));
    opening[TSP2_NOTE_OPENING_RECIPIENT_RECORD_DIGEST_OFFSET
        ..TSP2_NOTE_OPENING_OWNER_AUTHORIZATION_OFFSET]
        .copy_from_slice(&source.recipient_record_digest);
    opening[TSP2_NOTE_OPENING_OWNER_AUTHORIZATION_OFFSET..TSP2_NOTE_OPENING_BLINDING_OFFSET]
        .copy_from_slice(&source.owner_authorization_commitment);
    opening[TSP2_NOTE_OPENING_BLINDING_OFFSET..].copy_from_slice(&source.note_blinding);

    let (ciphertext, secret) = mlkem768::encapsulate(key_pair.public_key(), [0x49; 32]);
    let kem_bytes: [u8; TSP2_CAPSULE_KEM_CIPHERTEXT_BYTES] = ciphertext.into();
    let nonce = [0x29; TSP2_CAPSULE_NONCE_BYTES];
    let transcript = capsule_context_reference(
        &source.creation_chain_id,
        &source.creation_suite_binding_digest,
        &source.membership.leaf.note_commitment,
        &kem_bytes,
        &nonce,
    );
    let key = Zeroizing::new(capsule_aead_key_reference(&secret, &transcript));
    let aad = capsule_aad_reference(&transcript);
    let sealed = XChaCha20Poly1305::new((&*key).into())
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &*opening,
                aad: &aad,
            },
        )
        .expect("the test capsule encrypts");
    let mut capsule = [0_u8; TSP2_CAPSULE_BYTES];
    capsule[..2].copy_from_slice(&TSP2_CAPSULE_VERSION.to_be_bytes());
    capsule[2..4].copy_from_slice(&TSP2_CAPSULE_SUITE_ID.to_be_bytes());
    capsule[TSP2_CAPSULE_CREATION_SUITE_OFFSET..TSP2_CAPSULE_KEM_CIPHERTEXT_OFFSET]
        .copy_from_slice(&source.creation_suite_binding_digest);
    capsule[TSP2_CAPSULE_KEM_CIPHERTEXT_OFFSET..TSP2_CAPSULE_NONCE_OFFSET]
        .copy_from_slice(&kem_bytes);
    capsule[TSP2_CAPSULE_NONCE_OFFSET..TSP2_CAPSULE_SEALED_OPENING_OFFSET].copy_from_slice(&nonce);
    capsule[TSP2_CAPSULE_SEALED_OPENING_OFFSET..].copy_from_slice(&sealed);
    source.membership.leaf.capsule_digest = domain_hash_reference(
        TSP2_CAPSULE_DIGEST_DOMAIN,
        &[
            &TSP2_CAPSULE_VERSION.to_be_bytes(),
            &TSP2_CAPSULE_SUITE_ID.to_be_bytes(),
            &source.creation_chain_id,
            &source.creation_suite_binding_digest,
            &source.membership.leaf.note_commitment,
            &capsule,
        ],
    );
    let mut anchor = AnchorWitness::zero();
    anchor.note_tree_cursor = u128::from(source.membership.leaf.leaf_index) + 1;
    anchor.recipient_record_log_cursor = u128::from(source.recipient_membership.record_index) + 1;
    let expected_private_state_root = state_extension_root_reference(
        note_membership_root_reference(source.membership),
        recipient_record_membership_root_reference(&source.recipient_membership),
        &anchor,
    );
    let context = ReceivedSourceContext {
        chain_id: source.creation_chain_id,
        expected_private_state_root,
        anchor,
        membership: source.membership,
        recipient_membership: source.recipient_membership,
        creation_admission_anchor_height: source.creation_admission_anchor_height,
        creation_admission_anchor_digest: source.creation_admission_anchor_digest,
        note_segment_input_link_blinding: source.note_segment_input_link_blinding,
        recipient_segment_input_link_blinding: source.recipient_segment_input_link_blinding,
    };
    (
        capsule,
        key_pair,
        source.owner_authorization_secret,
        context,
    )
}

#[test]
fn received_capsule_builds_only_its_owners_authenticated_source() {
    let (capsule, key_pair, secret, context) = received_fixture();
    let source = open_received_source(&capsule, &key_pair, &secret, context)
        .expect("the intended recipient can recover its source witness");
    let expected_nullifier = source_nullifier_reference(source);
    assert_ne!(expected_nullifier, [0; SHA384_DIGEST_BYTES]);
    assert_eq!(
        source.membership.leaf.note_commitment,
        context.membership.leaf.note_commitment
    );
    assert_eq!(
        source.recipient_record_digest,
        recipient_record_digest_reference(&context.recipient_membership)
    );

    let mut foreign_secret = secret;
    foreign_secret[0] ^= 1;
    assert!(open_received_source(&capsule, &key_pair, &foreign_secret, context).is_err());
    let foreign_key = mlkem768::generate_key_pair([0x83; libcrux_ml_kem::KEY_GENERATION_SEED_SIZE]);
    assert!(open_received_source(&capsule, &foreign_key, &secret, context).is_err());

    // Even an attacker who knows the opening and selects a fresh
    // nullifier does not satisfy the original recipient commitment.
    let mut foreign_source = source;
    foreign_source.owner_authorization_secret = foreign_secret;
    let foreign_nullifier = source_nullifier_reference(foreign_source);
    assert_ne!(foreign_nullifier, expected_nullifier);
    let public = SourceSpendPublicInputs {
        transfer_statement_digest: [0; SHA384_DIGEST_BYTES],
        note_tree_root: note_membership_root_reference(context.membership),
        recipient_record_log_root: recipient_record_membership_root_reference(
            &context.recipient_membership,
        ),
        nullifier: foreign_nullifier,
    };
    assert_eq!(
        validate_source_spend_witness(foreign_source, public),
        Err(SourceSpendWitnessError::OwnerAuthorizationCommitmentMismatch)
    );

    let mut changed = context;
    changed.membership.siblings[17][0] ^= 1;
    assert!(open_received_source(&capsule, &key_pair, &secret, changed).is_err());
    let mut changed = context;
    changed.membership.leaf.note_commitment[0] ^= 1;
    assert!(open_received_source(&capsule, &key_pair, &secret, changed).is_err());
    let mut changed = context;
    changed.recipient_membership.siblings[19][0] ^= 1;
    assert!(open_received_source(&capsule, &key_pair, &secret, changed).is_err());
    let mut changed = context;
    changed.recipient_membership.owner_authorization_commitment[0] ^= 1;
    assert!(open_received_source(&capsule, &key_pair, &secret, changed).is_err());
    let mut changed = context;
    changed.expected_private_state_root[0] ^= 1;
    assert!(open_received_source(&capsule, &key_pair, &secret, changed).is_err());
    let mut changed = context;
    changed.anchor.note_tree_cursor = u128::from(changed.membership.leaf.leaf_index);
    assert!(open_received_source(&capsule, &key_pair, &secret, changed).is_err());
    let mut changed_capsule = capsule;
    changed_capsule[TSP2_CAPSULE_SEALED_OPENING_OFFSET] ^= 1;
    assert!(open_received_source(&changed_capsule, &key_pair, &secret, context).is_err());
}

fn recovery_vector_hex<const N: usize>(value: &serde_json::Value) -> [u8; N] {
    fn nibble(byte: u8) -> u8 {
        match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            _ => panic!("the core recovery vector must use lowercase hexadecimal"),
        }
    }
    let encoded = value
        .as_str()
        .expect("hex field in core recovery vector")
        .as_bytes();
    assert_eq!(encoded.len(), N * 2, "fixed recovery vector field width");
    std::array::from_fn(|index| (nibble(encoded[index * 2]) << 4) | nibble(encoded[index * 2 + 1]))
}

fn recovery_vector_hashes<const N: usize>(
    value: &serde_json::Value,
) -> [[u8; SHA384_DIGEST_BYTES]; N] {
    let entries = value.as_array().expect("fixed recovery vector hash array");
    assert_eq!(entries.len(), N, "fixed recovery vector path depth");
    std::array::from_fn(|index| recovery_vector_hex(&entries[index]))
}

fn recovery_vector_recipient(record: &serde_json::Value) -> RecipientMembershipWitness {
    RecipientMembershipWitness {
        record_index: record["record_index"].as_u64().expect("record index"),
        owner_spend_lock: recovery_vector_hex(&record["owner_spend_lock"]),
        ml_kem768_public_key: recovery_vector_hex(&record["ml_kem768_public_key"]),
        owner_authorization_commitment: recovery_vector_hex(
            &record["owner_authorization_commitment"],
        ),
        siblings: recovery_vector_hashes(&record["siblings"]),
    }
}

fn read_core_recovery_vector(file: &str, format: &str) -> serde_json::Value {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../protocol/test-vectors")
        .join(file);
    let bytes = std::fs::read(&path).expect("the core recovery test vector must exist");
    let vector: serde_json::Value = serde_json::from_slice(&bytes).expect("valid JSON vector");
    assert_eq!(vector["format"].as_str(), Some(format));
    vector
}

/// Load the core's two synthetic sources and open their retained capsules.
pub(in crate::relation::source_leaf) fn recovery_vector_sources() -> (
    [SourceSpendWitness; 2],
    AnchorWitness,
    [u8; SHA384_DIGEST_BYTES],
    [u8; SHA384_DIGEST_BYTES],
) {
    let vector = read_core_recovery_vector(
        "tsp2-core-recovery.json",
        "tenrai-tsp2-core-recovery-test-vector-1",
    );
    parse_core_recovery_vector(&vector)
}

fn parse_core_recovery_vector(
    vector: &serde_json::Value,
) -> (
    [SourceSpendWitness; 2],
    AnchorWitness,
    [u8; SHA384_DIGEST_BYTES],
    [u8; SHA384_DIGEST_BYTES],
) {
    let key_seed: [u8; libcrux_ml_kem::KEY_GENERATION_SEED_SIZE] =
        recovery_vector_hex(&vector["test_key_generation_seed"]);
    let owner_secret: [u8; OWNER_AUTHORIZATION_SECRET_BYTES] =
        recovery_vector_hex(&vector["test_owner_authorization_secret"]);
    // These values are public test constants, never wallet keys.
    assert_eq!(key_seed, [0x46; libcrux_ml_kem::KEY_GENERATION_SEED_SIZE]);
    assert_eq!(owner_secret, [0x72; OWNER_AUTHORIZATION_SECRET_BYTES]);
    let key_pair = mlkem768::generate_key_pair(key_seed);
    let recipient_membership = recovery_vector_recipient(&vector["recipient_membership"]);
    assert_eq!(key_pair.pk(), &recipient_membership.ml_kem768_public_key);

    let data = &vector["anchor"];
    let mut anchor = AnchorWitness::zero();
    anchor.note_tree_cursor = data["note_tree_cursor"]
        .as_str()
        .expect("note cursor")
        .parse()
        .expect("u128 note cursor");
    anchor.note_tree_frontier = recovery_vector_hashes(&data["note_tree_frontier"]);
    anchor.recovery_log_state_commitment =
        recovery_vector_hex(&data["recovery_log_state_commitment"]);
    anchor.recipient_registry_index_root =
        recovery_vector_hex(&data["recipient_registry_index_root"]);
    anchor.recipient_record_log_cursor = data["recipient_record_log_cursor"]
        .as_str()
        .expect("record cursor")
        .parse()
        .expect("u128 record cursor");
    anchor.recipient_record_log_frontier =
        recovery_vector_hashes(&data["recipient_record_log_frontier"]);
    anchor.permanent_nullifier_root = recovery_vector_hex(&data["permanent_nullifier_root"]);
    anchor.inbox_root = recovery_vector_hex(&data["inbox_root"]);
    anchor.compute_root = recovery_vector_hex(&data["compute_root"]);
    anchor.source_recipients = [recipient_membership; 2];

    let chain_id = recovery_vector_hex(&vector["chain_id"]);
    let expected_private_state_root = recovery_vector_hex(&vector["expected_private_state_root"]);
    let sources = vector["sources"].as_array().expect("source vector");
    assert_eq!(sources.len(), 2, "the core vector has two sources");
    let mut recovered_sources = Vec::with_capacity(sources.len());
    let mut previous_nullifier = None;
    for (index, source) in sources.iter().enumerate() {
        let membership = NoteMembershipWitness {
            leaf: NoteLeafWitness {
                leaf_index: source["leaf_index"].as_u64().expect("note leaf index"),
                note_commitment: recovery_vector_hex(&source["note_commitment"]),
                capsule_digest: recovery_vector_hex(&source["capsule_digest"]),
                creation_lineage_commitment: recovery_vector_hex(
                    &source["creation_lineage_commitment"],
                ),
            },
            siblings: recovery_vector_hashes(&source["note_siblings"]),
        };
        let context = ReceivedSourceContext {
            chain_id,
            expected_private_state_root,
            anchor,
            membership,
            recipient_membership,
            creation_admission_anchor_height: source["creation_admission_anchor_height"]
                .as_u64()
                .expect("creation admission height"),
            creation_admission_anchor_digest: recovery_vector_hex(
                &source["creation_admission_anchor_digest"],
            ),
            note_segment_input_link_blinding: [0x11 + index as u8; 32],
            recipient_segment_input_link_blinding: [0x31 + index as u8; 32],
        };
        let capsule: [u8; TSP2_CAPSULE_BYTES] = recovery_vector_hex(&source["capsule"]);
        let recovered = open_received_source(&capsule, &key_pair, &owner_secret, context)
            .expect("the original core source must recover in the lab");
        let expected_nullifier: [u8; SHA384_DIGEST_BYTES] =
            recovery_vector_hex(&source["expected_nullifier"]);
        assert_eq!(source_nullifier_reference(recovered), expected_nullifier);
        if let Some(previous) = previous_nullifier {
            assert!(
                previous < expected_nullifier,
                "core sources have ordered nullifiers"
            );
        }
        previous_nullifier = Some(expected_nullifier);

        let mut bad_note_path = context;
        bad_note_path.membership.siblings[0][0] ^= 1;
        assert!(open_received_source(&capsule, &key_pair, &owner_secret, bad_note_path).is_err());
        let mut bad_record_path = context;
        bad_record_path.recipient_membership.siblings[0][0] ^= 1;
        assert!(open_received_source(&capsule, &key_pair, &owner_secret, bad_record_path).is_err());
        let mut foreign_secret = owner_secret;
        foreign_secret[0] ^= 1;
        assert!(open_received_source(&capsule, &key_pair, &foreign_secret, context).is_err());
        recovered_sources.push(recovered);
    }
    let recovered_sources = recovered_sources
        .try_into()
        .ok()
        .expect("the core vector has exactly two recovered sources");
    (
        recovered_sources,
        anchor,
        chain_id,
        expected_private_state_root,
    )
}

/// Load the two Core-created source notes and a distinct recipient B. Both recipient paths must
/// resolve under the same synthetic TSP-2 anchor.
pub(in crate::relation::source_leaf) fn two_recipient_vector_sources() -> (
    [SourceSpendWitness; 2],
    AnchorWitness,
    [u8; SHA384_DIGEST_BYTES],
    [u8; SHA384_DIGEST_BYTES],
    RecipientMembershipWitness,
) {
    let vector = read_core_recovery_vector(
        "tsp2-core-two-recipient-recovery.json",
        "tenrai-tsp2-core-two-recipient-recovery-test-vector-1",
    );
    let (sources, anchor, chain_id, expected_private_state_root) =
        parse_core_recovery_vector(&vector);
    let receiver = recovery_vector_recipient(&vector["receiver_membership"]);
    assert_ne!(receiver.owner_spend_lock, sources[0].owner_spend_lock);
    assert_ne!(
        receiver.ml_kem768_public_key,
        sources[0].ml_kem768_public_key
    );
    assert!(u128::from(receiver.record_index) < anchor.recipient_record_log_cursor);
    let sender_root = recipient_record_membership_root_reference(&sources[0].recipient_membership);
    assert_eq!(
        recipient_record_membership_root_reference(&receiver),
        sender_root
    );
    assert_eq!(
        state_extension_root_reference(
            note_membership_root_reference(sources[0].membership),
            sender_root,
            &anchor,
        ),
        expected_private_state_root
    );
    let mut damaged = receiver;
    damaged.siblings[0][0] ^= 1;
    assert_ne!(
        recipient_record_membership_root_reference(&damaged),
        sender_root
    );
    (
        sources,
        anchor,
        chain_id,
        expected_private_state_root,
        receiver,
    )
}

#[test]
fn core_recovery_vector_opens_each_original_source_and_nullifier() {
    let _ = recovery_vector_sources();
}

#[test]
fn core_two_recipient_vector_has_distinct_paths_under_one_anchor() {
    let (_, _, _, _, receiver) = two_recipient_vector_sources();
    // Public test-only secrets. They are not loaded by the sender fixture and must never be used as
    // wallet material.
    let key_seed = [0x83; libcrux_ml_kem::KEY_GENERATION_SEED_SIZE];
    let owner_secret = [0x92; OWNER_AUTHORIZATION_SECRET_BYTES];
    assert_eq!(
        mlkem768::generate_key_pair(key_seed).pk(),
        &receiver.ml_kem768_public_key
    );
    let owner_commitment = domain_hash_reference(
        TSP2_OWNER_AUTHORIZATION_COMMITMENT_DOMAIN,
        &[
            &TSP2_OWNER_AUTHORIZATION_COMMITMENT_VERSION.to_be_bytes(),
            &owner_secret,
            &receiver.owner_spend_lock,
            &receiver.ml_kem768_public_key,
        ],
    );
    assert_eq!(owner_commitment, receiver.owner_authorization_commitment);
}
