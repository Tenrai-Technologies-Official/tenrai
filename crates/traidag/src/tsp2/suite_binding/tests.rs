use super::*;

fn hash(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

fn suite(marker: u8) -> Tsp2SuiteDescriptor {
    Tsp2SuiteDescriptor::new(
        1,
        4,
        0x0101,
        0x0102,
        0x0103,
        hash(marker),
        hash(marker.wrapping_add(1)),
        hash(marker.wrapping_add(2)),
        hash(marker.wrapping_add(3)),
        hash(marker.wrapping_add(4)),
        hash(marker.wrapping_add(5)),
    )
    .unwrap()
}

#[test]
fn canonical_binding_round_trips_and_commits_the_exact_layouts() {
    let suite = suite(0x11);
    let binding = Tsp2SuiteBinding::new(suite).unwrap();
    let bytes = binding.canonical_bytes();

    assert_eq!(bytes.len(), TSP2_SUITE_BINDING_BYTES);
    assert_eq!(&bytes[..2], &TSP2_SUITE_BINDING_VERSION.to_be_bytes());
    assert_eq!(&bytes[2..50], suite.digest().as_bytes());
    assert_eq!(binding.version(), TSP2_SUITE_BINDING_VERSION);
    assert_eq!(binding.suite_descriptor_digest(), suite.digest());
    assert_eq!(
        binding.state_extension_descriptor_digest(),
        tsp2_state_extension_descriptor_digest()
    );
    assert_eq!(
        binding.private_note_log_descriptor_digest(),
        tsp2_private_note_log_descriptor_digest()
    );
    assert_eq!(
        binding.nullifier_set_descriptor_digest(),
        tsp2_nullifier_set_descriptor_digest()
    );
    assert_eq!(
        binding.public_transfer_statement_descriptor_digest(),
        tsp2_public_transfer_statement_descriptor_digest()
    );
    assert_eq!(
        binding.transfer_relation_descriptor_digest(),
        tsp2_transfer_relation_descriptor_digest()
    );
    assert_eq!(
        &bytes[50..98],
        tsp2_state_extension_descriptor_digest().as_bytes()
    );
    assert_eq!(
        &bytes[98..146],
        tsp2_private_note_log_descriptor_digest().as_bytes()
    );
    assert_eq!(
        &bytes[146..194],
        tsp2_nullifier_set_descriptor_digest().as_bytes()
    );
    assert_eq!(
        &bytes[194..242],
        tsp2_public_transfer_statement_descriptor_digest().as_bytes()
    );
    assert_eq!(
        &bytes[242..290],
        tsp2_transfer_relation_descriptor_digest().as_bytes()
    );
    assert_eq!(Tsp2SuiteBinding::from_canonical_bytes(&bytes), Ok(binding));
    assert_eq!(binding.verify_suite_descriptor(suite), Ok(()));
}

#[test]
fn supplied_layout_digests_are_exact_and_the_suite_digest_is_rechecked() {
    let suite = suite(0x11);
    let binding = Tsp2SuiteBinding::new(suite).unwrap();

    let fields = [
        (
            50..98,
            Tsp2SuiteBindingError::StateExtensionDescriptorMismatch,
        ),
        (
            98..146,
            Tsp2SuiteBindingError::PrivateNoteLogDescriptorMismatch,
        ),
        (
            146..194,
            Tsp2SuiteBindingError::NullifierSetDescriptorMismatch,
        ),
        (
            194..242,
            Tsp2SuiteBindingError::PublicTransferStatementDescriptorMismatch,
        ),
        (
            242..290,
            Tsp2SuiteBindingError::TransferRelationDescriptorMismatch,
        ),
    ];
    for (range, expected) in fields {
        let mut bytes = binding.canonical_bytes();
        bytes[range].fill(0);
        assert_eq!(
            Tsp2SuiteBinding::from_canonical_bytes(&bytes),
            Err(expected)
        );
    }

    let mut other_suite_digest = binding.canonical_bytes();
    other_suite_digest[2..50].fill(0x66);
    let decoded = Tsp2SuiteBinding::from_canonical_bytes(&other_suite_digest).unwrap();
    assert_eq!(
        decoded.verify_suite_descriptor(suite),
        Err(Tsp2SuiteBindingError::SuiteDescriptorDigestMismatch)
    );
}

#[test]
fn relation_suite_context_rejects_a_descriptor_from_another_binding() {
    let binding = Tsp2SuiteBinding::new(suite(0x11)).unwrap();

    assert_eq!(
        binding.bind_descriptor(suite(0x21)),
        Err(Tsp2SuiteBindingError::SuiteDescriptorDigestMismatch)
    );

    let context = binding.bind_descriptor(suite(0x11)).unwrap();
    assert_eq!(context.binding(), binding);
}

#[test]
fn malformed_versions_lengths_and_zero_suite_digests_are_rejected() {
    let binding = Tsp2SuiteBinding::new(suite(0x11)).unwrap();

    assert_eq!(
        Tsp2SuiteBinding::from_canonical_bytes(
            &binding.canonical_bytes()[..TSP2_SUITE_BINDING_BYTES - 1]
        ),
        Err(Tsp2SuiteBindingError::WrongLength)
    );

    // A shorter encoding with format version 2 must not decode as this
    // binding.
    let mut prior_candidate = binding.canonical_bytes()[..242].to_vec();
    prior_candidate[..2].copy_from_slice(&2_u16.to_be_bytes());
    assert_eq!(
        Tsp2SuiteBinding::from_canonical_bytes(&prior_candidate),
        Err(Tsp2SuiteBindingError::WrongLength)
    );

    let mut wrong_version = binding.canonical_bytes();
    wrong_version[..2].copy_from_slice(&4_u16.to_be_bytes());
    assert_eq!(
        Tsp2SuiteBinding::from_canonical_bytes(&wrong_version),
        Err(Tsp2SuiteBindingError::UnsupportedVersion(4))
    );

    let mut prior_v5 = binding.canonical_bytes();
    prior_v5[..2].copy_from_slice(&5_u16.to_be_bytes());
    assert_eq!(
        Tsp2SuiteBinding::from_canonical_bytes(&prior_v5),
        Err(Tsp2SuiteBindingError::UnsupportedVersion(5))
    );

    let mut zero_suite_digest = binding.canonical_bytes();
    zero_suite_digest[2..50].fill(0);
    assert_eq!(
        Tsp2SuiteBinding::from_canonical_bytes(&zero_suite_digest),
        Err(Tsp2SuiteBindingError::ZeroSuiteDescriptorDigest)
    );
}

#[test]
fn binding_digest_uses_the_fixed_domain_and_every_canonical_field() {
    let binding = Tsp2SuiteBinding::new(suite(0x11)).unwrap();
    let bytes = binding.canonical_bytes();

    assert_eq!(
        binding.digest(),
        sha384_domain_hash(TSP2_SUITE_BINDING_DOMAIN, &[&bytes])
    );
    assert_ne!(
        binding.digest(),
        sha384_domain_hash(b"TRAI_TSP2_OTHER_V4_SUITE_BINDING", &[&bytes])
    );
    assert_ne!(binding.verify_suite_descriptor(suite(0x12)), Ok(()));
}

#[test]
fn descriptor_declares_a_fixed_contract() {
    let descriptor = std::str::from_utf8(TSP2_SUITE_BINDING_DESCRIPTOR).unwrap();

    assert!(descriptor.contains("canonical_bytes:u16be+6*hash384=290"));
    assert!(descriptor.contains("private_note_log_v4_descriptor_digest"));
    assert!(descriptor.contains("activation:rules_with_private_transfers"));
    assert_eq!(
        tsp2_suite_binding_descriptor_digest().to_hex(),
        "719d48a366f00d37d977d5d82749e44a1f3553de57556e82f9f697526766320b7c323ffdf8b1500e55074e01bc1251ea"
    );
}
