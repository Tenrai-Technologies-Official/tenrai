use super::*;

fn hash(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

fn descriptor() -> Tsp2SuiteDescriptor {
    Tsp2SuiteDescriptor::new(
        TSP2_SUITE_DESCRIPTOR_VERSION,
        0x0102,
        0x0103,
        0x0104,
        0x0105,
        hash(11),
        hash(12),
        hash(13),
        hash(14),
        hash(15),
        hash(16),
    )
    .unwrap()
}

#[test]
fn canonical_encoding_is_fixed_width_and_round_trips() {
    let descriptor = descriptor();
    let bytes = descriptor.canonical_bytes();

    assert_eq!(TSP2_SUITE_DESCRIPTOR_BYTES, 298);
    assert_eq!(bytes.len(), TSP2_SUITE_DESCRIPTOR_BYTES);
    assert_eq!(&bytes[0..2], &TSP2_SUITE_DESCRIPTOR_VERSION.to_be_bytes());
    assert_eq!(&bytes[2..4], &0x0102_u16.to_be_bytes());
    assert_eq!(&bytes[4..6], &0x0103_u16.to_be_bytes());
    assert_eq!(&bytes[6..8], &0x0104_u16.to_be_bytes());
    assert_eq!(&bytes[8..10], &0x0105_u16.to_be_bytes());
    assert_eq!(&bytes[10..58], hash(11).as_bytes());
    assert_eq!(&bytes[58..106], hash(12).as_bytes());
    assert_eq!(&bytes[106..154], hash(13).as_bytes());
    assert_eq!(&bytes[154..202], hash(14).as_bytes());
    assert_eq!(&bytes[202..250], hash(15).as_bytes());
    assert_eq!(&bytes[250..298], hash(16).as_bytes());
    assert_eq!(Tsp2SuiteDescriptor::from_bytes(&bytes), Ok(descriptor));
}

#[test]
fn every_valid_canonical_field_byte_is_digest_bound() {
    let descriptor = descriptor();
    let bytes = descriptor.canonical_bytes();

    // This version selects one descriptor layout.
    // Vary only fields defined by that layout.
    for index in 2..TSP2_SUITE_DESCRIPTOR_BYTES {
        let mut mutated = bytes;
        mutated[index] ^= 0x80;
        let decoded = Tsp2SuiteDescriptor::from_bytes(&mutated)
            .expect("fixture mutation preserves all required nonzero fields");
        assert_ne!(
            decoded.digest(),
            descriptor.digest(),
            "byte {index} was not bound"
        );
    }
}

#[test]
fn descriptor_digest_uses_the_fixed_domain_and_canonical_encoding() {
    let descriptor = descriptor();
    let bytes = descriptor.canonical_bytes();
    assert_eq!(
        descriptor.digest(),
        sha384_domain_hash(TSP2_SUITE_DESCRIPTOR_DOMAIN, &[&bytes])
    );
    assert_ne!(
        descriptor.digest(),
        sha384_domain_hash(b"TRAI_TSP2_OTHER_DESCRIPTOR_V1", &[&bytes])
    );
}

#[test]
fn zero_fields_are_rejected_by_construction_and_decoding() {
    let descriptor = descriptor();
    let fields = [
        (2..4, Tsp2SuiteDescriptorError::ZeroStateSchemaVersion),
        (4..6, Tsp2SuiteDescriptorError::ZeroNoteSuiteId),
        (6..8, Tsp2SuiteDescriptorError::ZeroCapsuleSuiteId),
        (8..10, Tsp2SuiteDescriptorError::ZeroProofProfileId),
        (10..58, Tsp2SuiteDescriptorError::ZeroNoteOpeningDigest),
        (
            58..106,
            Tsp2SuiteDescriptorError::ZeroOwnerAuthorizationDigest,
        ),
        (
            106..154,
            Tsp2SuiteDescriptorError::ZeroRecipientRegistryDigest,
        ),
        (154..202, Tsp2SuiteDescriptorError::ZeroCapsuleDigest),
        (
            202..250,
            Tsp2SuiteDescriptorError::ZeroCircuitPublicInstanceDigest,
        ),
        (
            250..298,
            Tsp2SuiteDescriptorError::ZeroCrossLanguageVectorManifestDigest,
        ),
    ];

    for (range, expected) in fields {
        let mut bytes = descriptor.canonical_bytes();
        bytes[range].fill(0);
        assert_eq!(Tsp2SuiteDescriptor::from_bytes(&bytes), Err(expected));
    }
}

#[test]
fn only_this_descriptor_format_version_is_accepted() {
    let mut bytes = descriptor().canonical_bytes();
    bytes[0..2].copy_from_slice(&0_u16.to_be_bytes());
    assert_eq!(
        Tsp2SuiteDescriptor::from_bytes(&bytes),
        Err(Tsp2SuiteDescriptorError::UnsupportedVersion(0))
    );

    bytes[0..2].copy_from_slice(&2_u16.to_be_bytes());
    assert_eq!(
        Tsp2SuiteDescriptor::from_bytes(&bytes),
        Err(Tsp2SuiteDescriptorError::UnsupportedVersion(2))
    );
}

#[test]
fn malformed_lengths_are_rejected_without_truncation_or_padding() {
    let bytes = descriptor().canonical_bytes();
    assert_eq!(
        Tsp2SuiteDescriptor::from_bytes(&bytes[..TSP2_SUITE_DESCRIPTOR_BYTES - 1]),
        Err(Tsp2SuiteDescriptorError::WrongLength)
    );
    let mut extended = bytes.to_vec();
    extended.push(0);
    assert_eq!(
        Tsp2SuiteDescriptor::from_bytes(&extended),
        Err(Tsp2SuiteDescriptorError::WrongLength)
    );
}
