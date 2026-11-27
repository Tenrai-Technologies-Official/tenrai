use super::*;

fn extension(
    note_log_marker: u8,
    nullifier_marker: u8,
    inbox_marker: u8,
    registry_marker: u8,
    compute_marker: u8,
) -> Tsp2StateExtension {
    Tsp2StateExtension::new(
        TSP2_STATE_EXTENSION_FORMAT_VERSION,
        Hash384([note_log_marker; 48]),
        Hash384([nullifier_marker; 48]),
        Hash384([inbox_marker; 48]),
        Hash384([registry_marker; 48]),
        Hash384([compute_marker; 48]),
    )
    .expect("nonzero TSP-2 extension")
}

#[test]
fn canonical_bytes_have_one_fixed_child_order() {
    let extension = extension(0x10, 0x22, 0x33, 0x44, 0x55);
    let bytes = extension.canonical_bytes();

    assert_eq!(bytes.len(), TSP2_STATE_EXTENSION_BYTES);
    assert_eq!(
        &bytes[..2],
        &TSP2_STATE_EXTENSION_FORMAT_VERSION.to_be_bytes()
    );
    assert_eq!(&bytes[2..50], &[0x10; 48]);
    assert_eq!(&bytes[50..98], &[0x22; 48]);
    assert_eq!(&bytes[98..146], &[0x33; 48]);
    assert_eq!(&bytes[146..194], &[0x44; 48]);
    assert_eq!(&bytes[194..242], &[0x55; 48]);
    assert_eq!(
        Tsp2StateExtension::from_canonical_bytes(&bytes),
        Ok(extension)
    );
}

#[test]
fn descriptor_commits_the_fixed_tree_layout() {
    let descriptor = std::str::from_utf8(TSP2_STATE_EXTENSION_DESCRIPTOR).unwrap();

    assert!(descriptor.contains("extension_format:u16be=4"));
    assert!(descriptor.contains("private_note_log_state_root"));
    assert!(descriptor.contains("permanent_nullifier_root"));
    assert!(descriptor.contains("contiguous_capsule_segment_manifest"));
    assert!(descriptor.contains("recipient_registry_bundle_root"));
    assert!(descriptor.contains("canonical_bytes:u16be+5*hash384=242"));
    assert_ne!(tsp2_state_extension_descriptor_digest(), Hash384::ZERO);
}

#[test]
fn root_binds_every_child_and_its_position() {
    let original = extension(0x10, 0x22, 0x33, 0x44, 0x55);

    assert_ne!(
        original.root(),
        extension(0x12, 0x22, 0x33, 0x44, 0x55).root()
    );
    assert_ne!(
        original.root(),
        extension(0x10, 0x23, 0x33, 0x44, 0x55).root()
    );
    assert_ne!(
        original.root(),
        extension(0x10, 0x22, 0x34, 0x44, 0x55).root()
    );
    assert_ne!(
        original.root(),
        extension(0x10, 0x22, 0x33, 0x45, 0x55).root()
    );
    assert_ne!(
        original.root(),
        extension(0x10, 0x22, 0x33, 0x44, 0x56).root()
    );
    assert_ne!(
        original.root(),
        sha384_domain_hash(
            b"TRAI_TSP2_STATE_EXTENSION_ROOT_V3",
            &[&original.canonical_bytes()],
        )
    );
}

#[test]
fn rejects_unknown_versions_lengths_and_zero_children() {
    assert_eq!(
        Tsp2StateExtension::new(
            3,
            Hash384([1; 48]),
            Hash384([2; 48]),
            Hash384([3; 48]),
            Hash384([4; 48]),
            Hash384([5; 48]),
        ),
        Err(Tsp2StateExtensionError::UnsupportedFormatVersion { received: 3 })
    );
    let cases = [
        (
            [0, 2, 3, 4, 5],
            Tsp2StateExtensionError::ZeroPrivateNoteLogStateRoot,
        ),
        (
            [1, 0, 3, 4, 5],
            Tsp2StateExtensionError::ZeroPermanentNullifierRoot,
        ),
        ([1, 2, 0, 4, 5], Tsp2StateExtensionError::ZeroInboxRoot),
        (
            [1, 2, 3, 0, 5],
            Tsp2StateExtensionError::ZeroRecipientRegistryBundleRoot,
        ),
        ([1, 2, 3, 4, 0], Tsp2StateExtensionError::ZeroComputeRoot),
    ];
    for (markers, expected) in cases {
        assert_eq!(
            Tsp2StateExtension::new(
                TSP2_STATE_EXTENSION_FORMAT_VERSION,
                Hash384([markers[0]; 48]),
                Hash384([markers[1]; 48]),
                Hash384([markers[2]; 48]),
                Hash384([markers[3]; 48]),
                Hash384([markers[4]; 48]),
            ),
            Err(expected)
        );
    }
    assert_eq!(
        Tsp2StateExtension::from_canonical_bytes(&[0; TSP2_STATE_EXTENSION_BYTES - 1]),
        Err(Tsp2StateExtensionError::WrongLength)
    );
    let mut previous = [0_u8; 2 + (6 * 48)];
    previous[..2].copy_from_slice(&TSP2_STATE_EXTENSION_FORMAT_VERSION.to_be_bytes());
    assert_eq!(
        Tsp2StateExtension::from_canonical_bytes(&previous),
        Err(Tsp2StateExtensionError::WrongLength)
    );
}
