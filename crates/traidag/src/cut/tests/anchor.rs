use super::*;

fn target(marker: u8) -> Target {
    Target::from_be_bytes([marker; 32]).unwrap()
}

fn descriptor() -> FinalizedAnchorDescriptor {
    FinalizedAnchorDescriptor::new(
        Hash384([1; 48]),
        0x0102_0304_0506_0708,
        Hash384([1; 48]),
        target(2),
        1,
        96,
        Hash384([3; 48]),
        Hash384([4; 48]),
        Hash384([5; 48]),
    )
    .unwrap()
}

#[test]
fn descriptor_encoding_is_fixed_and_round_trips() {
    let descriptor = descriptor();
    let encoded = descriptor.encode();

    assert_eq!(encoded.len(), FINALIZED_ANCHOR_DESCRIPTOR_BYTES);
    assert_eq!(&encoded[0..48], &[1; 48]);
    assert_eq!(&encoded[48..56], &0x0102_0304_0506_0708_u64.to_be_bytes());
    assert_eq!(&encoded[56..104], &[1; 48]);
    assert_eq!(&encoded[104..136], &[2; 32]);
    assert_eq!(&encoded[136..138], &1_u16.to_be_bytes());
    assert_eq!(&encoded[138..146], &96_u64.to_be_bytes());
    assert_eq!(&encoded[146..194], &[3; 48]);
    assert_eq!(&encoded[194..242], &[4; 48]);
    assert_eq!(&encoded[242..290], &[5; 48]);
    assert_eq!(
        descriptor.id().to_hex(),
        "13d2c76567c37bab67444f11e7def9b195e7dae7dc441d1b3abea52e909fa2188e5000933ecf1f95ab5113018c18fdb7"
    );
    assert_eq!(
        FinalizedAnchorDescriptor::from_bytes(&encoded),
        Ok(descriptor)
    );
}

#[test]
fn descriptor_identity_binds_every_anchor_field() {
    let original = descriptor();
    let variants = [
        FinalizedAnchorDescriptor::new(
            Hash384([5; 48]),
            original.finalized_height(),
            Hash384([5; 48]),
            original.daa_target(),
            original.registration_window_version(),
            original.registration_window_heights(),
            original.controller_segment_id(),
            original.registration_profile_id(),
            original.work_profile_id(),
        )
        .unwrap(),
        FinalizedAnchorDescriptor::new(
            original.cut_id(),
            original.finalized_height() + 1,
            original.work_ref(),
            original.daa_target(),
            original.registration_window_version(),
            original.registration_window_heights(),
            original.controller_segment_id(),
            original.registration_profile_id(),
            original.work_profile_id(),
        )
        .unwrap(),
        FinalizedAnchorDescriptor::new(
            original.cut_id(),
            original.finalized_height(),
            original.work_ref(),
            target(6),
            original.registration_window_version(),
            original.registration_window_heights(),
            original.controller_segment_id(),
            original.registration_profile_id(),
            original.work_profile_id(),
        )
        .unwrap(),
        FinalizedAnchorDescriptor::new(
            original.cut_id(),
            original.finalized_height(),
            original.work_ref(),
            original.daa_target(),
            2,
            original.registration_window_heights(),
            original.controller_segment_id(),
            original.registration_profile_id(),
            original.work_profile_id(),
        )
        .unwrap(),
        FinalizedAnchorDescriptor::new(
            original.cut_id(),
            original.finalized_height(),
            original.work_ref(),
            original.daa_target(),
            original.registration_window_version(),
            97,
            original.controller_segment_id(),
            original.registration_profile_id(),
            original.work_profile_id(),
        )
        .unwrap(),
        FinalizedAnchorDescriptor::new(
            original.cut_id(),
            original.finalized_height(),
            original.work_ref(),
            original.daa_target(),
            original.registration_window_version(),
            original.registration_window_heights(),
            Hash384([7; 48]),
            original.registration_profile_id(),
            original.work_profile_id(),
        )
        .unwrap(),
        FinalizedAnchorDescriptor::new(
            original.cut_id(),
            original.finalized_height(),
            original.work_ref(),
            original.daa_target(),
            original.registration_window_version(),
            original.registration_window_heights(),
            original.controller_segment_id(),
            Hash384([8; 48]),
            original.work_profile_id(),
        )
        .unwrap(),
        FinalizedAnchorDescriptor::new(
            original.cut_id(),
            original.finalized_height(),
            original.work_ref(),
            original.daa_target(),
            original.registration_window_version(),
            original.registration_window_heights(),
            original.controller_segment_id(),
            original.registration_profile_id(),
            Hash384([8; 48]),
        )
        .unwrap(),
    ];

    for changed in variants {
        assert_ne!(changed.encode(), original.encode());
        assert_ne!(changed.id(), original.id());
    }
}

#[test]
fn descriptor_rejects_inconsistent_or_invalid_fields() {
    let original = descriptor();
    assert_eq!(
        FinalizedAnchorDescriptor::new(
            original.cut_id(),
            original.finalized_height(),
            Hash384([9; 48]),
            original.daa_target(),
            original.registration_window_version(),
            original.registration_window_heights(),
            original.controller_segment_id(),
            original.registration_profile_id(),
            original.work_profile_id(),
        ),
        Err(FinalizedAnchorDescriptorError::WorkReferenceMismatch)
    );
    assert_eq!(
        FinalizedAnchorDescriptor::new(
            original.cut_id(),
            original.finalized_height(),
            original.work_ref(),
            original.daa_target(),
            original.registration_window_version(),
            original.registration_window_heights(),
            Hash384::ZERO,
            original.registration_profile_id(),
            original.work_profile_id(),
        ),
        Err(FinalizedAnchorDescriptorError::ZeroControllerSegment)
    );
    assert_eq!(
        FinalizedAnchorDescriptor::new(
            original.cut_id(),
            original.finalized_height(),
            original.work_ref(),
            original.daa_target(),
            original.registration_window_version(),
            original.registration_window_heights(),
            original.controller_segment_id(),
            Hash384::ZERO,
            original.work_profile_id(),
        ),
        Err(FinalizedAnchorDescriptorError::ZeroRegistrationProfile)
    );
    assert_eq!(
        FinalizedAnchorDescriptor::new(
            original.cut_id(),
            original.finalized_height(),
            original.work_ref(),
            original.daa_target(),
            original.registration_window_version(),
            original.registration_window_heights(),
            original.controller_segment_id(),
            original.registration_profile_id(),
            Hash384::ZERO,
        ),
        Err(FinalizedAnchorDescriptorError::ZeroWorkProfile)
    );

    let mut encoded = original.encode();
    encoded[104..136].fill(0);
    assert_eq!(
        FinalizedAnchorDescriptor::from_bytes(&encoded),
        Err(FinalizedAnchorDescriptorError::ZeroTarget)
    );
    assert_eq!(
        FinalizedAnchorDescriptor::from_bytes(&encoded[..289]),
        Err(FinalizedAnchorDescriptorError::WrongLength)
    );
}
