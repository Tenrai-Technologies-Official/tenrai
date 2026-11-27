use super::*;

fn key(marker: u8) -> [u8; MLDSA65_PUBLIC_KEY_BYTES] {
    [marker; MLDSA65_PUBLIC_KEY_BYTES]
}

#[test]
fn descriptors_sort_members_before_committing() {
    let descriptor = ThresholdDescriptor::new(2, vec![key(9), key(3), key(6)]).unwrap();
    assert_eq!(descriptor.policy(), ThresholdPolicy::TwoOfThree);
    assert_eq!(descriptor.members(), &[key(3), key(6), key(9)]);

    let canonical = ThresholdDescriptor::from_canonical_members(
        ThresholdPolicy::TwoOfThree,
        vec![key(3), key(6), key(9)],
    )
    .unwrap();
    assert_eq!(descriptor.commitment(), canonical.commitment());
}

#[test]
fn descriptor_commitment_binds_policy_and_every_member() {
    let descriptor =
        ThresholdDescriptor::new(3, vec![key(1), key(2), key(3), key(4), key(5)]).unwrap();
    let mut hasher = Shake256::default();
    hasher.update(MULTISIG_LOCK_DOMAIN);
    hasher.update(&[MULTISIG_LOCK_PROFILE, 3, 5]);
    for member in descriptor.members() {
        hasher.update(member);
    }
    let mut expected = [0; SPEND_LOCK_COMMITMENT_BYTES];
    hasher.finalize_xof().read(&mut expected);

    assert_eq!(descriptor.commitment(), expected);
    assert_ne!(
        descriptor.commitment(),
        ThresholdDescriptor::new(2, vec![key(1), key(2), key(3)])
            .unwrap()
            .commitment()
    );
}

#[test]
fn invalid_threshold_descriptors_are_rejected() {
    assert_eq!(
        ThresholdDescriptor::new(1, vec![key(1), key(2), key(3)]),
        Err(ThresholdDescriptorError::UnsupportedPolicy)
    );
    assert_eq!(
        ThresholdDescriptor::new(2, vec![key(1), key(1), key(3)]),
        Err(ThresholdDescriptorError::DuplicateMember)
    );
    assert_eq!(
        ThresholdDescriptor::from_canonical_members(
            ThresholdPolicy::TwoOfThree,
            vec![key(3), key(1), key(2)],
        ),
        Err(ThresholdDescriptorError::NonCanonicalMembers)
    );
}
