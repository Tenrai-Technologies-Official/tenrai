use super::*;

#[test]
fn mldsa65_lock_matches_lock41() {
    let public_key = [0x42; MLDSA65_PUBLIC_KEY_BYTES];
    let lock = SpendLock::for_mldsa65(&public_key);

    let mut hasher = Shake256::default();
    hasher.update(b"TRAI_LOCK_V1");
    hasher.update(&[1]);
    hasher.update(&public_key);
    let mut expected = [0; SPEND_LOCK_COMMITMENT_BYTES];
    hasher.finalize_xof().read(&mut expected);

    assert_eq!(lock.as_bytes().len(), SPEND_LOCK_BYTES);
    assert_eq!(lock.profile(), 1);
    assert_eq!(lock.commitment(), expected);
    assert_eq!(lock.auth_profile(), AuthProfile::MlDsa65);
}

#[test]
fn canonical_round_trip_preserves_every_byte() {
    let lock = SpendLock::for_mldsa65(&[7; MLDSA65_PUBLIC_KEY_BYTES]);
    assert_eq!(SpendLock::from_bytes(*lock.as_bytes()), Ok(lock));
    assert_eq!(
        <SpendLock as CanonicalDecode>::from_bytes(&lock.to_bytes()),
        Ok(lock)
    );
}

#[test]
fn profile_is_the_only_structural_lock_discriminant() {
    let mut unsupported = [0; SPEND_LOCK_BYTES];
    unsupported[0] = 255;
    assert_eq!(
        SpendLock::from_bytes(unsupported),
        Err(SpendLockError::UnsupportedAuthProfile)
    );

    let zero_commitment = SpendLock::key_mldsa65([0; SPEND_LOCK_COMMITMENT_BYTES]).unwrap();
    assert_eq!(
        zero_commitment.commitment(),
        [0; SPEND_LOCK_COMMITMENT_BYTES]
    );
    assert_eq!(zero_commitment, SpendLock::BURN);
}

#[test]
fn canonical_decoder_rejects_invalid_and_trailing_bytes() {
    let mut invalid = [0; SPEND_LOCK_BYTES];
    invalid[0] = 255;
    assert_eq!(
        <SpendLock as CanonicalDecode>::from_bytes(&invalid),
        Err(DecodeError::InvalidField("spend lock auth profile"))
    );

    let mut trailing = SpendLock::for_mldsa65(&[4; MLDSA65_PUBLIC_KEY_BYTES]).to_bytes();
    trailing.push(0);
    assert_eq!(
        <SpendLock as CanonicalDecode>::from_bytes(&trailing),
        Err(DecodeError::TrailingBytes)
    );
}

#[test]
fn threshold_descriptor_uses_its_own_lock_profile() {
    let descriptor = ThresholdDescriptor::new(
        2,
        vec![
            [1; MLDSA65_PUBLIC_KEY_BYTES],
            [2; MLDSA65_PUBLIC_KEY_BYTES],
            [3; MLDSA65_PUBLIC_KEY_BYTES],
        ],
    )
    .unwrap();
    let lock = SpendLock::for_threshold_mldsa65(&descriptor);
    assert_eq!(lock.profile(), 2);
    assert_eq!(lock.auth_profile(), AuthProfile::ThresholdMlDsa65);
    assert_eq!(lock.commitment(), descriptor.commitment());
    assert_eq!(SpendLock::from_bytes(*lock.as_bytes()), Ok(lock));
}
