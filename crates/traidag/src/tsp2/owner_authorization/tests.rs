use super::*;
use tenrai_primitives::{MLDSA65_PUBLIC_KEY_BYTES, ThresholdDescriptor};

fn owner(marker: u8) -> SpendLock {
    SpendLock::for_mldsa65(&[marker; MLDSA65_PUBLIC_KEY_BYTES])
}

fn secret(marker: u8) -> Tsp2OwnerAuthorizationSecret {
    Tsp2OwnerAuthorizationSecret::from_bytes([marker; TSP2_OWNER_AUTHORIZATION_SECRET_BYTES])
        .unwrap()
}

fn key(marker: u8) -> [u8; ML_KEM768_PUBLIC_KEY_BYTES] {
    // Zero coefficients are canonical in the FIPS-203 public-key encoding.
    let mut key = [0; ML_KEM768_PUBLIC_KEY_BYTES];
    key[2] = marker;
    key
}

#[test]
fn fixed_vector_binds_the_recipient_secret_and_registry_identity() {
    let secret = secret(0xa5);
    let owner = owner(0x11);
    let ml_kem_public_key = key(0x22);

    let commitment = secret.commitment(owner, &ml_kem_public_key).unwrap();
    assert_eq!(
        commitment.as_hash384().to_hex(),
        "4f42d53126ebdf06890f11ae822de31a05ac6850bcaa524ea6a57b98d1963516f0a1f6b8c827291be62337b05236e938"
    );
    assert_eq!(
        tsp2_owner_authorization_commitment(&secret, owner, &ml_kem_public_key),
        Ok(commitment)
    );
}

#[test]
fn each_authorization_input_is_cryptographically_bound() {
    let authorization_secret = secret(1);
    let owner_lock = owner(2);
    let public_key = key(3);
    let commitment = authorization_secret
        .commitment(owner_lock, &public_key)
        .unwrap();

    assert_ne!(
        commitment,
        secret(4).commitment(owner_lock, &public_key).unwrap()
    );
    assert_ne!(
        commitment,
        authorization_secret
            .commitment(owner(5), &public_key)
            .unwrap()
    );
    assert_ne!(
        commitment,
        authorization_secret
            .commitment(owner_lock, &key(6))
            .unwrap()
    );
    assert_ne!(
        commitment.as_hash384(),
        sha384_domain_hash(
            b"TRAI_TSP2_OWNER_AUTHORIZATION_COMMITMENT_OTHER",
            &[
                &TSP2_OWNER_AUTHORIZATION_COMMITMENT_VERSION.to_be_bytes(),
                authorization_secret.as_bytes(),
                owner_lock.as_bytes(),
                &public_key,
            ],
        )
    );
}

#[test]
fn malformed_or_unsupported_registry_identities_are_rejected() {
    assert!(matches!(
        Tsp2OwnerAuthorizationSecret::from_bytes([0; TSP2_OWNER_AUTHORIZATION_SECRET_BYTES]),
        Err(Tsp2OwnerAuthorizationError::ZeroSecret)
    ));
    assert_eq!(
        Tsp2OwnerAuthorizationCommitment::from_hash384(Hash384::ZERO),
        Err(Tsp2OwnerAuthorizationError::ZeroCommitment)
    );

    let threshold = SpendLock::for_threshold_mldsa65(
        &ThresholdDescriptor::new(
            2,
            vec![
                [1; MLDSA65_PUBLIC_KEY_BYTES],
                [2; MLDSA65_PUBLIC_KEY_BYTES],
                [3; MLDSA65_PUBLIC_KEY_BYTES],
            ],
        )
        .unwrap(),
    );
    assert_eq!(
        secret(1).commitment(threshold, &key(2)),
        Err(Tsp2OwnerAuthorizationError::OwnerMustUseSingleKeyLock)
    );
    assert_eq!(
        secret(1).commitment(SpendLock::BURN, &key(2)),
        Err(Tsp2OwnerAuthorizationError::BurnOwner)
    );

    let mut malformed = [0; ML_KEM768_PUBLIC_KEY_BYTES];
    malformed[..2].copy_from_slice(&[0xff, 0x0f]);
    assert!(matches!(
        secret(1).commitment(owner(2), &malformed),
        Err(Tsp2OwnerAuthorizationError::MlKem(
            MlKem768PublicKeyError::InvalidEncoding
        ))
    ));
}
