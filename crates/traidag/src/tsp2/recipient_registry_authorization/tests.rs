use super::*;
use tenrai_auth::ML_KEM768_PUBLIC_KEY_BYTES;
use tenrai_auth::MlDsa65KeygenSeed;

fn record(marker: u8) -> Tsp2RecipientRecord {
    Tsp2RecipientRecord::new(
        [0; ML_KEM768_PUBLIC_KEY_BYTES],
        super::super::Tsp2OwnerAuthorizationCommitment::from_hash384(Hash384([marker; 48]))
            .unwrap(),
    )
    .unwrap()
}

fn signed() -> Tsp2RecipientRegistryAuthorization {
    Tsp2RecipientRegistryAuthorization::sign(
        Hash384([3; 48]),
        Hash384([4; 48]),
        record(7),
        &MlDsa65KeygenSeed::from_bytes([11; 32]),
        [12; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap()
}

#[test]
fn owner_authorization_is_canonical_and_verifiable() {
    let authorization = signed();
    let encoded = authorization.encode();

    assert_eq!(encoded.len(), TSP2_RECIPIENT_REGISTRY_AUTHORIZATION_BYTES);
    assert_eq!(
        Tsp2RecipientRegistryAuthorization::from_bytes(&encoded),
        Ok(authorization.clone())
    );
    assert_eq!(authorization.verify(), Ok(()));
}

#[test]
fn exact_context_verification_rejects_cross_context_replay_before_signature_work() {
    let authorization = signed();

    assert_eq!(
        authorization.verify_for(authorization.chain_id, authorization.rules_hash),
        Ok(())
    );
    assert_eq!(
        authorization.verify_for(Hash384([8; 48]), authorization.rules_hash),
        Err(Tsp2RecipientRegistryAuthorizationError::ChainIdMismatch)
    );
    assert_eq!(
        authorization.verify_for(authorization.chain_id, Hash384([9; 48])),
        Err(Tsp2RecipientRegistryAuthorizationError::RulesHashMismatch)
    );

    let mut invalid_signature = authorization.clone();
    invalid_signature.signature[0] ^= 1;
    assert_eq!(
        invalid_signature.verify_for(Hash384([8; 48]), authorization.rules_hash),
        Err(Tsp2RecipientRegistryAuthorizationError::ChainIdMismatch)
    );
    assert_eq!(
        invalid_signature.verify_for(authorization.chain_id, authorization.rules_hash),
        Err(Tsp2RecipientRegistryAuthorizationError::Signature)
    );
}

#[test]
fn authorization_binds_chain_rules_owner_record_and_public_key() {
    let authorization = signed();

    let mut other_chain = authorization.clone();
    other_chain.chain_id = Hash384([4; 48]);
    assert_eq!(
        other_chain.verify(),
        Err(Tsp2RecipientRegistryAuthorizationError::Signature)
    );

    let mut other_rules = authorization.clone();
    other_rules.rules_hash = Hash384([5; 48]);
    assert_eq!(
        other_rules.verify(),
        Err(Tsp2RecipientRegistryAuthorizationError::Signature)
    );

    let mut other_record = authorization.clone();
    other_record.record = record(8);
    assert_eq!(
        other_record.verify(),
        Err(Tsp2RecipientRegistryAuthorizationError::Signature)
    );

    let mut other_owner = authorization.clone();
    other_owner.owner = SpendLock::for_mldsa65(
        MlDsa65KeygenSeed::from_bytes([13; 32])
            .public_key()
            .as_bytes(),
    );
    assert_eq!(
        other_owner.verify(),
        Err(Tsp2RecipientRegistryAuthorizationError::OwnerKeyMismatch)
    );

    let mut other_key = authorization.clone();
    other_key.public_key = MlDsa65KeygenSeed::from_bytes([13; 32])
        .public_key()
        .to_bytes();
    assert_eq!(
        other_key.verify(),
        Err(Tsp2RecipientRegistryAuthorizationError::OwnerKeyMismatch)
    );

    let mut other_signature = authorization;
    other_signature.signature[0] ^= 1;
    assert_eq!(
        other_signature.verify(),
        Err(Tsp2RecipientRegistryAuthorizationError::Signature)
    );
}

#[test]
fn malformed_or_semantically_invalid_authorizations_are_rejected() {
    let authorization = signed();
    let mut encoded = authorization.encode().to_vec();
    encoded[0] = 0;
    encoded[1] = 2;
    assert_eq!(
        Tsp2RecipientRegistryAuthorization::from_bytes(&encoded),
        Err(Tsp2RecipientRegistryAuthorizationError::UnsupportedVersion(
            2
        ))
    );
    assert_eq!(
        Tsp2RecipientRegistryAuthorization::from_bytes(&encoded[..encoded.len() - 1]),
        Err(Tsp2RecipientRegistryAuthorizationError::Encoding)
    );
    let mut zero_rules = authorization.encode();
    zero_rules[2 + 48..2 + 48 + 48].fill(0);
    assert_eq!(
        Tsp2RecipientRegistryAuthorization::from_bytes(&zero_rules),
        Err(Tsp2RecipientRegistryAuthorizationError::ZeroRulesHash)
    );
    assert_eq!(
        tsp2_recipient_registry_authorization_statement(
            Hash384::ZERO,
            authorization.rules_hash,
            authorization.owner,
            &authorization.record,
            &authorization.public_key,
        ),
        Err(Tsp2RecipientRegistryAuthorizationError::ZeroChainId)
    );
    assert_eq!(
        tsp2_recipient_registry_authorization_statement(
            authorization.chain_id,
            Hash384::ZERO,
            authorization.owner,
            &authorization.record,
            &authorization.public_key,
        ),
        Err(Tsp2RecipientRegistryAuthorizationError::ZeroRulesHash)
    );

    let statement = authorization.statement().unwrap();
    assert!(
        MlDsa65PublicKey::from_bytes(*authorization.public_key())
            .verify(
                statement.as_bytes(),
                b"TRAI/TSP2/RECIPIENT-REGISTRY/OTHER/1",
                &MlDsa65Signature::from_bytes(*authorization.signature()),
            )
            .is_err()
    );
}
