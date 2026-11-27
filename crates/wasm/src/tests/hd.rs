use super::*;

fn phrase() -> String {
    Mnemonic::from_entropy_in(Language::English, &[0; 32])
        .unwrap()
        .to_string()
}

#[test]
fn phrases_require_256_bit_entropy() {
    let entropy = mnemonic_entropy(&phrase()).unwrap();
    assert_eq!(mnemonic_from_entropy(&entropy), Ok(phrase()));
    assert_eq!(entropy.len(), 32);
    assert!(mnemonic_entropy(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
    )
    .is_err());
    assert!(mnemonic_from_entropy(&[0; 16]).is_err());
}

#[test]
fn hardened_paths_are_deterministic_and_separated() {
    let entropy = mnemonic_entropy(&phrase()).unwrap();
    let root = wallet_root(&entropy, "").unwrap();
    let receive = derive_wallet_public_key(&root, "0", "receive", "0").unwrap();
    let repeat = derive_wallet_public_key(&root, "0", "receive", "0").unwrap();
    let change = derive_wallet_public_key(&root, "0", "change", "0").unwrap();
    let next = derive_wallet_public_key(&root, "0", "receive", "1").unwrap();

    assert_eq!(receive, repeat);
    assert_ne!(receive, change);
    assert_ne!(receive, next);
    assert!(derive_wallet_public_key(&root, "2147483648", "receive", "0").is_err());
    assert!(derive_wallet_public_key(&root, "0", "other", "0").is_err());
}

#[test]
fn signing_purposes_use_their_protocol_domains() {
    let entropy = mnemonic_entropy(&phrase()).unwrap();
    let root = wallet_root(&entropy, "").unwrap();
    let message = &[5_u8; 48];
    let public_key = derive_wallet_public_key(&root, "0", "receive", "0").unwrap();

    for (purpose, context) in [
        (SigningPurpose::Spend, SPEND_CONTEXT),
        (SigningPurpose::Operation, OPERATION_CONTEXT),
        (SigningPurpose::Possession, POSSESSION_CONTEXT),
        (SigningPurpose::Validator, VALIDATOR_HEARTBEAT_CONTEXT),
    ] {
        let signature = sign_wallet_authorization_with_randomness(
            &root,
            "0",
            "receive",
            "0",
            message,
            purpose,
            [7; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
        )
        .unwrap();
        let signature = tenrai_auth::MlDsa65Signature::from_bytes(signature.try_into().unwrap());
        assert_eq!(public_key.verify(message, context, &signature), Ok(()));
        let other_context = if context == SPEND_CONTEXT {
            OPERATION_CONTEXT
        } else {
            SPEND_CONTEXT
        };
        assert!(
            public_key
                .verify(message, other_context, &signature)
                .is_err()
        );
    }
    assert_eq!(
        sign_wallet_authorization(&root, "0", "receive", "0", message, SigningPurpose::Spend,)
            .unwrap()
            .len(),
        tenrai_auth::ML_DSA65_SIGNATURE_BYTES
    );
}

#[test]
fn signing_purpose_parser_has_no_fallback() {
    assert_eq!(SigningPurpose::parse("spend"), Ok(SigningPurpose::Spend));
    assert_eq!(
        SigningPurpose::parse("operation"),
        Ok(SigningPurpose::Operation)
    );
    assert_eq!(
        SigningPurpose::parse("possession"),
        Ok(SigningPurpose::Possession)
    );
    assert_eq!(
        SigningPurpose::parse("validator"),
        Ok(SigningPurpose::Validator)
    );
    assert_eq!(
        SigningPurpose::parse("other"),
        Err(ApiError::Field("purpose"))
    );
}

#[test]
fn public_signing_api_does_not_accept_caller_randomness() {
    type SignWalletAuthorization =
        fn(&WalletRoot, &str, &str, &str, &[u8], SigningPurpose) -> Result<Vec<u8>, ApiError>;

    let _: SignWalletAuthorization = sign_wallet_authorization;
}
