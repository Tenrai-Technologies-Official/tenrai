use super::*;

#[test]
fn registration_never_infers_or_defaults_fee_consent() {
    for refused in [
        "",
        "0",
        "0.00000000",
        "-1",
        "1e9",
        "garbage",
        "340282366920938463463374607431768211455",
    ] {
        assert!(parse_fee_limit(refused).is_err(), "{refused}");
    }
    assert_eq!(parse_fee_limit("0.00000001").unwrap(), 1);
    assert_eq!(parse_fee_limit("1").unwrap(), 100_000_000);
}

#[test]
fn owner_export_import_is_fixed_bounded_and_not_a_funding_frame() {
    for bytes in [
        0,
        1,
        TSP2_RECIPIENT_REGISTRY_AUTHORIZATION_BYTES - 1,
        TSP2_RECIPIENT_REGISTRY_AUTHORIZATION_BYTES + 1,
        100_000,
    ] {
        assert!(decode_authorization(&"00".repeat(bytes)).is_err());
    }
    let root = tenrai_auth::WalletRoot::new(&[0x61; 32], "").unwrap();
    let keys =
        tenrai_auth::derive_tsp2_account_keys(&root, Hash384([1; 48]).as_bytes(), 0).unwrap();
    let account = Tsp2WalletAccount::new(keys).unwrap();
    let authorization = account.registration(Hash384([2; 48]), [3; 32]).unwrap();
    let decoded = decode_authorization(&hex::encode(authorization.encode())).unwrap();
    assert_eq!(decoded, authorization);
    assert_eq!(decoded.owner(), account.owner());
    let mut tampered = authorization.encode();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    let tampered = decode_authorization(&hex::encode(tampered)).unwrap();
    assert!(
        tampered
            .verify_for(Hash384([1; 48]), Hash384([2; 48]))
            .is_err()
    );
}
