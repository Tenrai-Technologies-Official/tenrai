use super::*;

const DEVELOPMENT: &str = include_str!("../../../../config/development.traidag.json");

#[test]
fn wallet_store_records_round_trip_with_trusted_identity_and_exact_record_id() {
    let root = WalletRoot::new(&[61; 32], "wallet passphrase").unwrap();
    let plain = br#"{"text":"draft","sweep_to":"destination","confirm":"always"}"#;
    let sealed = seal(
        &root,
        "development",
        Some(DEVELOPMENT),
        2,
        "wallet:settings",
        plain,
    )
    .unwrap();
    assert_eq!(
        open(
            &root,
            "development",
            Some(DEVELOPMENT),
            2,
            "wallet:settings",
            &sealed
        )
        .unwrap()
        .as_slice(),
        plain
    );
    for (account, record) in [(3, "wallet:settings"), (2, "wallet:pending")] {
        assert!(matches!(
            open(
                &root,
                "development",
                Some(DEVELOPMENT),
                account,
                record,
                &sealed
            ),
            Err(ApiError::Unlock)
        ));
    }
}

#[test]
fn wallet_store_records_refuse_custom_mainnet_roots_and_network_mismatches() {
    let root = WalletRoot::new(&[62; 32], "").unwrap();
    let sealed = seal(
        &root,
        "development",
        Some(DEVELOPMENT),
        0,
        "wallet",
        b"record",
    )
    .unwrap();
    for network in ["mainnet", "testnet", "testnet100", "unknown-network"] {
        assert!(seal(&root, network, Some(DEVELOPMENT), 0, "wallet", b"record").is_err());
        assert!(open(&root, network, Some(DEVELOPMENT), 0, "wallet", &sealed).is_err());
    }
    assert!(seal(&root, "mainnet", Some("malformed"), 0, "wallet", b"record").is_err());
    assert!(open(&root, "mainnet", Some("malformed"), 0, "wallet", &sealed).is_err());
    assert!(matches!(
        seal(
            &root,
            "development",
            Some(DEVELOPMENT),
            0,
            "wallet\n",
            b"record"
        ),
        Err(ApiError::Field("wallet store record id"))
    ));
    assert!(matches!(
        open(
            &root,
            "development",
            Some(DEVELOPMENT),
            0,
            "wallet",
            &[0; 39]
        ),
        Err(ApiError::Range("wallet store record"))
    ));
}
