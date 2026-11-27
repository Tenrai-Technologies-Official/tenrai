use super::*;
#[test]
fn opaque_guard_scope_is_full_wallet_and_trusted_genesis_bound_without_account_alias() {
    let root = tenrai_auth::WalletRoot::new(&[61; 32], "").unwrap();
    let other = tenrai_auth::WalletRoot::new(&[62; 32], "").unwrap();
    let a = Shared::scope(&root, "development", None).unwrap();
    assert_eq!(a, Shared::scope(&root, "development", None).unwrap());
    assert_ne!(a, Shared::scope(&other, "development", None).unwrap());
    assert!(a.len() <= 512 && a.bytes().all(|byte| byte.is_ascii_graphic()));
    let guard = Shared::default();
    guard
        .bind(trust_root("development", None).unwrap())
        .unwrap();
    let sealed = guard.seal(&root, "development", None).unwrap();
    assert!(sealed.len() <= MAX_SEALED);
    assert!(
        Shared::default()
            .restore(&other, "development", None, &sealed)
            .is_err()
    );
    assert!(
        Shared::default()
            .restore(&root, "testnet", None, &sealed)
            .is_err()
    );
    assert!(
        Shared::default()
            .restore(&root, "development", None, &vec![0; MAX_SEALED + 1])
            .is_err()
    );
}

#[test]
fn generic_js_store_sealing_cannot_forge_a_halt_in_the_opaque_guard_domain() {
    let root = tenrai_auth::WalletRoot::new(&[61; 32], "").unwrap();
    let generic = crate::store_record::seal(
        &root,
        "development",
        None,
        0,
        "wallet:shared-finality-v1",
        br#"{"version":1,"conflict":true}"#,
    )
    .unwrap();
    let guard = Shared::default();
    assert!(guard.restore(&root, "development", None, &generic).is_err());
    assert!(!guard.halted("development", None).unwrap());
}
