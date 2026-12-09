use super::*;
use tenrai_auth::{WalletRoot, derive_wallet_operations_key};

fn trust(chain: u8) -> TrustedGenesisFinalityBundle {
    let mut manifest: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../../../../../config/development.traidag.json"
    ))
    .unwrap();
    manifest["params"] = serde_json::json!("development-private");
    manifest["chain_id"] = serde_json::json!(Hash384([chain; 48]).to_hex());
    TrustedGenesisFinalityBundle::from_test_network_manifest(
        &serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap()
}

fn key(entropy: u8, trust: TrustedGenesisFinalityBundle) -> WalletOperationsKey {
    let root = WalletRoot::new(&[entropy; 32], "").unwrap();
    derive_wallet_operations_key(
        &root,
        trust.rules().chain_id().as_bytes(),
        trust.descriptor().genesis_id().as_bytes(),
    )
    .unwrap()
}

#[test]
fn a_kept_anchor_opens_only_under_its_key_for_its_genesis_and_whole() {
    let directory =
        std::env::temp_dir().join(format!("tenrai-public-finality-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let wallet = directory.join("wallet.vault");
    let trust = trust(7);
    let own = key(51, trust);
    let finality = FinalityTracker::from_trust_root(trust).unwrap();
    let path = path(&wallet, trust.rules().chain_id());
    assert!(load(&path, &own, trust).is_none(), "nothing kept yet");

    save(&path, &own, &finality).unwrap();
    assert_eq!(
        load(&path, &own, trust),
        Some(finality),
        "a new session goes on from it"
    );
    assert!(
        load(&path, &key(52, trust), trust).is_none(),
        "another wallet's key does not open it"
    );
    let other = self::trust(8);
    assert!(
        load(&path, &key(51, other), other).is_none(),
        "it belongs to one chain and Genesis"
    );

    let mut sealed = std::fs::read(&path).unwrap();
    let last = sealed.len() - 1;
    sealed[last] ^= 1;
    std::fs::write(&path, &sealed).unwrap();
    assert!(
        load(&path, &own, trust).is_none(),
        "a changed file is left aside"
    );

    let unrelated = own.seal(&finality.anchor_record(), &mut OsRng).unwrap();
    std::fs::write(&path, unrelated).unwrap();
    assert!(
        load(&path, &own, trust).is_none(),
        "another record sealed under the same key is not an anchor"
    );
    std::fs::remove_dir_all(&directory).unwrap();
}
