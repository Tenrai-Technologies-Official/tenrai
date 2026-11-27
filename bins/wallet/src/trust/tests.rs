use super::*;
use std::fs;

fn temp(label: &str) -> PathBuf {
    std::env::temp_dir().join(format!("tenrai-trust-{label}-{}", std::process::id()))
}

fn identity(value: &str) -> String {
    value.repeat(32)
}

#[test]
fn a_first_contact_is_remembered_and_reused() {
    let mut store = TrustStore::default();
    assert_eq!(store.get("https://node.example"), None);
    assert!(
        store
            .remember("https://node.example", &identity("ab"))
            .unwrap()
    );
    assert_eq!(
        store.get("https://node.example"),
        Some(identity("ab").as_str())
    );
    assert!(
        !store
            .remember("https://node.example", &identity("ab"))
            .unwrap()
    );
}

#[test]
fn a_changed_identity_is_refused_rather_than_overwritten() {
    let mut store = TrustStore::default();
    store
        .remember("https://node.example", &identity("ab"))
        .unwrap();

    let error = store
        .remember("https://node.example", &identity("cd"))
        .unwrap_err()
        .to_string();
    assert!(error.contains("changed"));
    assert_eq!(
        store.get("https://node.example"),
        Some(identity("ab").as_str())
    );
}

#[test]
fn only_canonical_identities_are_stored() {
    let mut store = TrustStore::default();
    for value in [
        "",
        "ab",
        &identity("AB"),
        &"zz".repeat(32),
        &"ab".repeat(31),
    ] {
        assert!(
            store.remember("https://node.example", value).is_err(),
            "accepted {value}"
        );
    }
}

#[test]
fn a_store_survives_a_round_trip() {
    let path = temp("roundtrip");
    let _ = fs::remove_file(&path);
    let mut store = TrustStore::load(&path).unwrap();
    store
        .remember("https://node.example", &identity("ab"))
        .unwrap();
    store.save(&path).unwrap();

    let reloaded = TrustStore::load(&path).unwrap();
    assert_eq!(
        reloaded.get("https://node.example"),
        Some(identity("ab").as_str())
    );
    let _ = fs::remove_file(path);
}

#[test]
fn a_malformed_store_fails_closed() {
    let path = temp("malformed");
    fs::write(&path, b"{\"format\":9,\"nodes\":{}}").unwrap();
    assert!(TrustStore::load(&path).is_err());

    fs::write(&path, b"{\"format\":1,\"nodes\":{\"u\":\"nothex\"}}").unwrap();
    assert!(TrustStore::load(&path).is_err());
    let _ = fs::remove_file(path);
}

#[test]
fn the_store_lives_beside_its_wallet() {
    let path = TrustStore::path(std::path::Path::new("/tmp/main.vault"));
    assert!(path.to_string_lossy().ends_with("main.vault.nodes.json"));
}
