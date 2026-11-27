//! Local cache authentication/codec tests, not transaction consensus or money-closure tests.
use super::*;
use serde_json::json;
fn checkpoint() -> String {
    json!({"generation":"01".repeat(16),"root":"02".repeat(48),"coinCount":0,"totalAtoms":"0",
        "progress":r#"{"version":1,"state":"incomplete"}"#})
    .to_string()
}
#[test]
fn cache_checkpoint_is_seed_account_chain_format_and_generation_bound() {
    let root = tenrai_auth::WalletRoot::new(&[71; 32], "").unwrap();
    let cache = Cache::new(&root, "development", None, 0).unwrap();
    let sealed = cache.seal(&checkpoint()).unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&cache.open(&sealed).unwrap()).unwrap(),
        serde_json::from_str::<serde_json::Value>(&checkpoint()).unwrap()
    );
    assert!(
        Cache::new(&root, "development", None, 1)
            .unwrap()
            .open(&sealed)
            .is_err()
    );
    assert!(
        Cache::new(&root, "mainnet", None, 0)
            .unwrap()
            .open(&sealed)
            .is_err()
    );
    assert!(
        Cache::new(
            &tenrai_auth::WalletRoot::new(&[72; 32], "").unwrap(),
            "development",
            None,
            0
        )
        .unwrap()
        .open(&sealed)
        .is_err()
    );
    let mut damaged = sealed;
    let last = damaged.len() - 1;
    damaged[last] ^= 1;
    assert!(cache.open(&damaged).is_err());
}
#[test]
fn strict_bounded_metadata_and_standard_secret_bucket_assignment() {
    let root = tenrai_auth::WalletRoot::new(&[73; 32], "").unwrap();
    let cache = Cache::new(&root, "development", None, 0).unwrap();
    let point = "00".repeat(52);
    let first = cache.bucket(&point).unwrap();
    assert_eq!(first.len(), 5);
    assert_eq!(first, cache.bucket(&point).unwrap());
    let other = Cache::new(&root, "development", None, 1).unwrap();
    // A single point can collide at 1 in 2^20. Check a fixed family.
    assert!((0u8..16).any(|mark| {
        let key = hex::encode([mark; 52]);
        cache.bucket(&key).unwrap() != other.bucket(&key).unwrap()
    }));
    for invalid in ["ff".repeat(51), "FF".repeat(52), "gg".repeat(52)] {
        assert!(cache.bucket(&invalid).is_err());
    }
    for (field, value) in [
        ("coinCount", json!(1)),
        ("totalAtoms", json!("01")),
        ("generation", json!("00")),
        ("root", json!("02".repeat(47))),
        ("progress", json!("not JSON")),
    ] {
        let mut text: serde_json::Value = serde_json::from_str(&checkpoint()).unwrap();
        text[field] = value;
        assert!(cache.seal(&text.to_string()).is_err(), "{field}");
    }
    assert!(cache.hash("unknown", &[]).is_err());
    assert!(cache.hash("coin_root", &[0; 767]).is_err());
    assert_eq!(
        cache.hash("coin_chain", &[]).unwrap(),
        cache.hash("coin_chain", &[]).unwrap()
    );
}

#[test]
fn maximum_address_metadata_and_json_escaping_fit_the_advertised_codec_bounds() {
    let root = tenrai_auth::WalletRoot::new(&[74; 32], "").unwrap();
    let cache = Cache::new(&root, "development", None, 0).unwrap();
    // Exercise the maximum field widths across 10,000 addresses.
    let rows: Vec<_> = (0..10000)
        .map(|index| {
            json!({"address":"a".repeat(128),"branch":"receive","index":index,
        "height":SAFE,"funded":true,"used":true,"completeHeight":SAFE,
        "atoms":"34028236692093846346337460743176821","coins":SAFE})
        })
        .collect();
    let progress = json!({"version":1,"addresses":rows,"range":null}).to_string();
    assert!(progress.len() < PROGRESS);
    let mut document: serde_json::Value = serde_json::from_str(&checkpoint()).unwrap();
    document["progress"] = json!(progress);
    let sealed = cache.seal(&document.to_string()).unwrap();
    assert!(sealed.len() < SEALED);
    assert!(cache.open(&sealed).is_ok());
    // Worst escaped control bytes still fit the explicitly larger sealed envelope.
    let progress = serde_json::to_string(&"\u{0001}".repeat((PROGRESS - 2) / 6)).unwrap();
    assert!(progress.len() <= PROGRESS);
    document["progress"] = json!(progress);
    assert!(cache.seal(&document.to_string()).unwrap().len() < SEALED);
    document["progress"] = json!("x".repeat(PROGRESS + 1));
    assert!(cache.seal(&document.to_string()).is_err());
}
