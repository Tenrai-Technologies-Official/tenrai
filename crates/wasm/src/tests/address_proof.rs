use crate::{address_proof, error::ApiError, hd};
use serde_json::Value;

const WORDS: &str = include_str!("../../../wallet/tests/vectors/address-words-v1.json");
const PROOFS: &str = include_str!("../../../wallet/tests/vectors/address-proof-v1.json");

#[test]
fn words_match_the_shared_vectors() {
    let vectors: Value = serde_json::from_str(WORDS).unwrap();
    for case in vectors["cases"].as_array().unwrap() {
        assert_eq!(
            address_proof::verification_words(case["address"].as_str().unwrap()).unwrap(),
            case["words"].as_str().unwrap(),
            "{}",
            case["name"]
        );
    }
    assert_eq!(
        address_proof::verification_words("trai1notanaddress"),
        Err(ApiError::Field("address"))
    );
}

#[test]
fn proofs_match_the_shared_vectors() {
    let vectors: Value = serde_json::from_str(PROOFS).unwrap();
    for case in vectors["cases"].as_array().unwrap() {
        let proof = case["proof"].to_string();
        let request = case["request"].to_string();
        let now = case["now"].to_string();
        let verdict: Value =
            serde_json::from_str(&address_proof::verify(&proof, Some(&request), &now).unwrap())
                .unwrap();
        assert_eq!(verdict["result"], case["result"], "{}", case["name"]);
    }
}

#[test]
fn a_wallet_proves_its_own_address_only() {
    let root = hd::wallet_root(&[0; 32], "").unwrap();
    let key = hd::derive_wallet_public_key(&root, "0", "change", "2").unwrap();
    let address = crate::text::address_from_public_key(&key.to_bytes(), "development").unwrap();
    let request = address_proof::request(&address, "2000000000").unwrap();
    let proof = address_proof::prove(&root, ("0", "change", "2"), &request, "1999999999").unwrap();
    let verdict: Value =
        serde_json::from_str(&address_proof::verify(&proof, Some(&request), "1999999999").unwrap())
            .unwrap();
    assert_eq!(verdict["result"], "valid");
    assert_eq!(
        verdict["verification_words"],
        address_proof::verification_words(&address).unwrap()
    );
    assert_eq!(
        address_proof::prove(&root, ("0", "receive", "2"), &request, "1999999999"),
        Err(ApiError::ProofKey)
    );
    assert_eq!(
        address_proof::prove(&root, ("0", "change", "2"), &request, "2000000000"),
        Err(ApiError::ProofExpired)
    );
    let other = address_proof::request(&address, "2000000000").unwrap();
    let verdict: Value =
        serde_json::from_str(&address_proof::verify(&proof, Some(&other), "1").unwrap()).unwrap();
    assert_eq!(verdict["result"], "wrong-request");
    let verdict: Value =
        serde_json::from_str(&address_proof::verify("{}", None, "1").unwrap()).unwrap();
    assert_eq!(verdict["result"], "malformed");
}
