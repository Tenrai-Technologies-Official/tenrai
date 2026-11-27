use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{fs, path::PathBuf};
use tenrai_auth::{
    ADDRESS_PROOF_CONTEXT, AddressProofError, ML_DSA65_KEYGEN_SEED_BYTES, MlDsa65KeygenSeed,
    address_proof_message, verify_address_proof,
};
use tenrai_client_api::{AddressProofDocument, AddressProofRequest};
use tenrai_primitives::{
    ADDRESS_FORMAT_VERSION, ADDRESS_WORDS_DOMAIN, Address, AddressNetwork,
    MLDSA65_PUBLIC_KEY_BYTES, SpendLock, ThresholdDescriptor, address_verification_words,
    address_word_list, sha384_domain_hash,
};

const SPEND_CONTEXT: &[u8] = b"TRAI/UTXO/SPEND/1";
const EXPIRES_AT: u64 = 1_900_000_000;

fn vector_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors")
        .join(name)
}

fn pinned(name: &str, produced: &Value) {
    let path = vector_path(name);
    if std::env::var_os("TENRAI_REGENERATE_VECTORS").is_some() {
        fs::write(
            &path,
            format!("{}\n", serde_json::to_string_pretty(produced).unwrap()),
        )
        .unwrap();
        return;
    }
    let stored: Value =
        serde_json::from_str(&fs::read_to_string(&path).expect("vectors are committed")).unwrap();
    assert_eq!(&stored, produced, "{name}");
}

fn network_name(network: AddressNetwork) -> &'static str {
    match network {
        AddressNetwork::Mainnet => "mainnet",
        AddressNetwork::Testnet => "testnet",
        AddressNetwork::Development => "development",
    }
}

fn key(seed: u8) -> MlDsa65KeygenSeed {
    MlDsa65KeygenSeed::from_bytes([seed; ML_DSA65_KEYGEN_SEED_BYTES])
}

fn key_address(seed: u8) -> Address {
    Address::new(SpendLock::for_mldsa65(key(seed).public_key().as_bytes()))
}

fn threshold_address() -> Address {
    let members = (1..=3_u8)
        .map(|seed| [seed; MLDSA65_PUBLIC_KEY_BYTES])
        .collect::<Vec<_>>();
    Address::from_threshold_descriptor(&ThresholdDescriptor::new(2, members).unwrap())
}

fn words_case(name: &str, address: Address, network: AddressNetwork) -> Value {
    let digest = sha384_domain_hash(
        ADDRESS_WORDS_DOMAIN,
        &[
            network.hrp().as_bytes(),
            &[ADDRESS_FORMAT_VERSION],
            address.lock().as_bytes(),
        ],
    );
    let words = address_verification_words(&address, network);
    let list = address_word_list();
    let indices = words
        .iter()
        .map(|word| list.iter().position(|entry| entry == word).unwrap())
        .collect::<Vec<_>>();
    json!({
        "name": name,
        "network": network_name(network),
        "address": address.to_text(network),
        "digest": hex::encode(digest.0),
        "indices": indices,
        "words": words.join(" "),
    })
}

#[test]
fn address_words_match_the_pinned_vectors() {
    let mut list = address_word_list().join("\n");
    list.push('\n');
    let cases = vec![
        words_case("key-mainnet", key_address(1), AddressNetwork::Mainnet),
        words_case("key-testnet", key_address(1), AddressNetwork::Testnet),
        words_case(
            "key-development",
            key_address(1),
            AddressNetwork::Development,
        ),
        words_case("other-key-mainnet", key_address(2), AddressNetwork::Mainnet),
        words_case(
            "zero-commitment",
            Address::new(SpendLock::key_mldsa65([0; 40]).unwrap()),
            AddressNetwork::Mainnet,
        ),
        words_case(
            "full-commitment",
            Address::new(SpendLock::key_mldsa65([0xff; 40]).unwrap()),
            AddressNetwork::Development,
        ),
        words_case(
            "threshold-2-of-3",
            threshold_address(),
            AddressNetwork::Testnet,
        ),
    ];
    pinned(
        "address-words-v1.json",
        &json!({
            "scheme": "TRAI_ADDRESS_WORDS_V1",
            "version": 1,
            "word_count": 6,
            "word_list_sha256": hex::encode(Sha256::digest(list.as_bytes())),
            "cases": cases,
        }),
    );
}

struct Signed {
    seed: u8,
    network: AddressNetwork,
    challenge: [u8; 32],
    context: &'static [u8],
}

fn document(signed: &Signed) -> AddressProofDocument {
    let key = key(signed.seed);
    let address = key_address(signed.seed);
    let message = address_proof_message(signed.network, &address, &signed.challenge, EXPIRES_AT);
    let signature = key
        .sign(&message.0, signed.context, [0x42; 32])
        .unwrap()
        .to_bytes();
    AddressProofDocument {
        kind: "tenrai-address-proof".to_owned(),
        version: 1,
        address: address.to_text(signed.network),
        challenge: hex::encode(signed.challenge),
        expires_at: EXPIRES_AT,
        public_key: hex::encode(key.public_key().to_bytes()),
        signature: hex::encode(signature),
    }
}

fn request_of(document: &AddressProofDocument) -> AddressProofRequest {
    AddressProofRequest {
        kind: "tenrai-address-proof-request".to_owned(),
        version: 1,
        address: document.address.clone(),
        challenge: document.challenge.clone(),
        expires_at: document.expires_at,
    }
}

fn outcome(document: &AddressProofDocument, now: u64) -> &'static str {
    match verify_address_proof(&document.to_proof().unwrap(), now) {
        Ok(()) => "valid",
        Err(AddressProofError::NotSingleKey) => "not-single-key",
        Err(AddressProofError::KeyMismatch) => "key-mismatch",
        Err(AddressProofError::Expired) => "expired",
        Err(AddressProofError::BadSignature) => "bad-signature",
    }
}

fn proof_case(name: &str, document: &AddressProofDocument, now: u64) -> Value {
    let proof = document.to_proof().unwrap();
    let message = address_proof_message(
        proof.network,
        &proof.address,
        &proof.challenge,
        proof.expires_at,
    );
    json!({
        "name": name,
        "request": request_of(document),
        "proof": document,
        "message": hex::encode(message.0),
        "now": now,
        "result": outcome(document, now),
    })
}

#[test]
fn address_proofs_match_the_pinned_vectors() {
    let mut challenge = [0; 32];
    for (index, byte) in challenge.iter_mut().enumerate() {
        *byte = u8::try_from(index).unwrap();
    }
    let signed = |seed, network, context| Signed {
        seed,
        network,
        challenge,
        context,
    };
    let mainnet = document(&signed(1, AddressNetwork::Mainnet, ADDRESS_PROOF_CONTEXT));
    let development = document(&signed(
        2,
        AddressNetwork::Development,
        ADDRESS_PROOF_CONTEXT,
    ));
    let mut changed_challenge = mainnet.clone();
    changed_challenge.challenge = "ff".repeat(32);
    let mut changed_network = mainnet.clone();
    changed_network.address = key_address(1).to_text(AddressNetwork::Testnet);
    let mut other_key = mainnet.clone();
    other_key.public_key = development.public_key.clone();
    let spend_context = document(&signed(1, AddressNetwork::Mainnet, SPEND_CONTEXT));
    let mut threshold = mainnet.clone();
    threshold.address = threshold_address().to_text(AddressNetwork::Mainnet);
    let cases = vec![
        proof_case("valid-mainnet", &mainnet, EXPIRES_AT - 600),
        proof_case("valid-at-expiry", &mainnet, EXPIRES_AT),
        proof_case("valid-development", &development, EXPIRES_AT - 1),
        proof_case("expired", &mainnet, EXPIRES_AT + 1),
        proof_case("challenge-changed", &changed_challenge, EXPIRES_AT - 600),
        proof_case("network-changed", &changed_network, EXPIRES_AT - 600),
        proof_case("key-of-another-address", &other_key, EXPIRES_AT - 600),
        proof_case("spend-context-signature", &spend_context, EXPIRES_AT - 600),
        proof_case("threshold-address", &threshold, EXPIRES_AT - 600),
    ];
    pinned(
        "address-proof-v1.json",
        &json!({
            "scheme": "TRAI_ADDRESS_PROOF_V1",
            "context": "TRAI/ADDRESS/PROOF/1",
            "version": 1,
            "cases": cases,
        }),
    );
}
