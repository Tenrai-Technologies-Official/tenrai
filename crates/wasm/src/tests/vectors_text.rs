use super::vectors::pin;
use crate::{text, vault};
use serde_json::{Value, json};
use tenrai_auth::MlDsa65KeygenSeed;
use tenrai_primitives::{Address, AddressNetwork, sha384_domain_hash};

const NETWORKS: [(&str, AddressNetwork); 3] = [
    ("mainnet", AddressNetwork::Mainnet),
    ("testnet", AddressNetwork::Testnet),
    ("development", AddressNetwork::Development),
];

fn outcome<T: ToString, E: std::fmt::Debug>(result: Result<T, E>) -> Value {
    match result {
        Ok(value) => json!({ "ok": value.to_string() }),
        Err(error) => json!({ "error": format!("{error:?}") }),
    }
}

#[test]
fn addresses_match_the_pinned_vectors() {
    let keys: Vec<Value> = [0x11_u8, 0x22, 0x33]
        .into_iter()
        .map(|marker| {
            let public_key = MlDsa65KeygenSeed::from_bytes([marker; 32]).public_key();
            let address = Address::from_mldsa65_public_key(public_key.as_bytes());
            let mut entry = json!({
                "keygen_seed": hex::encode([marker; 32]),
                "public_key": hex::encode(public_key.as_bytes()),
                "lock": hex::encode(address.lock().as_bytes()),
            });
            for (name, network) in NETWORKS {
                entry[name] = json!({ "address": address.to_text(network), "payment_uri": address.to_payment_uri(network) });
            }
            entry
        })
        .collect();
    let mut burn = json!({ "lock": hex::encode(Address::BURN.lock().as_bytes()) });
    for (name, network) in NETWORKS {
        burn[name] = json!(Address::BURN.to_text(network));
    }

    let alice = Address::from_mldsa65_public_key(
        MlDsa65KeygenSeed::from_bytes([0x11; 32])
            .public_key()
            .as_bytes(),
    );
    let mainnet = alice.to_text(AddressNetwork::Mainnet);
    let mut flipped = mainnet.clone();
    let last = if flipped.ends_with('q') { 'p' } else { 'q' };
    flipped.pop();
    flipped.push(last);
    let address_cases = [
        ("valid", mainnet.clone(), AddressNetwork::Mainnet),
        (
            "upper-case",
            mainnet.to_uppercase(),
            AddressNetwork::Mainnet,
        ),
        ("checksum", flipped, AddressNetwork::Mainnet),
        (
            "other-network",
            alice.to_text(AddressNetwork::Testnet),
            AddressNetwork::Mainnet,
        ),
        ("empty", String::new(), AddressNetwork::Mainnet),
    ];
    let invalid_addresses: Vec<Value> = address_cases
        .into_iter()
        .map(|(name, input, network)| {
            json!({
                "name": name,
                "input": input,
                "network": format!("{network:?}").to_lowercase(),
                "result": outcome(Address::parse_for_network(&input, network).map(|address| address.to_text(network))),
            })
        })
        .collect();
    let uri_cases = [
        ("valid", alice.to_payment_uri(AddressNetwork::Mainnet)),
        (
            "query",
            format!("{}?amount=1", alice.to_payment_uri(AddressNetwork::Mainnet)),
        ),
        ("scheme-of-another-network", format!("trai-test:{mainnet}")),
        ("no-scheme", mainnet.clone()),
    ];
    let payment_uris: Vec<Value> = uri_cases
        .into_iter()
        .map(|(name, input)| {
            json!({
                "name": name,
                "input": input,
                "result": outcome(
                    Address::parse_payment_uri_for_network(&input, AddressNetwork::Mainnet)
                        .map(|address| address.to_text(AddressNetwork::Mainnet)),
                ),
            })
        })
        .collect();
    pin(
        "address-v1.json",
        &json!({
            "version": 1,
            "description": "ML-DSA-65 keys, their 41-byte spend locks, addresses and payment URIs on every network, the burn address, and inputs a parser must refuse. Errors are named as the Rust parser names them.",
            "keys": keys,
            "burn": burn,
            "parse_address": invalid_addresses,
            "parse_payment_uri": payment_uris,
        }),
    );
}

#[test]
fn amounts_match_the_pinned_vectors() {
    let parse: Vec<Value> = [
        "1",
        "0",
        "12.5",
        "0.00000001",
        "21000000.12345678",
        "1.",
        ".5",
        "1.000000001",
        "-1",
        "1e3",
        " 1",
        "01",
        "1,5",
        "340282366920938463463374607431768211455",
    ]
    .into_iter()
    .map(|input| json!({ "input": input, "result": outcome(text::parse_amount(input)) }))
    .collect();
    let format: Vec<Value> = [
        "0",
        "1",
        "100000000",
        "1250000000",
        "2100000012345678",
        "007",
    ]
    .into_iter()
    .map(|input| json!({ "atoms": input, "result": outcome(text::format_amount(input)) }))
    .collect();
    pin(
        "amounts-v1.json",
        &json!({
            "version": 1,
            "description": "TRAI amounts as text and atoms: 8 decimals, no sign, no exponent, no leading zeros, no rounding.",
            "parse": parse,
            "format": format,
        }),
    );
}

#[test]
fn wallet_files_match_the_pinned_vectors() {
    let file = hex::decode(concat!(
        "5452414953454544310100467c2384c383e6ff553a1fa91e1aa5dea7fcf9d76b6cf21187c3ebd057471b7a",
        "488f22d3145c0f65300000008bf94514ae6ce2b29b99336ae8ac3eebb879804b7d126c1a57729164d40eeb",
        "bd292761afb0eed97144f9f55e19b4a376",
    ))
    .unwrap();
    let mut changed = file.clone();
    changed[60] ^= 1;
    let open = |bytes: &[u8], password: &str| match vault::open(bytes, password.as_bytes()) {
        Ok(entropy) => json!({ "ok": hex::encode(entropy) }),
        Err(error) => json!({ "error": format!("{error:?}") }),
    };
    pin(
        "wallet-file-v1.json",
        &json!({
            "version": 1,
            "description": "TRAISEED1 wallet files, protocol/wallet-file-v1.md: Argon2id (65536 KiB, 3 passes, 1 lane) and XChaCha20-Poly1305 with bytes 0..55 as associated data.",
            "file": hex::encode(&file),
            "cases": [
                { "name": "right-password", "password": "correct horse battery staple", "result": open(&file, "correct horse battery staple") },
                { "name": "wrong-password", "password": "correct horse battery stapler", "result": open(&file, "correct horse battery stapler") },
                { "name": "changed-byte-60", "password": "correct horse battery staple", "file": hex::encode(&changed), "result": open(&changed, "correct horse battery staple") },
            ],
        }),
    );
}

#[test]
fn domain_hashes_match_the_pinned_vectors() {
    let cases: [(&str, Vec<&[u8]>); 5] = [
        ("TRAI_EXAMPLE_V1", vec![]),
        ("TRAI_EXAMPLE_V1", vec![b""]),
        ("TRAI_EXAMPLE_V1", vec![b"a", b"b"]),
        ("TRAI_EXAMPLE_V1", vec![b"ab"]),
        ("TRAI_EXAMPLE_V1A", vec![b"b"]),
    ];
    let hashes: Vec<Value> = cases
        .iter()
        .map(|(domain, fields)| {
            json!({
                "domain": domain,
                "fields": fields.iter().map(hex::encode).collect::<Vec<_>>(),
                "sha384": sha384_domain_hash(domain.as_bytes(), fields).to_hex(),
            })
        })
        .collect();
    pin(
        "domain-hash-v1.json",
        &json!({
            "version": 1,
            "description": "SHA-384 over u16_be(len(domain)) || domain || u64_be(field count) || for each field u64_be(len) || field, protocol/traidag-commitments-v1.md.",
            "cases": hashes,
        }),
    );
}
