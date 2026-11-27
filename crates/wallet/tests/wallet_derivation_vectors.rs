use bip39::{Language, Mnemonic};
use sha2::{Digest, Sha384};
use std::{fs, path::PathBuf};
use tenrai_auth::{Mldsa65DerivationPath, WalletRoot, derive_mldsa65_keygen_seed};
use tenrai_primitives::{Address, AddressNetwork};

const VECTOR_VERSION: u8 = 1;
const FINGERPRINT_DOMAIN: &[u8] = b"TENRAI-HD-v1/WALLET-FINGERPRINT";

struct Case {
    name: &'static str,
    entropy: [u8; 32],
    passphrase: &'static str,
    account: u32,
    branch: u8,
    index: u32,
}

fn cases() -> Vec<Case> {
    vec![
        Case {
            name: "zero-entropy-no-passphrase",
            entropy: [0x00; 32],
            passphrase: "",
            account: 0,
            branch: 0,
            index: 0,
        },
        Case {
            name: "zero-entropy-ascii-passphrase",
            entropy: [0x00; 32],
            passphrase: "correct horse battery staple",
            account: 0,
            branch: 0,
            index: 0,
        },
        Case {
            name: "zero-entropy-nfkd-precomposed",
            entropy: [0x00; 32],
            passphrase: "na\u{ef}ve",
            account: 0,
            branch: 0,
            index: 0,
        },
        Case {
            name: "zero-entropy-nfkd-decomposed",
            entropy: [0x00; 32],
            passphrase: "nai\u{308}ve",
            account: 0,
            branch: 0,
            index: 0,
        },
        Case {
            name: "high-entropy-change-branch",
            entropy: [0xff; 32],
            passphrase: "duress",
            account: 3,
            branch: 1,
            index: 7,
        },
        Case {
            name: "mixed-entropy-deep-index",
            entropy: [0x5a; 32],
            passphrase: "\u{1f510} long passphrase with spaces",
            account: 1,
            branch: 0,
            index: 2_147_483_647,
        },
    ]
}

fn vector_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/wallet-derivation-v1.json")
}

fn fingerprint(public_key: &[u8]) -> String {
    let digest = Sha384::new()
        .chain_update(FINGERPRINT_DOMAIN)
        .chain_update(public_key)
        .finalize();
    let first = u16::from_be_bytes([digest[0], digest[1]]);
    let second = u16::from_be_bytes([digest[2], digest[3]]);
    format!("TRAI-{first:04X}-{second:04X}")
}

fn evaluate(case: &Case) -> serde_json::Value {
    let mnemonic = Mnemonic::from_entropy_in(Language::English, &case.entropy).unwrap();
    let root = WalletRoot::new(&case.entropy, case.passphrase).unwrap();
    let path = Mldsa65DerivationPath::new(case.account, case.branch, case.index).unwrap();
    let seed = derive_mldsa65_keygen_seed(&root, path).unwrap();
    let public_key = seed.public_key();

    let account_root = WalletRoot::new(&case.entropy, case.passphrase).unwrap();
    let default_path = Mldsa65DerivationPath::new(0, 0, 0).unwrap();
    let default_key = derive_mldsa65_keygen_seed(&account_root, default_path)
        .unwrap()
        .public_key();

    let address = Address::from_mldsa65_public_key(public_key.as_bytes());

    serde_json::json!({
        "name": case.name,
        "derivation": "TENRAI-HD-v1",
        "version": VECTOR_VERSION,
        "entropy": hex::encode(case.entropy),
        "mnemonic": mnemonic.to_string(),
        "passphrase": case.passphrase,
        "account": case.account,
        "branch": case.branch,
        "index": case.index,
        "keygen_seed": hex::encode(seed.as_bytes()),
        "public_key_sha384": hex::encode(Sha384::digest(public_key.as_bytes())),
        "address_development": address.to_text(AddressNetwork::Development),
        "fingerprint": fingerprint(default_key.as_bytes()),
    })
}

#[test]
fn wallet_derivation_matches_the_pinned_vectors() {
    let produced = serde_json::json!({
        "derivation": "TENRAI-HD-v1",
        "version": VECTOR_VERSION,
        "argon2": {
            "type": "Argon2id",
            "version": 19,
            "memory_kib": 65_536,
            "iterations": 3,
            "parallelism": 1,
            "output_bytes": 32,
            "salt_bytes": 16,
        },
        "normalisation": "NFKD",
        "cases": cases().iter().map(evaluate).collect::<Vec<_>>(),
    });

    let path = vector_path();
    if std::env::var_os("TENRAI_REGENERATE_VECTORS").is_some() {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(
            &path,
            format!("{}\n", serde_json::to_string_pretty(&produced).unwrap()),
        )
        .unwrap();
        return;
    }

    let stored: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(&path).expect("wallet derivation vectors are committed"),
    )
    .expect("wallet derivation vectors are valid JSON");

    assert_eq!(stored, produced, "TENRAI-HD-v1");
}

#[test]
fn nfkd_cases_agree_in_the_vectors() {
    let precomposed = evaluate(&cases()[2]);
    let decomposed = evaluate(&cases()[3]);
    assert_ne!(precomposed["passphrase"], decomposed["passphrase"]);
    assert_eq!(precomposed["keygen_seed"], decomposed["keygen_seed"]);
    assert_eq!(precomposed["fingerprint"], decomposed["fingerprint"]);
}

#[test]
fn an_empty_passphrase_differs_from_every_real_one() {
    let bare = evaluate(&cases()[0]);
    let guarded = evaluate(&cases()[1]);
    assert_ne!(bare["keygen_seed"], guarded["keygen_seed"]);
    assert_ne!(bare["fingerprint"], guarded["fingerprint"]);
}
