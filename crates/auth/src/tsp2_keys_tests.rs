use super::*;
use crate::MlKem768PublicKey;
use libcrux_ml_kem::mlkem768;
use sha3::{Digest, Sha3_256};

const VECTOR_PATH: &str = "../../protocol/test-vectors/tsp2-key-derivation.json";
/// The checked-in vector, built into the test so it runs wherever the test binary does.
const CHECKED_IN: &str = include_str!("../../../protocol/test-vectors/tsp2-key-derivation.json");
const ENTROPY: [u8; 32] = [0x11; 32];
const MAINNET: [u8; TSP2_CHAIN_ID_BYTES] = [0x31; TSP2_CHAIN_ID_BYTES];
const TESTNET: [u8; TSP2_CHAIN_ID_BYTES] = [0x32; TSP2_CHAIN_ID_BYTES];

fn root(passphrase: &str) -> WalletRoot {
    WalletRoot::new(&ENTROPY, passphrase).unwrap()
}

fn public_key_digest(key: &MlKem768PublicKey) -> String {
    hex::encode(Sha3_256::digest(key.as_bytes()))
}

fn registration_public_key(keys: &Tsp2AccountKeys) -> Vec<u8> {
    keys.registration_keygen_seed()
        .expand()
        .public_key()
        .as_bytes()
        .to_vec()
}

fn vector_entry(
    passphrase: &str,
    chain_id: &[u8; TSP2_CHAIN_ID_BYTES],
    account: u32,
) -> serde_json::Value {
    let keys = derive_tsp2_account_keys(&root(passphrase), chain_id, account).unwrap();
    serde_json::json!({
        "passphrase": passphrase,
        "chain_id": hex::encode(chain_id),
        "account": account,
        "ml_kem768_public_key_sha3_256": public_key_digest(keys.ml_kem_key_pair().public_key()),
        "owner_authorization_secret": hex::encode(keys.owner_authorization_secret()),
        "registration_public_key_sha3_256": hex::encode(Sha3_256::digest(registration_public_key(&keys))),
    })
}

/// Fixed vectors of the derivation: written with `TSP2_WRITE_VECTORS=1`, compared otherwise.
#[test]
fn derivation_vectors_are_reproducible() {
    let vector = serde_json::json!({
        "format": "tenrai-tsp2-key-derivation-test-vector-1",
        "derivation_version": TSP2_KEY_DERIVATION_VERSION,
        "entropy": hex::encode(ENTROPY),
        "entries": [
            vector_entry("", &MAINNET, 0),
            vector_entry("", &MAINNET, 1),
            vector_entry("", &TESTNET, 0),
            vector_entry("tenrai", &MAINNET, 0),
        ],
    });
    if std::env::var_os("TSP2_WRITE_VECTORS").is_some() {
        std::fs::write(
            VECTOR_PATH,
            serde_json::to_string_pretty(&vector).unwrap() + "\n",
        )
        .unwrap();
        return;
    }
    let expected: serde_json::Value = serde_json::from_str(CHECKED_IN).unwrap();
    assert_eq!(vector, expected);
}

#[test]
fn a_restored_wallet_derives_the_same_account() {
    let first = derive_tsp2_account_keys(&root(""), &MAINNET, 3).unwrap();
    let restored = derive_tsp2_account_keys(&root(""), &MAINNET, 3).unwrap();
    assert_eq!(
        first.ml_kem_key_pair().public_key(),
        restored.ml_kem_key_pair().public_key()
    );
    assert_eq!(
        first.owner_authorization_secret(),
        restored.owner_authorization_secret()
    );
    assert_eq!(
        registration_public_key(&first),
        registration_public_key(&restored)
    );
    let (ciphertext, shared) = first
        .ml_kem_key_pair()
        .public_key()
        .encapsulate(&mut rand_core::OsRng);
    assert_eq!(
        restored
            .ml_kem_key_pair()
            .decapsulate(&ciphertext)
            .test_bytes(),
        shared.test_bytes()
    );
}

#[test]
fn accounts_networks_and_passphrases_share_no_key() {
    let keys = [
        derive_tsp2_account_keys(&root(""), &MAINNET, 0).unwrap(),
        derive_tsp2_account_keys(&root(""), &MAINNET, 1).unwrap(),
        derive_tsp2_account_keys(&root(""), &TESTNET, 0).unwrap(),
        derive_tsp2_account_keys(&root("other"), &MAINNET, 0).unwrap(),
    ];
    for (index, left) in keys.iter().enumerate() {
        for right in &keys[index + 1..] {
            assert_ne!(
                left.ml_kem_key_pair().public_key(),
                right.ml_kem_key_pair().public_key()
            );
            assert_ne!(
                left.owner_authorization_secret(),
                right.owner_authorization_secret()
            );
            assert_ne!(
                registration_public_key(left),
                registration_public_key(right)
            );
        }
        assert_ne!(
            left.owner_authorization_secret(),
            &[0; TSP2_OWNER_SECRET_BYTES]
        );
    }
}

#[test]
fn another_accounts_key_opens_nothing() {
    let receiver = derive_tsp2_account_keys(&root(""), &MAINNET, 0).unwrap();
    let other = derive_tsp2_account_keys(&root(""), &MAINNET, 1).unwrap();
    let (ciphertext, shared) = receiver
        .ml_kem_key_pair()
        .public_key()
        .encapsulate(&mut rand_core::OsRng);
    assert_ne!(
        other
            .ml_kem_key_pair()
            .decapsulate(&ciphertext)
            .test_bytes(),
        shared.test_bytes()
    );
    let mut changed = *ciphertext.as_bytes();
    changed[0] ^= 1;
    let changed = crate::MlKem768Ciphertext::try_from_slice(&changed).unwrap();
    assert_ne!(
        receiver
            .ml_kem_key_pair()
            .decapsulate(&changed)
            .test_bytes(),
        shared.test_bytes(),
        "implicit rejection"
    );
}

#[test]
fn the_ml_kem_key_is_fips_203_keygen_internal_of_the_derived_seed() {
    let wallet = root("");
    let keys = derive_tsp2_account_keys(&wallet, &MAINNET, 0).unwrap();
    let secret = wallet
        .hardened_secret(&[TSP2_PURPOSE, TENRAI_COIN_TYPE, 0])
        .unwrap();
    let mut seed = [0; ML_KEM_SEED_BYTES];
    expand(&secret, &MAINNET, 0, ML_KEM_LABEL, &mut seed);
    let pair = mlkem768::generate_key_pair(seed);
    let encapsulation_key = pair.pk();
    assert_eq!(
        encapsulation_key,
        keys.ml_kem_key_pair().public_key().as_bytes()
    );
    // FIPS 203 Algorithm 16: dk = dk_PKE || ek || H(ek) || z, with z the second half of the seed.
    let decapsulation_key = pair.sk();
    assert_eq!(decapsulation_key.len(), 2400);
    assert_eq!(&decapsulation_key[1152..2336], encapsulation_key);
    assert_eq!(
        &decapsulation_key[2336..2368],
        Sha3_256::digest(encapsulation_key).as_slice()
    );
    assert_eq!(&decapsulation_key[2368..2400], &seed[32..]);
}

#[test]
fn accounts_beyond_the_hardened_range_are_refused() {
    assert_eq!(
        derive_tsp2_account_keys(&root(""), &MAINNET, HARDENED_COMPONENT_LIMIT).err(),
        Some(Mldsa65DerivationError::PathComponent)
    );
}
