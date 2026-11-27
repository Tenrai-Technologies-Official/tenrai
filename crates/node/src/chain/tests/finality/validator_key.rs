use super::*;
use crate::chain::engine::tests::{directory, manifest};
use std::io::Write;
use tenrai_auth::{MlDsa65KeygenSeed, write_validator_key};

const PASSWORD: &[u8] = b"validator-password";

fn password_file(label: &str) -> std::path::PathBuf {
    let path = directory(label).with_extension("password");
    let mut file = tenrai_platform::create_private_file(&path).unwrap();
    file.write_all(&[PASSWORD, b"\n"].concat()).unwrap();
    file.sync_all().unwrap();
    path
}

fn key_file(label: &str, seed: [u8; 32]) -> std::path::PathBuf {
    let path = directory(label).with_extension("key");
    write_validator_key(&path, PASSWORD, &MlDsa65KeygenSeed::from_bytes(seed)).unwrap();
    path
}

#[test]
fn a_matching_key_file_selects_the_only_active_seat() {
    let store = directory("validator-key-store");
    let key = key_file("validator-key", [0x44; 32]);
    let password = password_file("validator-key-password");
    let chain = ChainStore::open(&store, &manifest()).unwrap();

    let seat = load_validator_seat(&chain, &key, &password).unwrap();
    assert_eq!(seat.signer_index, 0);
    assert_eq!(seat.seed.as_bytes(), &[0x44; 32]);

    drop(chain);
    let _ = std::fs::remove_file(key);
    let _ = std::fs::remove_file(password);
    let _ = std::fs::remove_dir_all(store);
}

#[test]
fn a_non_member_key_file_is_rejected() {
    let store = directory("validator-key-non-member-store");
    let key = key_file("validator-key-non-member", [0x45; 32]);
    let password = password_file("validator-key-non-member-password");
    let chain = ChainStore::open(&store, &manifest()).unwrap();

    assert!(matches!(
        load_validator_seat(&chain, &key, &password),
        Err(ValidatorKeyError::NoActiveSeat)
    ));

    drop(chain);
    let _ = std::fs::remove_file(key);
    let _ = std::fs::remove_file(password);
    let _ = std::fs::remove_dir_all(store);
}

#[test]
fn a_validator_key_file_has_a_bounded_size() {
    let key = directory("validator-key-length").with_extension("key");
    let password = password_file("validator-key-length-password");
    let mut file = tenrai_platform::create_private_file(&key).unwrap();
    file.write_all(&[0x44; 1_025]).unwrap();
    drop(file);

    assert!(matches!(
        load_validator_seed(&key, &password),
        Err(ValidatorKeyError::Length {
            name: "validator key file",
            maximum: 1_024,
            actual: 1_025,
        })
    ));

    let _ = std::fs::remove_file(key);
    let _ = std::fs::remove_file(password);
}

#[test]
fn a_wrong_validator_password_does_not_load_a_seat() {
    let key = key_file("validator-key-password-check", [0x44; 32]);
    let password = password_file("validator-key-password-check-password");
    std::fs::write(&password, b"another-validator-password\n").unwrap();

    assert!(matches!(
        load_validator_seed(&key, &password),
        Err(ValidatorKeyError::Key(_))
    ));

    let _ = std::fs::remove_file(key);
    let _ = std::fs::remove_file(password);
}
