use super::*;

fn root(entropy: &[u8], passphrase: &str) -> WalletRoot {
    WalletRoot::new(entropy, passphrase).unwrap()
}

#[test]
fn deterministic_paths_are_separated() {
    let entropy = [7_u8; ML_DSA65_KEYGEN_SEED_BYTES];
    let receive = Mldsa65DerivationPath::new(0, 0, 0).unwrap();
    let change = Mldsa65DerivationPath::new(0, 1, 0).unwrap();
    let next = Mldsa65DerivationPath::new(0, 0, 1).unwrap();

    let root = root(&entropy, "");
    let first = derive_mldsa65_keygen_seed(&root, receive).unwrap();
    let repeat = derive_mldsa65_keygen_seed(&root, receive).unwrap();
    let changed = derive_mldsa65_keygen_seed(&root, change).unwrap();
    let advanced = derive_mldsa65_keygen_seed(&root, next).unwrap();
    assert_eq!(first.as_bytes(), repeat.as_bytes());
    assert_ne!(first.as_bytes(), changed.as_bytes());
    assert_ne!(first.as_bytes(), advanced.as_bytes());
}

#[test]
fn passphrase_changes_every_derived_key() {
    let entropy = [7_u8; ML_DSA65_KEYGEN_SEED_BYTES];
    let path = Mldsa65DerivationPath::new(0, 0, 0).unwrap();

    let bare = derive_mldsa65_keygen_seed(&root(&entropy, ""), path).unwrap();
    let guarded = derive_mldsa65_keygen_seed(&root(&entropy, "correct horse"), path).unwrap();
    let other = derive_mldsa65_keygen_seed(&root(&entropy, "correct horsf"), path).unwrap();

    assert_ne!(bare.as_bytes(), guarded.as_bytes());
    assert_ne!(guarded.as_bytes(), other.as_bytes());
}

#[test]
fn unicode_forms_of_one_passphrase_agree() {
    let entropy = [5_u8; ML_DSA65_KEYGEN_SEED_BYTES];
    let path = Mldsa65DerivationPath::new(0, 0, 0).unwrap();
    let composed = "na\u{ef}ve";
    let decomposed = "nai\u{308}ve";
    assert_ne!(composed, decomposed);

    let first = derive_mldsa65_keygen_seed(&root(&entropy, composed), path).unwrap();
    let second = derive_mldsa65_keygen_seed(&root(&entropy, decomposed), path).unwrap();
    assert_eq!(first.as_bytes(), second.as_bytes());
}

#[test]
fn the_same_passphrase_reproduces_the_same_wallet() {
    let entropy = [3_u8; ML_DSA65_KEYGEN_SEED_BYTES];
    let path = Mldsa65DerivationPath::new(0, 0, 0).unwrap();

    let first = derive_mldsa65_keygen_seed(&root(&entropy, "shared secret"), path).unwrap();
    let second = derive_mldsa65_keygen_seed(&root(&entropy, "shared secret"), path).unwrap();
    assert_eq!(first.as_bytes(), second.as_bytes());
}

#[test]
fn entropy_still_separates_wallets_under_one_passphrase() {
    let path = Mldsa65DerivationPath::new(0, 0, 0).unwrap();
    let first =
        derive_mldsa65_keygen_seed(&root(&[1_u8; ML_DSA65_KEYGEN_SEED_BYTES], "same"), path)
            .unwrap();
    let second =
        derive_mldsa65_keygen_seed(&root(&[2_u8; ML_DSA65_KEYGEN_SEED_BYTES], "same"), path)
            .unwrap();
    assert_ne!(first.as_bytes(), second.as_bytes());
}

#[test]
fn invalid_entropy_and_passphrase_lengths_are_rejected() {
    assert_eq!(
        WalletRoot::new(&[0; 31], "").err(),
        Some(Mldsa65DerivationError::EntropyLength)
    );
    assert_eq!(
        WalletRoot::new(&[0; 16], "").err(),
        Some(Mldsa65DerivationError::EntropyLength)
    );
    assert_eq!(
        WalletRoot::new(
            &[0; ML_DSA65_KEYGEN_SEED_BYTES],
            &"x".repeat(MAX_PASSPHRASE_BYTES + 1)
        )
        .err(),
        Some(Mldsa65DerivationError::PassphraseLength)
    );
    assert!(
        WalletRoot::new(
            &[0; ML_DSA65_KEYGEN_SEED_BYTES],
            &"x".repeat(MAX_PASSPHRASE_BYTES)
        )
        .is_ok()
    );
}

#[test]
fn invalid_path_values_are_rejected() {
    assert_eq!(
        Mldsa65DerivationPath::new(HARDENED_COMPONENT_LIMIT, 0, 0),
        Err(Mldsa65DerivationError::PathComponent)
    );
    assert_eq!(
        Mldsa65DerivationPath::new(0, 2, 0),
        Err(Mldsa65DerivationError::Branch)
    );
}
