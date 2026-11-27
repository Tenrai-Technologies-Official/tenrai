use super::*;

fn phrase() -> String {
    Mnemonic::from_entropy_in(Language::English, &[0; 32])
        .unwrap()
        .to_string()
}

#[test]
fn hardened_paths_are_stable_and_separated() {
    let entropy = entropy_from_phrase(&phrase()).unwrap();
    let root = wallet_root(&entropy, "").unwrap();
    let receive = keygen_seed_from_root(&root, DerivationPath::DEFAULT).unwrap();
    let same = keygen_seed_from_root(&root, DerivationPath::DEFAULT).unwrap();
    let change = keygen_seed_from_root(
        &root,
        DerivationPath::new(0, AddressBranch::Change, 0).unwrap(),
    )
    .unwrap();
    let next = keygen_seed_from_root(
        &root,
        DerivationPath::new(0, AddressBranch::Receive, 1).unwrap(),
    )
    .unwrap();

    assert_eq!(receive.as_bytes(), same.as_bytes());
    assert_ne!(receive.as_bytes(), change.as_bytes());
    assert_ne!(receive.as_bytes(), next.as_bytes());
    assert!(DerivationPath::new(HARDENED_INDEX, AddressBranch::Receive, 0).is_err());
    assert!(DerivationPath::new(0, AddressBranch::Receive, HARDENED_INDEX).is_err());
}

#[test]
fn a_passphrase_selects_a_different_wallet() {
    let entropy = entropy_from_phrase(&phrase()).unwrap();
    let bare = keygen_seed_from_root(&wallet_root(&entropy, "").unwrap(), DerivationPath::DEFAULT)
        .unwrap();
    let guarded = keygen_seed_from_root(
        &wallet_root(&entropy, "duress").unwrap(),
        DerivationPath::DEFAULT,
    )
    .unwrap();
    assert_ne!(bare.as_bytes(), guarded.as_bytes());
}

#[test]
fn only_english_twenty_four_word_phrases_are_accepted() {
    let phrase = phrase();
    assert_eq!(
        phrase_from_entropy(&entropy_from_phrase(&phrase).unwrap())
            .unwrap()
            .as_str(),
        phrase
    );
    assert!(entropy_from_phrase(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
    )
    .is_err());
    assert!(MnemonicWords::from_word_count(12).is_err());
}
