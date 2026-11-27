use super::*;
use bip39::{Language, Mnemonic};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_PATH: AtomicU64 = AtomicU64::new(0);

fn temp_path(label: &str) -> std::path::PathBuf {
    let sequence = NEXT_PATH.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "tenrai-wallet-{label}-{}-{sequence}",
        std::process::id()
    ))
}

fn phrase() -> String {
    Mnemonic::from_entropy_in(Language::English, &[0; 32])
        .unwrap()
        .to_string()
}

#[test]
fn encrypted_seed_wallet_reopens_with_the_same_address() {
    let file = temp_path("reopen");
    let created = Wallet::create(
        &file,
        b"correct horse battery staple",
        MnemonicWords::TwentyFour,
        "",
    )
    .unwrap();
    let phrase = created.recovery_phrase().to_owned();
    assert_eq!(phrase.split_whitespace().count(), 24);
    let destination = created.wallet.address();
    let address = created.wallet.address_text(AddressNetwork::Development);
    assert_eq!(
        Address::parse_for_network(&address, AddressNetwork::Development),
        Ok(destination)
    );
    drop(created);
    let reopened = Wallet::open(&file, b"correct horse battery staple")
        .unwrap()
        .unlock("")
        .unwrap();
    assert_eq!(reopened.address_text(AddressNetwork::Development), address);
    assert_eq!(reopened.recovery_phrase().unwrap().as_str(), phrase);
    assert!(matches!(
        Wallet::open(&file, b"wrong"),
        Err(WalletError::Unlock)
    ));
    let _ = std::fs::remove_file(file);
}

#[test]
fn mnemonic_import_uses_the_same_deterministic_wallet() {
    let phrase = phrase();
    let first = temp_path("import-first");
    let second = temp_path("import-second");
    let wallet =
        Wallet::import_mnemonic(&first, b"correct horse battery staple", &phrase, "").unwrap();
    let expected = wallet.address();
    drop(wallet);
    let recovered =
        Wallet::import_mnemonic(&second, b"correct horse battery staple", &phrase, "").unwrap();
    assert_eq!(recovered.address(), expected);
    let _ = std::fs::remove_file(first);
    let _ = std::fs::remove_file(second);
}

#[test]
fn derived_addresses_are_stable_and_separated_by_path() {
    let phrase = phrase();
    let first = temp_path("derived-first");
    let second = temp_path("derived-second");
    let wallet =
        Wallet::import_mnemonic(&first, b"correct horse battery staple", &phrase, "").unwrap();
    let receive = wallet
        .address_at(DerivationPath::new(4, AddressBranch::Receive, 7).unwrap())
        .unwrap();
    let change = wallet
        .address_at(DerivationPath::new(4, AddressBranch::Change, 7).unwrap())
        .unwrap();
    let restored =
        Wallet::import_mnemonic(&second, b"correct horse battery staple", &phrase, "").unwrap();

    assert_ne!(receive, change);
    assert_eq!(
        restored
            .address_at(DerivationPath::new(4, AddressBranch::Receive, 7).unwrap())
            .unwrap(),
        receive
    );
    let _ = std::fs::remove_file(first);
    let _ = std::fs::remove_file(second);
}

#[test]
fn vault_rejects_tampering_and_unknown_envelopes() {
    let file = temp_path("tamper");
    let created = Wallet::create(
        &file,
        b"correct horse battery staple",
        MnemonicWords::TwentyFour,
        "",
    )
    .unwrap();
    drop(created);
    let mut bytes = std::fs::read(&file).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    std::fs::write(&file, bytes).unwrap();
    assert!(matches!(
        Wallet::open(&file, b"correct horse battery staple"),
        Err(WalletError::Unlock)
    ));
    let _ = std::fs::remove_file(file);

    assert!(matches!(
        Wallet::import_vault(
            temp_path("unknown"),
            b"not-a-tenrai-seed-vault",
            b"correct horse battery staple",
            ""
        ),
        Err(WalletError::Malformed)
    ));
}

#[test]
fn a_wallet_file_moves_between_wallets() {
    let password = b"correct horse battery staple";
    let original = temp_path("export-source");
    let copy = temp_path("export-copy");
    let wallet = Wallet::import_mnemonic(&original, password, &phrase(), "").unwrap();
    wallet.export_vault(&copy, password).unwrap();
    let sealed = std::fs::read(&copy).unwrap();
    assert!(sealed.starts_with(b"TRAISEED1"));

    let restored = temp_path("export-restored");
    let imported = Wallet::import_vault(&restored, &sealed, password, "").unwrap();
    assert_eq!(imported.address(), wallet.address());
    assert!(matches!(
        Wallet::import_vault(
            temp_path("export-wrong"),
            &sealed,
            b"another long password",
            ""
        ),
        Err(WalletError::Unlock)
    ));

    let browser = sealed_secret::seal(password, WALLET_SEED_FORMAT, &[0; 32]).unwrap();
    let from_browser = temp_path("export-browser");
    let imported = Wallet::import_vault(&from_browser, &browser, password, "").unwrap();
    assert_eq!(imported.fingerprint(), "TRAI-5442-0D83");
    for file in [original, copy, restored, from_browser] {
        let _ = std::fs::remove_file(file);
    }
}

#[test]
fn the_pinned_wallet_file_still_opens() {
    let sealed = hex::decode(concat!(
        "5452414953454544310100467c2384c383e6ff553a1fa91e1aa5dea7fcf9d76b6cf21187c3ebd057471b7a",
        "488f22d3145c0f65300000008bf94514ae6ce2b29b99336ae8ac3eebb879804b7d126c1a57729164d40eeb",
        "bd292761afb0eed97144f9f55e19b4a376"
    ))
    .unwrap();
    let file = temp_path("pinned");
    let wallet = Wallet::import_vault(&file, &sealed, b"correct horse battery staple", "").unwrap();
    assert_eq!(wallet.fingerprint(), "TRAI-5442-0D83");
    let _ = std::fs::remove_file(file);
}

#[test]
fn a_recovery_phrase_names_the_wrong_word_and_accepts_commas() {
    let password = b"correct horse battery staple";
    let words = phrase();
    let with_commas = words.replace(' ', ", ").to_uppercase();
    let file = temp_path("commas");
    let wallet = Wallet::import_mnemonic(&file, password, &with_commas, "").unwrap();
    assert_eq!(wallet.fingerprint(), "TRAI-5442-0D83");
    let _ = std::fs::remove_file(file);

    let typo = words.replacen("abandon", "abandn", 1);
    assert!(matches!(
        Wallet::import_mnemonic(temp_path("typo"), password, &typo, ""),
        Err(WalletError::UnknownWord(1))
    ));
    let swapped = words.replacen("abandon", "art", 1);
    assert!(matches!(
        Wallet::import_mnemonic(temp_path("swapped"), password, &swapped, ""),
        Err(WalletError::Checksum)
    ));
}

#[test]
fn new_wallet_rejects_short_passwords_without_creating_a_file() {
    let file = temp_path("password");
    assert!(matches!(
        Wallet::create(&file, b"too short", MnemonicWords::TwentyFour, ""),
        Err(WalletError::WeakPassword)
    ));
    assert!(!file.exists());
}

#[cfg(unix)]
#[test]
fn new_wallet_files_are_not_group_or_world_readable() {
    use std::os::unix::fs::PermissionsExt;

    let file = temp_path("mode");
    Wallet::create(
        &file,
        b"correct horse battery staple",
        MnemonicWords::TwentyFour,
        "",
    )
    .unwrap();
    let mode = std::fs::metadata(&file).unwrap().permissions().mode();
    assert_eq!(mode & 0o077, 0);
    let _ = std::fs::remove_file(file);
}

#[test]
fn twelve_word_recovery_phrases_are_rejected() {
    let file = temp_path("twelve-words");
    assert!(matches!(
        Wallet::import_mnemonic(
            &file,
            b"correct horse battery staple",
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            "",
        ),
        Err(WalletError::Mnemonic)
    ));
    assert!(!file.exists());
}

#[test]
fn a_passphrase_selects_a_different_wallet_from_one_vault() {
    let file = temp_path("passphrase");
    let created = Wallet::create(
        &file,
        b"correct horse battery staple",
        MnemonicWords::TwentyFour,
        "duress",
    )
    .unwrap();
    let guarded = created.wallet.address_text(AddressNetwork::Development);
    let fingerprint = created.wallet.fingerprint();
    drop(created);

    let reopened = Wallet::open(&file, b"correct horse battery staple")
        .unwrap()
        .unlock("duress")
        .unwrap();
    assert_eq!(reopened.address_text(AddressNetwork::Development), guarded);
    assert_eq!(reopened.fingerprint(), fingerprint);

    let mistyped = Wallet::open(&file, b"correct horse battery staple")
        .unwrap()
        .unlock("duresss")
        .unwrap();
    assert_ne!(mistyped.address_text(AddressNetwork::Development), guarded);
    assert_ne!(mistyped.fingerprint(), fingerprint);

    let bare = Wallet::open(&file, b"correct horse battery staple")
        .unwrap()
        .unlock("")
        .unwrap();
    assert_ne!(bare.address_text(AddressNetwork::Development), guarded);

    let _ = std::fs::remove_file(file);
}

#[test]
fn oversized_passphrases_are_rejected() {
    let file = temp_path("passphrase-length");
    assert!(matches!(
        Wallet::create(
            &file,
            b"correct horse battery staple",
            MnemonicWords::TwentyFour,
            &"x".repeat(257),
        ),
        Err(WalletError::PassphraseLength)
    ));
    let _ = std::fs::remove_file(file);
}

#[test]
fn fingerprints_are_stable_and_formatted() {
    let file = temp_path("fingerprint");
    let created = Wallet::create(
        &file,
        b"correct horse battery staple",
        MnemonicWords::TwentyFour,
        "",
    )
    .unwrap();
    let fingerprint = created.wallet.fingerprint();
    assert_eq!(fingerprint.len(), 14);
    assert!(fingerprint.starts_with("TRAI-"));
    assert_eq!(created.wallet.fingerprint(), fingerprint);
    drop(created);
    let _ = std::fs::remove_file(file);
}

#[test]
fn vault_fingerprints_match_the_pinned_derivation_vectors() {
    for (passphrase, expected) in [
        ("", "TRAI-5442-0D83"),
        ("correct horse battery staple", "TRAI-14C1-A651"),
    ] {
        let file = temp_path("vector-fingerprint");
        let wallet = Wallet::import_mnemonic(
            &file,
            b"correct horse battery staple",
            &phrase(),
            passphrase,
        )
        .unwrap();
        assert_eq!(wallet.fingerprint(), expected);
        drop(wallet);
        let _ = std::fs::remove_file(file);
    }
}

#[test]
fn an_address_proof_speaks_for_the_derived_address_only() {
    let file = temp_path("address-proof");
    let wallet =
        Wallet::import_mnemonic(&file, b"correct horse battery staple", &phrase(), "").unwrap();
    let path = DerivationPath::new(0, AddressBranch::Receive, 4).unwrap();
    let proof = wallet
        .prove_address(path, AddressNetwork::Development, [7; 32], 5_000)
        .unwrap();
    assert_eq!(proof.address, wallet.address_at(path).unwrap());
    assert_eq!(tenrai_auth::verify_address_proof(&proof, 5_000), Ok(()));
    let mut other = proof;
    other.address = wallet.address();
    assert_eq!(
        tenrai_auth::verify_address_proof(&other, 0),
        Err(tenrai_auth::AddressProofError::KeyMismatch)
    );
    drop(wallet);
    let _ = std::fs::remove_file(file);
}
