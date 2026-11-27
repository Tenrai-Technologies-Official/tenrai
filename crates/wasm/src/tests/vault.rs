use crate::{error::ApiError, hd, vault};

const PASSWORD: &[u8] = b"correct horse battery staple";

#[test]
fn a_wallet_file_opens_to_the_same_wallet() {
    let sealed = vault::seal(&[0; 32], PASSWORD).unwrap();
    assert!(sealed.starts_with(b"TRAISEED1"));
    let entropy = vault::open(&sealed, PASSWORD).unwrap();
    let root = hd::wallet_root(&entropy, "").unwrap();
    assert_eq!(hd::wallet_fingerprint(&root).unwrap(), "TRAI-5442-0D83");
    assert_ne!(vault::seal(&[0; 32], PASSWORD).unwrap(), sealed);
}

#[test]
fn a_wallet_file_refuses_wrong_passwords_and_other_files() {
    let sealed = vault::seal(&[3; 32], PASSWORD).unwrap();
    assert_eq!(
        vault::open(&sealed, b"another long password"),
        Err(ApiError::Unlock)
    );
    let mut modified = sealed.clone();
    *modified.last_mut().unwrap() ^= 1;
    assert_eq!(vault::open(&modified, PASSWORD), Err(ApiError::Unlock));
    assert_eq!(
        vault::open(b"not a wallet file", PASSWORD),
        Err(ApiError::WalletFile)
    );
    assert_eq!(
        vault::open(&sealed[..100], PASSWORD),
        Err(ApiError::WalletFile)
    );
}

#[test]
fn a_wallet_file_needs_a_long_password_and_whole_entropy() {
    assert_eq!(vault::seal(&[3; 32], b"too short"), Err(ApiError::Vault));
    assert_eq!(vault::seal(&[3; 16], PASSWORD), Err(ApiError::Mnemonic));
}

#[test]
fn the_word_list_is_the_english_recovery_list() {
    let list = hd::mnemonic_word_list();
    let words = list.split(' ').collect::<Vec<_>>();
    assert_eq!(words.len(), 2_048);
    assert_eq!((words[0], words[2_047]), ("abandon", "zoo"));
}
