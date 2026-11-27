use super::*;
use std::{
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT: AtomicU64 = AtomicU64::new(0);

fn file(contents: &[u8]) -> PathBuf {
    let serial = NEXT.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("tenrai-secret-{}-{serial}", std::process::id()));
    std::fs::write(&path, contents).unwrap();
    path
}

#[test]
fn a_trailing_newline_is_not_part_of_a_password() {
    let path = file(b"correct horse battery staple\r\n");
    assert_eq!(
        password_file(&path).unwrap().as_slice(),
        b"correct horse battery staple"
    );
    let _ = std::fs::remove_file(path);
}

#[test]
fn empty_or_oversized_secret_files_are_refused() {
    let empty = file(b"\n");
    assert!(password_file(&empty).is_err());
    let large = file(&[b'a'; 5_000]);
    assert!(password_file(&large).is_err());
    assert!(passphrase(Some(&large)).is_err());
    let blank = file(b"   \n");
    assert!(mnemonic(&blank).is_err());
    for path in [empty, large, blank] {
        let _ = std::fs::remove_file(path);
    }
}

#[test]
fn a_missing_passphrase_file_means_no_passphrase() {
    assert_eq!(passphrase(None).unwrap().as_str(), "");
    let path = file("mein geheimnis\n".as_bytes());
    assert_eq!(passphrase(Some(&path)).unwrap().as_str(), "mein geheimnis");
    let _ = std::fs::remove_file(path);
}

#[test]
fn the_password_beside_a_wallet_opens_it_unattended() {
    let wallet = file(b"sealed");
    assert!(stored_password(&wallet).unwrap().is_none());
    let stored = home::beside(&wallet, PASSWORD_SUFFIX);
    std::fs::write(&stored, b"kept beside the wallet\n").unwrap();
    assert_eq!(
        stored_password(&wallet).unwrap().unwrap().as_slice(),
        b"kept beside the wallet"
    );
    for path in [wallet, stored] {
        let _ = std::fs::remove_file(path);
    }
}
