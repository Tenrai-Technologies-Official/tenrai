use super::*;

const FORMAT: SealedSecretFormat = SealedSecretFormat::new(b"TRAITEST1", 32, 512);

fn path(label: &str) -> std::path::PathBuf {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("tenrai-{label}-{stamp}.secret"))
}

#[test]
fn a_secret_round_trips_and_authenticates_its_header() {
    let path = path("sealed-secret");
    write_new(&path, b"validator-password", FORMAT, &[7; 32]).unwrap();
    assert_eq!(
        &*read(&path, b"validator-password", FORMAT).unwrap(),
        &[7; 32]
    );

    let mut bytes = std::fs::read(&path).unwrap();
    bytes[0] ^= 1;
    std::fs::write(&path, bytes).unwrap();
    assert!(matches!(
        read(&path, b"validator-password", FORMAT),
        Err(SealedSecretError::Malformed)
    ));
    let _ = std::fs::remove_file(path);
}

#[test]
fn a_wallet_seed_file_opens_from_bytes() {
    let sealed = seal(b"wallet-password", WALLET_SEED_FORMAT, &[9; 32]).unwrap();
    assert!(sealed.starts_with(b"TRAISEED1"));
    assert_eq!(sealed.len(), 103);
    assert_eq!(
        &*open(&sealed, b"wallet-password", WALLET_SEED_FORMAT).unwrap(),
        &[9; 32]
    );
    assert!(matches!(
        open(&sealed, b"other-password", WALLET_SEED_FORMAT),
        Err(SealedSecretError::Unlock)
    ));
    assert!(matches!(
        open(&sealed, b"wallet-password", FORMAT),
        Err(SealedSecretError::Malformed)
    ));
    assert!(matches!(
        open(&sealed[..102], b"wallet-password", WALLET_SEED_FORMAT),
        Err(SealedSecretError::Malformed)
    ));
}

#[test]
fn a_wrong_password_does_not_open_a_secret() {
    let path = path("sealed-secret-password");
    write_new(&path, b"validator-password", FORMAT, &[8; 32]).unwrap();
    assert!(matches!(
        read(&path, b"another-password", FORMAT),
        Err(SealedSecretError::Unlock)
    ));
    let _ = std::fs::remove_file(path);
}
