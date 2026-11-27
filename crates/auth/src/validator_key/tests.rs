use super::*;

fn path() -> std::path::PathBuf {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("tenrai-validator-{stamp}.key"))
}

#[test]
fn a_validator_key_round_trips_without_exposing_its_seed() {
    let path = path();
    let seed = MlDsa65KeygenSeed::from_bytes([9; 32]);
    write_validator_key(&path, b"validator-password", &seed).unwrap();
    assert_ne!(std::fs::read(&path).unwrap(), seed.as_bytes());
    assert_eq!(
        read_validator_key(&path, b"validator-password")
            .unwrap()
            .as_bytes(),
        seed.as_bytes()
    );
    let _ = std::fs::remove_file(path);
}
