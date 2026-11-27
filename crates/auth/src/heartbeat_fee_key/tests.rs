use super::*;

fn path() -> std::path::PathBuf {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("tenrai-heartbeat-fee-{stamp}.key"))
}

#[test]
fn a_heartbeat_fee_key_has_a_distinct_format() {
    let path = path();
    let seed = MlDsa65KeygenSeed::from_bytes([8; 32]);
    write_heartbeat_fee_key(&path, b"heartbeat-password", &seed).unwrap();
    assert_eq!(
        read_heartbeat_fee_key(&path, b"heartbeat-password")
            .unwrap()
            .as_bytes(),
        seed.as_bytes()
    );
    assert!(crate::read_validator_key(&path, b"heartbeat-password").is_err());
    let _ = std::fs::remove_file(path);
}
