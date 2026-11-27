use super::*;
use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

fn directory() -> std::path::PathBuf {
    let suffix = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "tenrai-validator-overlay-endpoint-{}-{suffix}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

#[test]
fn prepared_endpoint_reuses_its_local_validator_identities() {
    let directory = directory();
    let routes = vec![
        "/ip4/198.51.100.7/tcp/28704".to_owned(),
        "/ip4/198.51.100.7/udp/28704/quic-v1".to_owned(),
    ];
    let first = prepare_validator_overlay_endpoint(&directory, &routes).unwrap();
    let second = prepare_validator_overlay_endpoint(&directory, &routes).unwrap();

    assert_eq!(first, second);
    assert_eq!(first.routes().len(), 2);
    let _ = std::fs::remove_dir_all(directory);
}
