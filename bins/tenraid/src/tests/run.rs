use super::*;
use crate::{
    cli::{LogArgs, RunArgs, StorageChoice},
    config::{self, ConfigFile, ValidatorKeyFiles, resolve},
    paths::Chain,
    peers::P2pSettings,
};
use libp2p::PeerId;
use std::io::Write;
use std::time::Duration;
use tenrai_auth::{MlDsa65KeygenSeed, write_validator_key};
use tenrai_node::{DiskPressureConfig, DiskPressureMode, StorageConfig, StorageMode};

#[test]
fn automatic_snapshot_recovery_takes_every_node_of_mainnet_that_asks_for_no_other() {
    let mut runtime = resolve(
        ConfigFile::default(),
        &RunArgs::default(),
        &LogArgs::default(),
        TraiDagNetwork::Development,
    )
    .unwrap();
    assert!(automatic_snapshot_recovery_allowed(
        &runtime,
        TraiDagNetwork::Mainnet,
        false
    ));
    assert!(automatic_snapshot_recovery_allowed(
        &runtime,
        TraiDagNetwork::Testnet,
        false
    ));
    assert!(!automatic_snapshot_recovery_allowed(
        &runtime,
        TraiDagNetwork::Development,
        false
    ));
    assert!(!automatic_snapshot_recovery_allowed(
        &runtime,
        TraiDagNetwork::Mainnet,
        true
    ));

    runtime.validator_key = Some(ValidatorKeyFiles {
        key_file: "validator.key".into(),
        password_file: "validator.password".into(),
    });
    assert!(automatic_snapshot_recovery_allowed(
        &runtime,
        TraiDagNetwork::Mainnet,
        false
    ));

    runtime.validator_key = None;
    runtime.peer_snapshot_bootstrap = true;
    assert!(!automatic_snapshot_recovery_allowed(
        &runtime,
        TraiDagNetwork::Mainnet,
        false
    ));
}

#[test]
fn live_history_recovery_requires_public_p2p_and_takes_validators_too() {
    let file = ConfigFile {
        public_p2p: Some(P2pSettings {
            bootstrap_peers: vec![pinned_peer_setting()],
            ..P2pSettings::default()
        }),
        ..ConfigFile::default()
    };
    let mut runtime = resolve(
        file,
        &RunArgs::default(),
        &LogArgs::default(),
        TraiDagNetwork::Development,
    )
    .unwrap();
    runtime.storage = StorageConfig::pruned(2).unwrap();

    // The local finalized anchor is available on every network profile.
    assert!(live_history_recovery_allowed(&runtime, false));
    assert!(!live_history_recovery_allowed(&runtime, true));

    runtime.storage = StorageConfig::default();
    assert!(live_history_recovery_allowed(&runtime, false));

    runtime.storage.mode = StorageMode::Archive;
    assert!(live_history_recovery_allowed(&runtime, false));

    runtime.storage = StorageConfig::pruned(2).unwrap();
    runtime.validator_key = Some(ValidatorKeyFiles {
        key_file: "validator.key".into(),
        password_file: "validator.password".into(),
    });
    assert!(live_history_recovery_allowed(&runtime, false));

    runtime.validator_key = None;
    runtime.peer_snapshot_bootstrap = true;
    assert!(!live_history_recovery_allowed(&runtime, false));
}

fn pinned_peer_setting() -> String {
    let peer_id = PeerId::random();
    format!(
        "{}@/ip4/127.0.0.1/udp/28700/quic-v1/p2p/{peer_id}",
        "11".repeat(32)
    )
}

#[test]
fn configured_seed_or_sync_peers_enable_live_history_recovery() {
    let seed_only = ConfigFile {
        public_p2p: Some(P2pSettings {
            bootstrap_peers: vec![pinned_peer_setting()],
            ..P2pSettings::default()
        }),
        ..ConfigFile::default()
    };
    let mut seed_runtime = resolve(
        seed_only,
        &RunArgs::default(),
        &LogArgs::default(),
        TraiDagNetwork::Development,
    )
    .unwrap();
    assert!(
        seed_runtime
            .public_p2p
            .as_ref()
            .is_some_and(|config| !config.bootstrap_peers.is_empty())
    );
    seed_runtime.storage = StorageConfig::pruned(2).unwrap();
    assert!(live_history_recovery_allowed(&seed_runtime, false));

    let pinned = ConfigFile {
        public_p2p: Some(P2pSettings {
            sync_peer: Some(pinned_peer_setting()),
            ..P2pSettings::default()
        }),
        ..ConfigFile::default()
    };
    let mut pinned_runtime = resolve(
        pinned,
        &RunArgs::default(),
        &LogArgs::default(),
        TraiDagNetwork::Development,
    )
    .unwrap();
    pinned_runtime.storage = StorageConfig::pruned(2).unwrap();
    assert!(live_history_recovery_allowed(&pinned_runtime, false));
}

#[test]
fn authorized_history_recovery_resumes_without_a_pending_handoff() {
    let mut runtime = resolve(
        ConfigFile::default(),
        &RunArgs::default(),
        &LogArgs::default(),
        TraiDagNetwork::Development,
    )
    .unwrap();
    runtime.storage = StorageConfig::pruned(2).unwrap();
    assert!(history_recovery_role_allowed(&runtime, false));
    assert!(!live_history_recovery_allowed(&runtime, false));
    assert!(authorized_history_recovery_should_restart(true, true).unwrap());
    assert!(!authorized_history_recovery_should_restart(true, false).unwrap());
    assert!(authorized_history_recovery_should_restart(false, true).is_err());
}

#[test]
fn a_configured_non_member_key_loads_before_committee_activation() {
    let stamp = format!(
        "{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let files = ValidatorKeyFiles {
        key_file: std::env::temp_dir().join(format!("tenraid-pending-validator-{stamp}.key")),
        password_file: std::env::temp_dir()
            .join(format!("tenraid-pending-validator-{stamp}.password")),
    };
    let password = b"validator-password";
    write_validator_key(
        &files.key_file,
        password,
        &MlDsa65KeygenSeed::from_bytes([0x46; 32]),
    )
    .unwrap();
    let mut password_file = tenrai_platform::create_private_file(&files.password_file).unwrap();
    let mut password_bytes = password.to_vec();
    password_bytes.push(b'\n');
    password_file.write_all(&password_bytes).unwrap();
    password_file.sync_all().unwrap();
    drop(password_file);

    let seat = load_configured_validator_seat(&files).unwrap();
    assert_eq!(seat.signer_index, 0);
    assert_eq!(seat.seed.as_bytes(), &[0x46; 32]);

    let _ = std::fs::remove_file(files.key_file);
    let _ = std::fs::remove_file(files.password_file);
}

#[test]
fn a_stopped_disk_pressure_probe_fails_closed() {
    let monitor = DiskPressureMonitor::new(
        ".",
        DiskPressureConfig::new(
            DiskPressureMode::Enforce,
            100,
            200,
            300,
            Duration::from_secs(1),
        )
        .unwrap(),
    );
    assert_eq!(monitor.observe_probe_result(Ok(400)), DiskPressure::Healthy);

    assert_eq!(mark_disk_pressure_unknown(&monitor), DiskPressure::Unknown);
    assert!(!monitor.allows_durable_commit());
}

#[tokio::test]
async fn an_automatic_heartbeat_failure_stops_the_configured_validator_run() {
    let task = tokio::spawn(async { anyhow::bail!("journal integrity failed") });
    let error = wait_for_heartbeat_task(Some(task)).await.unwrap_err();
    assert!(
        format!("{error:#}").contains("journal integrity failed"),
        "{error:#}"
    );
}

#[test]
fn only_a_new_node_that_does_not_validate_starts_pruned() {
    let data_dir = std::env::temp_dir().join(format!(
        "tenraid-new-storage-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let mut args = RunArgs::default();
    args.chain.network = Some(TraiDagNetwork::Development);
    args.chain.data_dir = Some(data_dir.clone());
    // A pruned node needs a swarm for its snapshot packages.
    args.listen = vec!["127.0.0.1:2".into()];
    let chain = Chain::locate(&args.chain).unwrap();
    assert_eq!(new_storage(&chain, &args), StorageChoice::Pruned);

    for (mode, expected) in [
        (StorageChoice::Full, StorageChoice::Full),
        (StorageChoice::Archive, StorageChoice::Archive),
        (StorageChoice::Pruned, StorageChoice::Pruned),
    ] {
        let asked = RunArgs {
            storage_mode: Some(mode),
            ..RunArgs::default()
        };
        assert_eq!(
            new_storage(&chain, &asked),
            expected,
            "the command line wins"
        );
    }
    let validator = RunArgs {
        dev_validator: true,
        ..RunArgs::default()
    };
    assert_eq!(new_storage(&chain, &validator), StorageChoice::Full);
    let keyed = RunArgs {
        validator_key_file: Some("validator.key".into()),
        ..RunArgs::default()
    };
    assert_eq!(new_storage(&chain, &keyed), StorageChoice::Full);

    let created = config::create_default(&data_dir, chain.network, new_storage(&chain, &args))
        .unwrap()
        .expect("a new settings file");
    let (file, _) = config::load(None, &data_dir).unwrap();
    let runtime = resolve(file, &args, &LogArgs::default(), chain.network).unwrap();
    assert_eq!(runtime.storage.mode, StorageMode::Pruned);
    assert!(
        config::create_default(&data_dir, chain.network, StorageChoice::Full)
            .unwrap()
            .is_none(),
        "an existing settings file is never rewritten"
    );
    std::fs::remove_file(created).unwrap();

    // Existing chains keep full storage.
    // A settings file without a storage mode also defaults to full.
    std::fs::create_dir_all(data_dir.join(tenrai_node::CHAIN_DATABASE_DIRECTORY)).unwrap();
    assert_eq!(new_storage(&chain, &args), StorageChoice::Full);
    let runtime = resolve(
        ConfigFile::default(),
        &RunArgs::default(),
        &LogArgs::default(),
        chain.network,
    )
    .unwrap();
    assert_eq!(runtime.storage.mode, StorageMode::Full);
    let _ = std::fs::remove_dir_all(&data_dir);
}
