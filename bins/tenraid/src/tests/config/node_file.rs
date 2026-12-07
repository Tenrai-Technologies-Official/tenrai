use super::*;

pub(super) const IDENTITY: &str =
    "1111111111111111111111111111111111111111111111111111111111111111";

fn peer_address() -> String {
    let peer_id = libp2p::identity::Keypair::generate_ed25519()
        .public()
        .to_peer_id();
    format!("{IDENTITY}@/ip4/192.0.2.1/tcp/28700/p2p/{peer_id}")
}

fn enforced_disk_pressure() -> DiskPressureSettings {
    DiskPressureSettings {
        mode: DiskPressureMode::Enforce,
        hard_free_bytes: 20,
        soft_free_bytes: 40,
        recovery_free_bytes: 60,
        poll_seconds: 10,
    }
}

#[test]
fn pruned_storage_uses_a_bounded_retention_horizon() {
    let pruned = |file: StorageSettings, args: RunArgs| storage_settings(file, &args);
    assert_eq!(
        pruned(
            StorageSettings::default(),
            RunArgs {
                storage_mode: Some(StorageChoice::Pruned),
                ..RunArgs::default()
            }
        )
        .unwrap()
        .0
        .prune_days(),
        Some(2)
    );
    assert_eq!(
        pruned(
            StorageSettings {
                mode: StorageChoice::Pruned,
                prune_days: Some(999),
                ..StorageSettings::default()
            },
            RunArgs::default(),
        )
        .unwrap()
        .0
        .prune_days(),
        Some(999)
    );

    assert_eq!(
        pruned(
            StorageSettings {
                mode: StorageChoice::Pruned,
                prune_days: Some(2),
                ..StorageSettings::default()
            },
            RunArgs {
                storage_mode: Some(StorageChoice::Archive),
                ..RunArgs::default()
            },
        )
        .unwrap()
        .0
        .mode,
        StorageMode::Archive
    );
    // A full node keeps seven query-history days and at most two canonical body days.
    assert_eq!(
        pruned(
            StorageSettings::default(),
            RunArgs {
                prune_days: Some(2),
                ..RunArgs::default()
            }
        )
        .unwrap()
        .0,
        StorageConfig::full(2).unwrap()
    );
    assert_eq!(
        pruned(StorageSettings::default(), RunArgs::default())
            .unwrap()
            .0
            .prune_days(),
        Some(7)
    );

    assert!(
        pruned(
            StorageSettings {
                mode: StorageChoice::Archive,
                prune_days: Some(2),
                ..StorageSettings::default()
            },
            RunArgs::default()
        )
        .is_err()
    );
    assert!(
        pruned(
            StorageSettings {
                mode: StorageChoice::Pruned,
                prune_days: Some(1_000),
                ..StorageSettings::default()
            },
            RunArgs::default(),
        )
        .is_err()
    );
}

#[test]
fn peer_snapshot_bootstrap_is_explicit_and_accepts_each_storage_mode() {
    let disabled = storage_settings(StorageSettings::default(), &RunArgs::default()).unwrap();
    assert!(!disabled.2);

    let full = storage_settings(
        StorageSettings::default(),
        &RunArgs {
            peer_snapshot_bootstrap: true,
            ..RunArgs::default()
        },
    )
    .unwrap();
    assert_eq!(full.0.mode, StorageMode::Full);
    assert!(full.2);

    let archive = storage_settings(
        StorageSettings {
            mode: StorageChoice::Archive,
            peer_snapshot_bootstrap: true,
            ..StorageSettings::default()
        },
        &RunArgs::default(),
    )
    .unwrap();
    assert_eq!(archive.0.mode, StorageMode::Archive);
    assert!(archive.2);

    let pruned = storage_settings(
        StorageSettings {
            mode: StorageChoice::Pruned,
            peer_snapshot_bootstrap: true,
            ..StorageSettings::default()
        },
        &RunArgs::default(),
    )
    .unwrap();
    assert_eq!(pruned.0.prune_days(), Some(2));
    assert!(pruned.2);
}

#[test]
fn peer_snapshot_bootstrap_accepts_an_explicit_sync_peer_without_a_seed() {
    let runtime = resolve_args(
        ConfigFile {
            storage: StorageSettings {
                peer_snapshot_bootstrap: true,
                disk_pressure: Some(enforced_disk_pressure()),
                ..StorageSettings::default()
            },
            ..ConfigFile::default()
        },
        RunArgs {
            sync_peer: Some(peer_address()),
            tenq_threads: Some(1),
            ..RunArgs::default()
        },
    )
    .unwrap();

    assert!(runtime.check(TraiDagNetwork::Mainnet, false).is_ok());
}

#[test]
fn peer_snapshot_replacement_needs_bootstrap() {
    let runtime = resolve_args(
        ConfigFile::default(),
        RunArgs {
            peer_snapshot_replace_existing: true,
            ..RunArgs::default()
        },
    )
    .unwrap();
    let error = runtime
        .check(TraiDagNetwork::Development, false)
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("--peer-snapshot-replace-existing needs --peer-snapshot-bootstrap")
    );
}

/// A node that starts from a snapshot may run a validator; only the development validator, which
/// signs alone from genesis, cannot.
#[test]
fn peer_snapshot_bootstrap_allows_validator_roles() {
    let mut runtime = resolve_args(
        ConfigFile {
            storage: StorageSettings {
                mode: StorageChoice::Full,
                peer_snapshot_bootstrap: true,
                disk_pressure: Some(enforced_disk_pressure()),
                ..StorageSettings::default()
            },
            ..ConfigFile::default()
        },
        RunArgs {
            peer: vec![peer_address()],
            tenq_threads: Some(1),
            ..RunArgs::default()
        },
    )
    .unwrap();
    assert!(runtime.check(TraiDagNetwork::Mainnet, false).is_ok());

    let error = runtime.check(TraiDagNetwork::Mainnet, true).unwrap_err();
    assert!(
        error.to_string().contains("development validator"),
        "{error}"
    );

    runtime.validator_key = Some(ValidatorKeyFiles {
        key_file: PathBuf::from("validator.key"),
        password_file: PathBuf::from("validator.pass"),
    });
    runtime.validator_overlay = Some(
        ValidatorOverlayConfig::from_settings(ValidatorOverlaySettings {
            listen_addrs: vec!["/ip4/127.0.0.1/tcp/28704".parse().unwrap()],
        })
        .unwrap(),
    );
    assert!(runtime.check(TraiDagNetwork::Mainnet, false).is_ok());
}

#[test]
fn disk_pressure_settings_are_validated_with_storage() {
    let runtime = resolve_args(
        ConfigFile {
            storage: StorageSettings {
                disk_pressure: Some(enforced_disk_pressure()),
                ..StorageSettings::default()
            },
            ..ConfigFile::default()
        },
        RunArgs::default(),
    )
    .unwrap();
    let pressure = runtime.disk_pressure.unwrap();
    assert_eq!(pressure.mode(), DiskPressureMode::Enforce);
    assert_eq!(pressure.hard_free_bytes(), 20);
    assert_eq!(pressure.soft_free_bytes(), 40);
    assert_eq!(pressure.recovery_free_bytes(), 60);
    assert_eq!(pressure.poll_interval(), Duration::from_secs(10));

    let error = resolve_args(
        ConfigFile {
            storage: StorageSettings {
                disk_pressure: Some(DiskPressureSettings {
                    mode: DiskPressureMode::Enforce,
                    hard_free_bytes: 40,
                    soft_free_bytes: 20,
                    recovery_free_bytes: 60,
                    poll_seconds: 10,
                }),
                ..StorageSettings::default()
            },
            ..ConfigFile::default()
        },
        RunArgs::default(),
    )
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("storage.disk_pressure configuration is invalid")
    );
}

#[test]
fn disk_pressure_settings_decode_from_the_node_file() {
    let file: ConfigFile = serde_json::from_value(serde_json::json!({
        "storage": {
            "disk_pressure": {
                "mode": "enforce",
                "hard_free_bytes": 20,
                "soft_free_bytes": 40,
                "recovery_free_bytes": 60,
                "poll_seconds": 10
            }
        }
    }))
    .unwrap();
    let runtime = resolve_args(file, RunArgs::default()).unwrap();
    assert_eq!(
        runtime.disk_pressure.unwrap().mode(),
        DiskPressureMode::Enforce
    );
}

#[test]
fn tenq_threads_enable_the_full_dataset() {
    let from_line = tenq_dataset(
        None,
        &RunArgs {
            tenq_threads: Some(4),
            ..RunArgs::default()
        },
    )
    .unwrap()
    .unwrap();
    assert_eq!(from_line.build_threads, 4);
    assert_eq!(from_line.prefetch_heights, TENQ_PREFETCH_HEIGHTS);

    let file = || {
        Some(TenQSettings {
            full_dataset: Some(FullTenQDatasetSettings {
                build_threads: 2,
                prefetch_heights: 10,
            }),
            light: false,
        })
    };
    let overridden = tenq_dataset(
        file(),
        &RunArgs {
            tenq_prefetch: Some(20),
            ..RunArgs::default()
        },
    )
    .unwrap()
    .unwrap();
    assert_eq!(overridden.build_threads, 2);
    assert_eq!(overridden.prefetch_heights, 20);
    let switched_off = tenq_dataset(
        file(),
        &RunArgs {
            no_tenq_prefetch: true,
            ..RunArgs::default()
        },
    )
    .unwrap()
    .unwrap();
    assert_eq!(switched_off.prefetch_heights, 0);
    assert!(
        tenq_dataset(
            None,
            &RunArgs {
                tenq_prefetch: Some(20),
                ..RunArgs::default()
            }
        )
        .is_err()
    );
}

#[test]
fn log_settings_come_from_the_file_unless_the_line_sets_them() {
    let config = || ConfigFile {
        log: LogSettings {
            debug: true,
            file: Some(PathBuf::from("file.log")),
        },
        ..ConfigFile::default()
    };
    let runtime = resolve_args(config(), RunArgs::default()).unwrap();
    assert!(runtime.log.debug);
    assert_eq!(runtime.log.log_file, Some(PathBuf::from("file.log")));

    let runtime = resolve(
        config(),
        &RunArgs::default(),
        &LogArgs {
            log_file: Some(PathBuf::from("line.log")),
            ..LogArgs::default()
        },
        TraiDagNetwork::Development,
    )
    .unwrap();
    assert_eq!(runtime.log.log_file, Some(PathBuf::from("line.log")));
}

#[test]
fn public_networks_need_the_full_dataset() {
    let bare = resolve_args(ConfigFile::default(), RunArgs::default()).unwrap();
    assert!(bare.check(TraiDagNetwork::Development, false).is_ok());
    assert!(bare.check(TraiDagNetwork::Mainnet, false).is_err());

    let peered = resolve_args(
        ConfigFile::default(),
        RunArgs {
            peer: vec![peer_address()],
            ..RunArgs::default()
        },
    )
    .unwrap();
    let error = peered.check(TraiDagNetwork::Testnet100, false).unwrap_err();
    assert!(error.to_string().contains("--tenq-threads"), "{error}");

    let ready = resolve_args(
        ConfigFile {
            storage: StorageSettings {
                disk_pressure: Some(enforced_disk_pressure()),
                ..StorageSettings::default()
            },
            ..ConfigFile::default()
        },
        RunArgs {
            peer: vec![peer_address()],
            tenq_threads: Some(1),
            ..RunArgs::default()
        },
    )
    .unwrap();
    assert!(ready.check(TraiDagNetwork::Testnet100, false).is_ok());
}

#[test]
fn public_networks_require_enforced_disk_pressure() {
    let mut runtime = resolve_args(
        ConfigFile::default(),
        RunArgs {
            peer: vec![peer_address()],
            tenq_light: true,
            ..RunArgs::default()
        },
    )
    .unwrap();

    let error = runtime.check(TraiDagNetwork::Mainnet, false).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("requires storage.disk_pressure in enforce mode")
    );

    runtime.disk_pressure = Some(
        DiskPressureConfig::new(
            DiskPressureMode::Observe,
            20,
            40,
            60,
            Duration::from_secs(10),
        )
        .unwrap(),
    );
    let error = runtime.check(TraiDagNetwork::Mainnet, false).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("requires storage.disk_pressure in enforce mode")
    );

    runtime.disk_pressure = Some(
        DiskPressureConfig::new(
            DiskPressureMode::Enforce,
            20,
            40,
            60,
            Duration::from_secs(10),
        )
        .unwrap(),
    );
    assert!(runtime.check(TraiDagNetwork::Mainnet, false).is_ok());
}

#[test]
fn light_mode_replaces_the_dataset_except_for_validators() {
    let mut light = resolve_args(
        ConfigFile {
            storage: StorageSettings {
                disk_pressure: Some(enforced_disk_pressure()),
                ..StorageSettings::default()
            },
            ..ConfigFile::default()
        },
        RunArgs {
            peer: vec![peer_address()],
            tenq_light: true,
            ..RunArgs::default()
        },
    )
    .unwrap();
    assert!(light.tenq_light && light.tenq_dataset.is_none());
    assert!(light.check(TraiDagNetwork::Mainnet, false).is_ok());

    light.validator_key = Some(ValidatorKeyFiles {
        key_file: PathBuf::from("validator.key"),
        password_file: PathBuf::from("validator.pass"),
    });
    let error = light.check(TraiDagNetwork::Mainnet, false).unwrap_err();
    assert!(error.to_string().contains("--tenq-light"), "{error}");

    let light_file = || ConfigFile {
        tenq: Some(TenQSettings {
            full_dataset: None,
            light: true,
        }),
        ..ConfigFile::default()
    };
    let threads_win = resolve_args(
        light_file(),
        RunArgs {
            tenq_threads: Some(2),
            ..RunArgs::default()
        },
    )
    .unwrap();
    assert!(!threads_win.tenq_light && threads_win.tenq_dataset.is_some());

    let both = resolve_args(
        ConfigFile {
            tenq: Some(TenQSettings {
                full_dataset: Some(FullTenQDatasetSettings {
                    build_threads: 2,
                    prefetch_heights: 10,
                }),
                light: true,
            }),
            ..ConfigFile::default()
        },
        RunArgs::default(),
    )
    .unwrap();
    assert!(both.check(TraiDagNetwork::Development, false).is_err());
}

#[test]
fn the_node_api_may_bind_for_a_tls_proxy() {
    let public = resolve_args(
        ConfigFile::default(),
        RunArgs {
            rpc_bind: Some("0.0.0.0".into()),
            ..RunArgs::default()
        },
    )
    .unwrap();
    assert!(public.check(TraiDagNetwork::Development, false).is_ok());
}

#[test]
fn node_json_in_the_data_directory_is_read_when_no_file_is_named() {
    let data_dir = std::env::temp_dir().join(format!(
        "tenraid-config-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&data_dir).unwrap();
    assert!(load(None, &data_dir).unwrap().1.is_none());
    std::fs::write(
        data_dir.join(CONFIG_FILE),
        br#"{"rpc_bind":"127.0.0.1:7","storage":{"mode":"pruned","prune_days":999,"disk_pressure":{"mode":"observe","hard_free_bytes":20,"soft_free_bytes":40,"recovery_free_bytes":60,"poll_seconds":10}}}"#,
    )
    .unwrap();
    let (config, source) = load(None, &data_dir).unwrap();
    assert_eq!(source, Some(data_dir.join(CONFIG_FILE)));
    assert_eq!(config.rpc_bind.as_deref(), Some("127.0.0.1:7"));
    assert_eq!(config.storage.prune_days, Some(999));
    assert_eq!(
        config.storage.disk_pressure.unwrap().mode,
        DiskPressureMode::Observe
    );
    assert!(load(Some(data_dir.join("missing.json").as_path()), &data_dir).is_err());
    let _ = std::fs::remove_dir_all(&data_dir);
}

/// Pruned storage deletes history only after a package of its own; full and archive need none.
#[test]
fn pruned_storage_needs_snapshot_packages() {
    let with = |mode: StorageChoice, p2p: Option<P2pSettings>, args: RunArgs| {
        resolve_args(
            ConfigFile {
                public_p2p: p2p,
                storage: StorageSettings {
                    mode,
                    ..StorageSettings::default()
                },
                ..ConfigFile::default()
            },
            args,
        )
    };
    let swarm = || RunArgs {
        listen: vec!["127.0.0.1:2".into()],
        ..RunArgs::default()
    };
    let refused = |result: Result<RuntimeConfig>| {
        let error = format!("{:#}", result.unwrap_err());
        assert!(error.contains("needs snapshot packages"), "{error}");
    };
    let runtime = with(StorageChoice::Pruned, None, swarm()).unwrap();
    assert_eq!(runtime.storage.mode, StorageMode::Pruned);
    refused(with(
        StorageChoice::Pruned,
        None,
        RunArgs {
            no_snapshot_packages: true,
            ..swarm()
        },
    ));
    refused(with(
        StorageChoice::Pruned,
        Some(P2pSettings {
            snapshot_packages: Some(false),
            ..P2pSettings::default()
        }),
        swarm(),
    ));
    refused(with(StorageChoice::Pruned, None, RunArgs::default()));
    for mode in [StorageChoice::Full, StorageChoice::Archive] {
        let runtime = with(
            mode,
            None,
            RunArgs {
                no_snapshot_packages: true,
                ..swarm()
            },
        )
        .unwrap();
        assert_ne!(runtime.storage.mode, StorageMode::Pruned);
    }
}

#[test]
fn heap_trimming_keeps_a_gib_unless_the_node_file_says_otherwise() {
    let resolved = |value| {
        let file: ConfigFile =
            serde_json::from_value(serde_json::json!({ "heap_trim_above_mib": value })).unwrap();
        resolve_args(file, RunArgs::default())
    };
    let missing = resolve_args(ConfigFile::default(), RunArgs::default()).unwrap();
    assert_eq!(missing.heap_trim_above, Some(1 << 30));
    assert_eq!(
        resolved(serde_json::Value::Null).unwrap().heap_trim_above,
        Some(1 << 30)
    );
    assert_eq!(
        resolved(serde_json::json!(0)).unwrap().heap_trim_above,
        None
    );
    assert_eq!(
        resolved(serde_json::json!(4096)).unwrap().heap_trim_above,
        Some(4 << 30)
    );
    assert!(resolved(serde_json::json!(63)).is_err());
}
