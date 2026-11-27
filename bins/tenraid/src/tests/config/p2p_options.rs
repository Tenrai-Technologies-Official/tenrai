use super::*;

const PORTS: Ports = Ports::DEVELOPMENT;

fn outpoint_text(marker: u8, output_index: u32) -> String {
    format!("{}:{output_index}", Hash384([marker; 48]).to_hex())
}

#[test]
fn the_api_binds_fall_back_to_loopback() {
    let runtime = resolve_args(ConfigFile::default(), RunArgs::default()).unwrap();
    assert_eq!(
        runtime.rpc_bind,
        SocketAddr::from(([127, 0, 0, 1], PORTS.rpc))
    );
    assert_eq!(
        runtime.mining_bind,
        SocketAddr::from(([127, 0, 0, 1], PORTS.mining))
    );
    assert!(runtime.browser_access.is_empty());
    assert!(runtime.public_p2p.is_none());
    assert!(runtime.disk_pressure.is_none());
}

#[test]
fn command_line_binds_override_the_file() {
    let runtime = resolve_args(
        ConfigFile {
            rpc_bind: Some("127.0.0.1:1".into()),
            mining_bind: Some("127.0.0.1:2".into()),
            ..ConfigFile::default()
        },
        RunArgs {
            rpc_bind: Some("127.0.0.1:3".into()),
            ..RunArgs::default()
        },
    )
    .unwrap();
    assert_eq!(runtime.rpc_bind, "127.0.0.1:3".parse().unwrap());
    assert_eq!(runtime.mining_bind, "127.0.0.1:2".parse().unwrap());
}

#[test]
fn an_ip_alone_binds_the_default_port() {
    let runtime = resolve_args(
        ConfigFile {
            rpc_bind: Some("0.0.0.0".into()),
            metrics_bind: Some("127.0.0.1".into()),
            ..ConfigFile::default()
        },
        RunArgs::default(),
    )
    .unwrap();
    assert_eq!(
        runtime.rpc_bind,
        SocketAddr::from(([0, 0, 0, 0], PORTS.rpc))
    );
    assert_eq!(
        runtime.metrics_bind,
        Some(SocketAddr::from(([127, 0, 0, 1], NODE_METRICS_PORT)))
    );

    let named = resolve_args(
        ConfigFile {
            rpc_bind: Some("node.example".into()),
            ..ConfigFile::default()
        },
        RunArgs::default(),
    );
    assert!(named.is_err());
}

#[test]
fn a_validator_key_alone_listens_on_the_overlay_port() {
    let runtime = resolve_args(
        ConfigFile::default(),
        RunArgs {
            validator_key_file: Some("validator.key".into()),
            validator_key_password_file: Some("validator.pass".into()),
            ..RunArgs::default()
        },
    )
    .unwrap();
    let listeners = runtime.validator_overlay.unwrap();
    assert_eq!(
        listeners
            .listen_addrs()
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        [format!(
            "/ip4/0.0.0.0/udp/{}/quic-v1",
            PORTS.validator_overlay
        )],
        "a validator's overlay runs QUIC only"
    );
    assert!(
        resolve_args(ConfigFile::default(), RunArgs::default())
            .unwrap()
            .validator_overlay
            .is_none()
    );
}

#[test]
fn runtime_configuration_rejects_browser_wildcards() {
    let error = resolve_args(
        ConfigFile {
            browser_origins: vec!["*".into()],
            ..ConfigFile::default()
        },
        RunArgs::default(),
    )
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("browser_origins configuration is invalid")
    );
}

#[test]
fn command_line_browser_origins_replace_the_file() {
    let runtime = resolve_args(
        ConfigFile {
            browser_origins: vec!["*".into()],
            ..ConfigFile::default()
        },
        RunArgs {
            browser_origin: vec!["https://explorer.example".into()],
            ..RunArgs::default()
        },
    )
    .unwrap();
    assert!(!runtime.browser_access.is_empty());
}

#[test]
fn the_api_landing_page_is_on_until_the_file_or_the_flag_turns_it_off() {
    let runtime = resolve_args(ConfigFile::default(), RunArgs::default()).unwrap();
    assert!(runtime.api_landing_page);
    let file: ConfigFile = serde_json::from_str(r#"{ "api_landing_page": false }"#).unwrap();
    assert!(
        !resolve_args(file, RunArgs::default())
            .unwrap()
            .api_landing_page
    );
    let flag = RunArgs {
        no_api_landing_page: true,
        ..RunArgs::default()
    };
    assert!(
        !resolve_args(ConfigFile::default(), flag)
            .unwrap()
            .api_landing_page
    );
}

#[test]
fn mining_waits_for_sync_until_the_file_or_the_flag_allows_it() {
    let runtime = resolve_args(ConfigFile::default(), RunArgs::default()).unwrap();
    assert!(!runtime.mine_when_not_synced);
    let file: ConfigFile = serde_json::from_str(r#"{ "mine_when_not_synced": true }"#).unwrap();
    assert!(
        resolve_args(file, RunArgs::default())
            .unwrap()
            .mine_when_not_synced
    );
    let flag = RunArgs {
        mine_when_not_synced: true,
        ..RunArgs::default()
    };
    assert!(
        resolve_args(ConfigFile::default(), flag)
            .unwrap()
            .mine_when_not_synced
    );
}

#[test]
fn runtime_configuration_applies_rpc_lane_limits() {
    let rpc = RpcLimits {
        status_slots: 7,
        state_query_slots: 5,
        stake_query_slots: 2,
        submit_slots: 3,
        mining_slots: 1,
        event_stream_slots: 9,
        transaction_status_stream_slots: 4,
        ..RpcLimits::default()
    };
    let runtime = resolve_args(
        ConfigFile {
            rpc,
            ..ConfigFile::default()
        },
        RunArgs::default(),
    )
    .unwrap();
    assert_eq!(runtime.rpc_limits, rpc);
}

#[test]
fn runtime_configuration_rejects_zero_rpc_lane_capacity() {
    let error = resolve_args(
        ConfigFile {
            rpc: RpcLimits {
                submit_slots: 0,
                ..RpcLimits::default()
            },
            ..ConfigFile::default()
        },
        RunArgs::default(),
    )
    .unwrap_err();
    assert!(error.to_string().contains("rpc configuration is invalid"));
}

#[test]
fn a_validator_key_file_can_come_from_the_runtime_config() {
    let runtime = resolve_args(
        ConfigFile {
            validator: Some(ValidatorSettings {
                consensus_key_file: PathBuf::from("validator.key"),
                password_file: PathBuf::from("validator.password"),
                heartbeat: None,
            }),
            ..ConfigFile::default()
        },
        RunArgs::default(),
    )
    .unwrap();
    assert_eq!(
        runtime.validator_key,
        Some(ValidatorKeyFiles {
            key_file: PathBuf::from("validator.key"),
            password_file: PathBuf::from("validator.password"),
        })
    );
}

#[test]
fn a_command_line_validator_key_file_overrides_the_runtime_config() {
    let runtime = resolve_args(
        ConfigFile {
            validator: Some(ValidatorSettings {
                consensus_key_file: PathBuf::from("configured.key"),
                password_file: PathBuf::from("configured.password"),
                heartbeat: None,
            }),
            ..ConfigFile::default()
        },
        RunArgs {
            validator_key_file: Some(PathBuf::from("command-line.key")),
            validator_key_password_file: Some(PathBuf::from("command-line.password")),
            ..RunArgs::default()
        },
    )
    .unwrap();
    assert_eq!(
        runtime.validator_key,
        Some(ValidatorKeyFiles {
            key_file: PathBuf::from("command-line.key"),
            password_file: PathBuf::from("command-line.password"),
        })
    );
}

#[test]
fn validator_heartbeat_keeps_its_configured_signer_and_fee_cap() {
    let validator_id = Hash384([0x51; 48]).to_hex();
    let runtime = resolve_args(
        ConfigFile {
            validator: Some(ValidatorSettings {
                consensus_key_file: PathBuf::from("validator.key"),
                password_file: PathBuf::from("validator.password"),
                heartbeat: Some(ValidatorHeartbeatSettings {
                    validator_id: validator_id.clone(),
                    fee_key_file: PathBuf::from("heartbeat-fee.key"),
                    fee_key_password_file: PathBuf::from("heartbeat-fee.password"),
                    fee_reserve_outpoint: Some(outpoint_text(0x61, 2)),
                    max_fee_atoms: 73,
                    fee_rate_per_mass: Some(4),
                }),
            }),
            ..ConfigFile::default()
        },
        RunArgs::default(),
    )
    .unwrap();
    assert_eq!(
        runtime.validator_key,
        Some(ValidatorKeyFiles {
            key_file: PathBuf::from("validator.key"),
            password_file: PathBuf::from("validator.password"),
        })
    );
    let heartbeat = runtime.validator_heartbeat.unwrap();
    assert_eq!(heartbeat.validator_id.to_hex(), validator_id);
    assert_eq!(heartbeat.fee_key_file, PathBuf::from("heartbeat-fee.key"));
    assert_eq!(
        heartbeat.fee_key_password_file,
        PathBuf::from("heartbeat-fee.password")
    );
    assert_eq!(
        heartbeat.fee_reserve_outpoint,
        Some(OutPoint {
            transaction_id: Hash384([0x61; 48]),
            output_index: 2,
        })
    );
    assert_eq!(heartbeat.max_fee_atoms, 73);
    assert_eq!(heartbeat.fee_rate_per_mass, Some(4));
}

#[test]
fn validator_heartbeat_picks_its_fee_reserve_itself_when_none_is_set() {
    let config: ConfigFile = serde_json::from_value(serde_json::json!({
        "validator": {
            "consensus_key_file": "validator.key",
            "password_file": "validator.password",
            "heartbeat": {
                "validator_id": Hash384([0x58; 48]).to_hex(),
                "fee_key_file": "heartbeat-fee.key",
                "fee_key_password_file": "heartbeat-fee.password",
                "max_fee_atoms": 1_000_000
            }
        }
    }))
    .unwrap();
    let heartbeat = resolve_args(config, RunArgs::default())
        .unwrap()
        .validator_heartbeat
        .unwrap();
    assert_eq!(heartbeat.fee_reserve_outpoint, None);
}

#[test]
fn validator_heartbeat_refuses_a_command_line_signer_override() {
    let error = resolve_args(
        ConfigFile {
            validator: Some(ValidatorSettings {
                consensus_key_file: PathBuf::from("validator.key"),
                password_file: PathBuf::from("validator.password"),
                heartbeat: Some(ValidatorHeartbeatSettings {
                    validator_id: Hash384([0x52; 48]).to_hex(),
                    fee_key_file: PathBuf::from("heartbeat-fee.key"),
                    fee_key_password_file: PathBuf::from("heartbeat-fee.password"),
                    fee_reserve_outpoint: Some(outpoint_text(0x62, 0)),
                    max_fee_atoms: 73,
                    fee_rate_per_mass: None,
                }),
            }),
            ..ConfigFile::default()
        },
        RunArgs {
            validator_key_file: Some(PathBuf::from("other.key")),
            validator_key_password_file: Some(PathBuf::from("other.password")),
            ..RunArgs::default()
        },
    )
    .unwrap_err();
    assert!(error.to_string().contains("validator.heartbeat"));
}

#[test]
fn validator_heartbeat_rejects_zero_fee_settings() {
    let settings = ValidatorHeartbeatSettings {
        validator_id: Hash384([0x53; 48]).to_hex(),
        fee_key_file: PathBuf::from("heartbeat-fee.key"),
        fee_key_password_file: PathBuf::from("heartbeat-fee.password"),
        fee_reserve_outpoint: Some(outpoint_text(0x63, 0)),
        max_fee_atoms: 0,
        fee_rate_per_mass: None,
    };
    assert!(validator_heartbeat_files(settings).is_err());
}

#[test]
fn validator_heartbeat_requires_a_canonical_fee_reserve_outpoint() {
    let settings = |outpoint: &str| ValidatorHeartbeatSettings {
        validator_id: Hash384([0x54; 48]).to_hex(),
        fee_key_file: PathBuf::from("heartbeat-fee.key"),
        fee_key_password_file: PathBuf::from("heartbeat-fee.password"),
        fee_reserve_outpoint: Some(outpoint.into()),
        max_fee_atoms: 73,
        fee_rate_per_mass: None,
    };

    assert!(validator_heartbeat_files(settings(&outpoint_text(0x64, 0))).is_ok());
    let invalid = vec![
        "not-an-outpoint".to_owned(),
        format!("{}:01", Hash384([0x64; 48]).to_hex()),
        format!("{}:4294967296", Hash384([0x64; 48]).to_hex()),
        format!("{}:0", Hash384([0xab; 48]).to_hex().to_uppercase()),
    ];
    for outpoint in invalid {
        assert!(
            validator_heartbeat_files(settings(&outpoint)).is_err(),
            "{outpoint}"
        );
    }
}

#[test]
fn production_validators_require_the_direct_overlay() {
    assert!(require_validator_overlay(false, true, false).is_err());
    assert!(require_validator_overlay(false, false, true).is_err());
    assert!(require_validator_overlay(true, true, true).is_err());
    assert!(require_validator_overlay(false, true, true).is_ok());
    assert!(require_validator_overlay(true, false, false).is_ok());
}

fn overlay() -> ValidatorOverlayConfig {
    ValidatorOverlayConfig::from_settings(ValidatorOverlaySettings {
        listen_addrs: vec!["/ip4/127.0.0.1/tcp/28714".parse().unwrap()],
    })
    .unwrap()
}

/// A validator runs on every storage kind; what decides is its overlay and its key, not its history.
#[test]
fn validators_run_on_every_storage_kind() {
    for storage in [
        StorageConfig::pruned(1).unwrap(),
        StorageConfig::default(),
        StorageConfig {
            mode: StorageMode::Archive,
            ..StorageConfig::default()
        },
    ] {
        let mut runtime = resolve_args(ConfigFile::default(), RunArgs::default()).unwrap();
        runtime.storage = storage;
        runtime.validator_key = Some(ValidatorKeyFiles {
            key_file: PathBuf::from("validator.key"),
            password_file: PathBuf::from("validator.password"),
        });
        let error = runtime
            .check(TraiDagNetwork::Development, false)
            .unwrap_err();
        assert!(error.to_string().contains("validator_overlay"), "{error}");
        runtime.validator_overlay = Some(overlay());
        assert!(runtime.check(TraiDagNetwork::Development, false).is_ok());
    }
}

#[test]
fn automatic_heartbeat_requires_public_transaction_relay() {
    let mut runtime = resolve_args(ConfigFile::default(), RunArgs::default()).unwrap();
    runtime.validator_key = Some(ValidatorKeyFiles {
        key_file: PathBuf::from("validator.key"),
        password_file: PathBuf::from("validator.password"),
    });
    runtime.validator_heartbeat = Some(ValidatorHeartbeatFiles {
        validator_id: Hash384([0x57; 48]),
        fee_key_file: PathBuf::from("heartbeat-fee.key"),
        fee_key_password_file: PathBuf::from("heartbeat-fee.password"),
        fee_reserve_outpoint: Some(OutPoint {
            transaction_id: Hash384([0x67; 48]),
            output_index: 0,
        }),
        max_fee_atoms: 73,
        fee_rate_per_mass: None,
    });

    let error = runtime
        .check(TraiDagNetwork::Development, false)
        .unwrap_err();
    assert!(error.to_string().contains("public_p2p"), "{error}");
}

#[test]
fn development_validator_can_use_pruned_storage() {
    let mut runtime = resolve_args(ConfigFile::default(), RunArgs::default()).unwrap();
    runtime.storage = StorageConfig::pruned(1).unwrap();
    assert!(runtime.check(TraiDagNetwork::Development, true).is_ok());
}

#[test]
fn p2p_tuning_without_a_swarm_is_refused() {
    let error = resolve_args(
        ConfigFile::default(),
        RunArgs {
            max_inbound: Some(10),
            ..RunArgs::default()
        },
    )
    .unwrap_err();
    assert!(error.to_string().contains("need a swarm"), "{error}");
}
