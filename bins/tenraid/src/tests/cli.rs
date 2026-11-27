use super::*;

fn run_args(arguments: &[&str]) -> RunArgs {
    let mut line = vec!["tenraid", "run"];
    line.extend_from_slice(arguments);
    match Cli::try_parse_from(line).unwrap().command {
        Command::Run(args) => *args,
        _ => unreachable!("run parses as run"),
    }
}

#[test]
fn a_development_finalizer_cannot_share_a_run_with_a_validator_key_file() {
    assert!(
        Cli::try_parse_from([
            "tenraid",
            "run",
            "--network",
            "development",
            "--validator-key-file",
            "validator.key",
            "--validator-key-password-file",
            "validator.password",
            "--dev-validator",
        ])
        .is_err()
    );
}

#[test]
fn run_takes_every_node_option() {
    let args = run_args(&[
        "--network",
        "testnet100",
        "--data-dir",
        "data",
        "-c",
        "node.json",
        "--reset-db",
        "--rpc-bind",
        "127.0.0.1:19464",
        "--mining-bind",
        "127.0.0.1:19465",
        "--browser-origin",
        "https://explorer.example",
        "--browser-origin",
        "https://wallet.example",
        "--no-api-landing-page",
        "--listen",
        "0.0.0.0:19463",
        "--listen",
        "/ip6/::/tcp/19463",
        "--peer",
        "a@/ip4/192.0.2.1/tcp/28700/p2p/x",
        "--sync-peer",
        "sync@/dns4/sync.example/tcp/28700/p2p/z",
        "--relay-peer",
        "b@/ip4/192.0.2.2/tcp/28700/p2p/y",
        "--max-inbound",
        "40",
        "--max-outbound",
        "12",
        "--connections-per-ip",
        "3",
        "--relay-fanout",
        "4",
        "--p2p-role",
        "bootstrap",
        "--quic-congestion-control",
        "bbr",
        "--upnp",
        "--storage-mode",
        "pruned",
        "--prune-days",
        "5",
        "--tenq-threads",
        "6",
        "--tenq-prefetch",
        "512",
    ]);
    assert_eq!(args.chain.network, Some(TraiDagNetwork::Testnet100));
    assert_eq!(args.chain.data_dir, Some(PathBuf::from("data")));
    assert_eq!(args.config, Some(PathBuf::from("node.json")));
    assert!(args.reset_db);
    assert_eq!(args.rpc_bind.as_deref(), Some("127.0.0.1:19464"));
    assert_eq!(args.mining_bind.as_deref(), Some("127.0.0.1:19465"));
    assert_eq!(
        args.browser_origin,
        ["https://explorer.example", "https://wallet.example"]
    );
    assert!(args.no_api_landing_page);
    assert_eq!(args.listen, ["0.0.0.0:19463", "/ip6/::/tcp/19463"]);
    assert_eq!(args.peer.len(), 1);
    assert_eq!(
        args.sync_peer.as_deref(),
        Some("sync@/dns4/sync.example/tcp/28700/p2p/z")
    );
    assert_eq!(args.relay_peer.len(), 1);
    assert_eq!(args.max_inbound, Some(40));
    assert_eq!(args.max_outbound, Some(12));
    assert_eq!(args.connections_per_ip, Some(3));
    assert_eq!(args.relay_fanout, Some(4));
    assert_eq!(args.p2p_role.as_deref(), Some("bootstrap"));
    assert_eq!(args.quic_congestion_control.as_deref(), Some("bbr"));
    assert!(args.upnp);
    assert_eq!(args.storage_mode, Some(StorageChoice::Pruned));
    assert_eq!(args.prune_days, Some(5));
    assert_eq!(args.tenq_threads, Some(6));
    assert_eq!(args.tenq_prefetch, Some(512));
}

#[test]
fn every_network_has_a_name() {
    for (name, network) in [
        ("mainnet", TraiDagNetwork::Mainnet),
        ("testnet", TraiDagNetwork::Testnet),
        ("testnet100", TraiDagNetwork::Testnet100),
        ("development", TraiDagNetwork::Development),
    ] {
        assert_eq!(run_args(&["--network", name]).chain.network, Some(network));
    }
    assert!(Cli::try_parse_from(["tenraid", "run", "--network", "devnet"]).is_err());
}

#[test]
fn prune_days_stay_within_the_retention_range() {
    for days in ["0", "1000"] {
        assert!(Cli::try_parse_from(["tenraid", "run", "--prune-days", days]).is_err());
    }
    assert_eq!(run_args(&["--prune-days", "1"]).prune_days, Some(1));
    assert_eq!(run_args(&["--prune-days", "999"]).prune_days, Some(999));
}

#[test]
fn log_options_apply_to_every_command() {
    let cli = Cli::try_parse_from([
        "tenraid",
        "inspect",
        "--network",
        "development",
        "-d",
        "--log-file",
        "node.log",
        "--no-color",
    ])
    .unwrap();
    assert!(cli.log.debug);
    assert_eq!(cli.log.log_file, Some(PathBuf::from("node.log")));
    assert!(cli.log.no_color);
}

#[test]
fn reset_asks_for_confirmation_by_flag() {
    let cli =
        Cli::try_parse_from(["tenraid", "reset-db", "--network", "development", "--yes"]).unwrap();
    assert!(matches!(
        cli.command,
        Command::ResetDb(ResetArgs { yes: true, .. })
    ));
}

#[test]
fn every_reset_is_its_own_command() {
    for name in ["reset-db", "reset-peers", "reset-identity"] {
        let line = ["tenraid", name, "--network", "development", "--yes"];
        assert!(Cli::try_parse_from(line).is_ok(), "{name}");
    }
}

#[test]
fn genesis_signer_preparation_has_an_explicit_command_surface() {
    let cli = Cli::try_parse_from([
        "tenraid",
        "prepare-genesis-validator-signer",
        "--network",
        "development",
        "--consensus-public-key",
        "ab",
        "--confirm",
    ])
    .unwrap();
    assert!(matches!(
        cli.command,
        Command::PrepareGenesisValidatorSigner(PrepareGenesisValidatorSignerArgs {
            confirm: true,
            ..
        })
    ));
}
