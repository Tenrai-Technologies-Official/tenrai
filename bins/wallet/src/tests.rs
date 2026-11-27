use super::*;

struct Parsed {
    command: Command,
    output: Option<Format>,
    network: Network,
}

fn parse(arguments: &[&str]) -> Result<Parsed, clap::Error> {
    let cli =
        Cli::try_parse_from(std::iter::once("tenrai-wallet").chain(arguments.iter().copied()))?;
    Ok(Parsed {
        command: cli
            .command
            .unwrap_or_else(|| Command::Interactive(interactive::Start::default())),
        output: cli.output,
        network: cli.network,
    })
}

const VAULT: [&str; 4] = ["--file", "w.vault", "--password-file", "pw"];

#[test]
fn every_online_command_takes_the_same_vault_and_service_options() {
    for command in [
        "receive",
        "balance",
        "history",
        "positions",
        "watch",
        "compound",
    ] {
        let mut arguments = vec![command];
        arguments.extend(VAULT);
        arguments.extend(["--service", "https://api.example", "--account", "2"]);
        assert!(parse(&arguments).is_ok(), "{command}");
    }
}

#[test]
fn sending_needs_a_recipient_and_an_amount() {
    let mut arguments = vec!["send"];
    arguments.extend(VAULT);
    assert!(parse(&arguments).is_err());
    arguments.extend([
        "--to",
        "dtrai1x",
        "--amount",
        "1.5",
        "--fee",
        "priority",
        "--dry-run",
    ]);
    let Command::Send { submit, amount, .. } = parse(&arguments).unwrap().command else {
        panic!("not a send");
    };
    assert_eq!(amount, "1.5");
    assert_eq!(submit.fee, "priority");
    assert!(submit.dry_run);
    assert!(!submit.confirm);
}

#[test]
fn burning_takes_an_amount_and_may_skip_the_question() {
    let mut arguments = vec!["burn"];
    arguments.extend(VAULT);
    assert!(parse(&arguments).is_err());
    arguments.extend(["--amount", "2.5", "--yes", "--request-id", "burn-1"]);
    let Command::Burn {
        amount,
        yes,
        request_id,
        ..
    } = parse(&arguments).unwrap().command
    else {
        panic!("not a burn");
    };
    assert_eq!(amount, "2.5");
    assert!(yes);
    assert_eq!(request_id.as_deref(), Some("burn-1"));
}

#[test]
fn batch_sending_uses_one_recipient_flag_per_payment() {
    let mut arguments = vec!["send-many"];
    arguments.extend(VAULT);
    assert!(parse(&arguments).is_err());
    arguments.extend([
        "--recipient",
        "dtrai1first=1.5",
        "--recipient",
        "dtrai1second=2",
        "--fee",
        "priority",
        "--dry-run",
    ]);
    let Command::SendMany {
        recipients, submit, ..
    } = parse(&arguments).unwrap().command
    else {
        panic!("not a batch payment");
    };
    assert_eq!(
        recipients,
        vec!["dtrai1first=1.5".to_owned(), "dtrai1second=2".to_owned()]
    );
    assert_eq!(submit.fee, "priority");
    assert!(submit.dry_run);
    assert!(!submit.confirm);
}

#[test]
fn multisig_build_uses_one_recipient_flag_per_payment() {
    let arguments = [
        "multisig-build",
        "--descriptor",
        "team.descriptor",
        "--package",
        "unsigned.package",
        "--recipient",
        "dtrai1first=1.5",
        "--recipient",
        "dtrai1second=2",
        "--change",
        "dtrai1change",
    ];
    let Command::MultisigBuild { recipients, .. } = parse(&arguments).unwrap().command else {
        panic!("not a multisig builder");
    };
    assert_eq!(
        recipients,
        vec!["dtrai1first=1.5".to_owned(), "dtrai1second=2".to_owned()]
    );
}

#[test]
fn threshold_commands_keep_every_package_file_explicit() {
    let descriptor = "team.descriptor";
    let package = "unsigned.package";
    let output = "signed.package";
    let template = "cd".repeat(48);
    let key = "ab".repeat(1_952);
    let created = parse(&[
        "multisig-create",
        "--threshold",
        "2",
        "--member-public-key",
        key.as_str(),
        "--member-public-key",
        key.as_str(),
        "--member-public-key",
        key.as_str(),
        "--descriptor",
        descriptor,
    ])
    .unwrap()
    .command;
    assert!(matches!(created, Command::MultisigCreate { .. }));

    let signed = parse(&[
        "multisig-sign",
        "--file",
        "w.vault",
        "--password-file",
        "pw",
        "--package",
        package,
        "--signed-package",
        output,
        "--branch",
        "change",
        "--index",
        "7",
        "--approve-template",
        template.as_str(),
    ])
    .unwrap()
    .command;
    let Command::MultisigSign {
        branch,
        index,
        approve_template,
        ..
    } = signed
    else {
        panic!("not a multisig signer");
    };
    assert_eq!(branch, "change");
    assert_eq!(index, 7);
    assert_eq!(approve_template, Some(Hash384([0xcd; 48])));
}

#[test]
fn a_payload_is_either_hex_or_text() {
    let mut arguments = vec!["send"];
    arguments.extend(VAULT);
    arguments.extend([
        "--to",
        "dtrai1x",
        "--amount",
        "1",
        "--payload-hex",
        "00",
        "--payload-text",
        "a",
    ]);
    assert!(parse(&arguments).is_err());
}

#[test]
fn validator_lifecycle_commands_keep_the_operation_arguments_explicit() {
    let validator = "ab".repeat(48);
    let position = "cd".repeat(48);

    let mut register = vec!["validator-register"];
    register.extend(VAULT);
    register.extend([
        "--amount",
        "2500",
        "--consensus-key-index",
        "2147483647",
        "--overlay-endpoint-hex",
        "00",
        "--dry-run",
    ]);
    let Command::ValidatorRegister {
        amount,
        commission_bps,
        consensus_key_index,
        overlay_endpoint_hex,
        submit,
        ..
    } = parse(&register).unwrap().command
    else {
        panic!("not a validator registration");
    };
    assert_eq!(amount, "2500");
    assert_eq!(commission_bps, staking::DEFAULT_VALIDATOR_COMMISSION_BPS);
    assert_eq!(consensus_key_index, 2_147_483_647);
    assert_eq!(overlay_endpoint_hex, "00");
    assert!(submit.dry_run);

    let mut exit = vec!["validator-exit"];
    exit.extend(VAULT);
    exit.extend(["--validator", validator.as_str(), "--dry-run"]);
    assert!(matches!(
        parse(&exit).unwrap().command,
        Command::ValidatorExit { .. }
    ));

    let mut heartbeat = vec!["validator-heartbeat"];
    heartbeat.extend(VAULT);
    heartbeat.extend([
        "--validator",
        validator.as_str(),
        "--consensus-key-index",
        "2147483647",
        "--dry-run",
    ]);
    let Command::ValidatorHeartbeat {
        consensus_key_index,
        submit,
        ..
    } = parse(&heartbeat).unwrap().command
    else {
        panic!("not a validator heartbeat");
    };
    assert_eq!(consensus_key_index, 2_147_483_647);
    assert!(submit.dry_run);

    let mut rotate = vec!["validator-rotate"];
    rotate.extend(VAULT);
    rotate.extend([
        "--validator",
        validator.as_str(),
        "--consensus-key-index",
        "2147483646",
        "--overlay-endpoint-hex",
        "00",
        "--dry-run",
    ]);
    assert!(matches!(
        parse(&rotate).unwrap().command,
        Command::ValidatorRotate { .. }
    ));

    let mut endpoint = vec!["validator-endpoint"];
    endpoint.extend(VAULT);
    endpoint.extend([
        "--validator",
        validator.as_str(),
        "--consensus-key-index",
        "2147483647",
        "--overlay-endpoint-hex",
        "00",
        "--dry-run",
    ]);
    let Command::ValidatorEndpoint {
        consensus_key_index,
        overlay_endpoint_hex,
        submit,
        ..
    } = parse(&endpoint).unwrap().command
    else {
        panic!("not a validator endpoint update");
    };
    assert_eq!(consensus_key_index, 2_147_483_647);
    assert_eq!(overlay_endpoint_hex, "00");
    assert!(submit.dry_run);

    let mut commission = vec!["validator-commission"];
    commission.extend(VAULT);
    commission.extend([
        "--validator",
        validator.as_str(),
        "--commission-bps",
        "250",
        "--dry-run",
    ]);
    let Command::ValidatorCommission {
        commission_bps,
        submit,
        ..
    } = parse(&commission).unwrap().command
    else {
        panic!("not a validator commission update");
    };
    assert_eq!(commission_bps, 250);
    assert!(submit.dry_run);

    let mut reward = vec!["reward-address"];
    reward.extend(VAULT);
    reward.extend(["--position", position.as_str(), "--to", "dtrai1destination"]);
    assert!(matches!(
        parse(&reward).unwrap().command,
        Command::RewardAddress { .. }
    ));

    let mut reward_lock = vec!["reward-lock"];
    reward_lock.extend(VAULT);
    reward_lock.extend(["--position", position.as_str(), "--to", "dtrai1destination"]);
    assert!(matches!(
        parse(&reward_lock).unwrap().command,
        Command::RewardAddress { .. }
    ));
}

#[test]
fn validator_key_export_keeps_the_node_secret_paths_explicit() {
    let mut arguments = vec!["validator-key-export"];
    arguments.extend(VAULT);
    arguments.extend([
        "--account",
        "3",
        "--consensus-key-index",
        "2147483647",
        "--validator-key-file",
        "validator.key",
        "--validator-key-password-file",
        "validator.password",
    ]);
    let Command::ValidatorKeyExport {
        account,
        consensus_key_index,
        validator_key_file,
        validator_key_password_file,
        ..
    } = parse(&arguments).unwrap().command
    else {
        panic!("not a validator key export");
    };
    assert_eq!(account, 3);
    assert_eq!(consensus_key_index, 2_147_483_647);
    assert_eq!(
        validator_key_file,
        std::path::PathBuf::from("validator.key")
    );
    assert_eq!(
        validator_key_password_file,
        std::path::PathBuf::from("validator.password")
    );
}

#[test]
fn heartbeat_fee_key_export_keeps_the_hot_key_paths_explicit() {
    let mut arguments = vec!["validator-heartbeat-fee-key-export"];
    arguments.extend(VAULT);
    arguments.extend([
        "--account",
        "3",
        "--heartbeat-fee-key-index",
        "2147418111",
        "--heartbeat-fee-key-file",
        "heartbeat.key",
        "--heartbeat-fee-key-password-file",
        "heartbeat.password",
        "--network",
        "testnet",
    ]);
    let parsed = parse(&arguments).unwrap();
    assert_eq!(parsed.network, Network::Testnet);
    let Command::ValidatorHeartbeatFeeKeyExport {
        account,
        heartbeat_fee_key_index,
        heartbeat_fee_key_file,
        heartbeat_fee_key_password_file,
        ..
    } = parsed.command
    else {
        panic!("not a heartbeat fee key export");
    };
    assert_eq!(account, 3);
    assert_eq!(heartbeat_fee_key_index, 2_147_418_111);
    assert_eq!(
        heartbeat_fee_key_file,
        std::path::PathBuf::from("heartbeat.key")
    );
    assert_eq!(
        heartbeat_fee_key_password_file,
        std::path::PathBuf::from("heartbeat.password")
    );
}

#[test]
fn service_only_commands_need_no_wallet() {
    assert!(parse(&["info", "--service", "http://127.0.0.1:28701"]).is_ok());
    assert!(parse(&["validators"]).is_ok());
    assert!(parse(&["status", "--transaction", "ab"]).is_ok());
}

#[test]
fn without_a_service_the_wallet_settings_decide() {
    let mut arguments = vec!["balance"];
    arguments.extend(VAULT);
    let Command::Balance { online, .. } = parse(&arguments).unwrap().command else {
        panic!("not a balance");
    };
    assert_eq!(online.endpoint.service, None);
    assert_eq!(online.endpoint.fallback, None);
    assert_eq!(online.account, 0);
}

#[test]
fn the_public_api_and_a_fallback_are_named_on_the_command_line() {
    let mut arguments = vec!["balance"];
    arguments.extend(VAULT);
    arguments.extend(["--service", "public", "--fallback", "node"]);
    let Command::Balance { online, .. } = parse(&arguments).unwrap().command else {
        panic!("not a balance");
    };
    assert_eq!(online.endpoint.service.as_deref(), Some("public"));
    assert_eq!(online.endpoint.fallback.as_deref(), Some("node"));
    assert!(parse(&["info", "--service", "public"]).is_ok());
}

#[test]
fn json_output_is_a_global_option() {
    let mut arguments = vec!["balance"];
    arguments.extend(VAULT);
    arguments.extend(["--output", "json"]);
    assert_eq!(parse(&arguments).unwrap().output, Some(Format::Json));
}

#[test]
fn no_command_opens_the_menu() {
    assert!(matches!(
        parse(&[]).unwrap().command,
        Command::Interactive(_)
    ));
}

#[test]
fn the_daemon_listens_locally_by_default() {
    let mut arguments = vec!["daemon"];
    arguments.extend(VAULT);
    let Command::Daemon(daemon) = parse(&arguments).unwrap().command else {
        panic!("not a daemon");
    };
    assert!(daemon.listen.is_none());
    assert!(!daemon.allow_remote);
    assert_eq!(daemon.auto_compound, None);
    assert_eq!(daemon.auto_fee, "normal");

    arguments.extend(["--auto-sweep-min", "5"]);
    assert!(
        parse(&arguments).is_err(),
        "a sweep minimum needs a sweep target"
    );
    arguments.extend(["--auto-sweep-to", "dtrai1cold", "--auto-compound", "40"]);
    let Command::Daemon(daemon) = parse(&arguments).unwrap().command else {
        panic!("not a daemon");
    };
    assert_eq!(daemon.auto_sweep_to.as_deref(), Some("dtrai1cold"));
    assert_eq!(daemon.auto_compound, Some(40));
    assert_eq!(daemon.confirmations, None);
}

#[test]
fn the_daemon_reports_payments_again_after_two_or_more_confirmations() {
    let mut arguments = vec!["daemon"];
    arguments.extend(VAULT);
    arguments.extend(["--confirmations", "10"]);
    let Command::Daemon(daemon) = parse(&arguments).unwrap().command else {
        panic!("not a daemon");
    };
    assert_eq!(daemon.confirmations, Some(10));
    let mut once = vec!["daemon"];
    once.extend(VAULT);
    once.extend(["--confirmations", "1"]);
    assert!(
        parse(&once).is_err(),
        "one confirmation is the finalized event"
    );
}

#[test]
fn a_send_can_take_the_fee_out_of_the_amount() {
    let mut arguments = vec!["send"];
    arguments.extend(VAULT);
    arguments.extend(["--to", "dtrai1x", "--amount", "1"]);
    let Command::Send { subtract_fee, .. } = parse(&arguments).unwrap().command else {
        panic!("not a send");
    };
    assert!(!subtract_fee);
    arguments.push("--subtract-fee");
    let Command::Send { subtract_fee, .. } = parse(&arguments).unwrap().command else {
        panic!("not a send");
    };
    assert!(subtract_fee);
}

#[test]
fn receive_addresses_can_be_shown_as_qr_codes() {
    let mut arguments = vec!["receive"];
    arguments.extend(VAULT);
    arguments.push("--qr");
    let Command::Receive { qr, .. } = parse(&arguments).unwrap().command else {
        panic!("not a receive");
    };
    assert!(qr);
}

#[test]
fn balances_of_single_addresses_and_payment_ids() {
    let mut arguments = vec!["balance"];
    arguments.extend(VAULT);
    arguments.extend(["--address", "dtrai1a", "--address", "dtrai1b", "--funded"]);
    let Command::Balance {
        funded, addresses, ..
    } = parse(&arguments).unwrap().command
    else {
        panic!("not a balance");
    };
    assert!(funded);
    assert_eq!(addresses, ["dtrai1a", "dtrai1b"]);

    let mut arguments = vec!["send"];
    arguments.extend(VAULT);
    arguments.extend([
        "--to",
        "dtrai1x",
        "--amount",
        "1",
        "--request-id",
        "payout-7",
    ]);
    let Command::Send { request_id, .. } = parse(&arguments).unwrap().command else {
        panic!("not a send");
    };
    assert_eq!(request_id.as_deref(), Some("payout-7"));
}

#[test]
fn address_proofs_keep_their_files_explicit() {
    let Command::AddressWords { address } = parse(&["address-words", "dtrai1x"]).unwrap().command
    else {
        panic!("not address-words");
    };
    assert_eq!(address, "dtrai1x");

    let request = [
        "proof-request",
        "--address",
        "dtrai1x",
        "--request",
        "r.json",
    ];
    let Command::ProofRequest { valid_for, .. } = parse(&request).unwrap().command else {
        panic!("not a proof request");
    };
    assert_eq!(valid_for, 600);
    assert!(parse(&["proof-request", "--address", "dtrai1x"]).is_err());

    let mut prove = vec!["prove-address"];
    prove.extend(VAULT);
    prove.extend(["--request", "r.json"]);
    assert!(parse(&prove).is_err());
    prove.extend(["--proof", "p.json", "--account", "2"]);
    let Command::ProveAddress { account, .. } = parse(&prove).unwrap().command else {
        panic!("not prove-address");
    };
    assert_eq!(account, 2);

    let Command::VerifyAddressProof { request, .. } =
        parse(&["verify-address-proof", "--proof", "p.json"])
            .unwrap()
            .command
    else {
        panic!("not verify-address-proof");
    };
    assert!(request.is_none());
}

#[test]
fn logging_flags_work_with_every_command() {
    let mut arguments = vec!["balance", "-d", "--log-file", "wallet.log", "--no-color"];
    arguments.extend(VAULT);
    assert!(parse(&arguments).is_ok());
}

#[test]
fn every_command_runs_without_naming_a_wallet_file_or_a_password_file() {
    for command in [
        "balance",
        "receive",
        "history",
        "daemon",
        "init",
        "addresses",
    ] {
        assert!(parse(&[command]).is_ok(), "{command}");
    }
    let Command::Balance { online, .. } = parse(&["balance"]).unwrap().command else {
        panic!("not a balance");
    };
    assert_eq!(online.vault.file, home::wallet_file());
    assert!(online.vault.password_file.is_none());
}

#[test]
fn the_network_is_given_once_before_or_after_the_command() {
    assert_eq!(parse(&["balance"]).unwrap().network, Network::Mainnet);
    for arguments in [
        ["--network", "development", "balance"],
        ["balance", "--network", "development"],
    ] {
        assert_eq!(parse(&arguments).unwrap().network, Network::Development);
    }
    assert!(parse(&["--network", "moon", "balance"]).is_err());
}

#[test]
fn a_password_comes_from_a_file_or_from_the_command_line_but_not_both() {
    assert!(parse(&["balance", "--password", "correct horse battery"]).is_ok());
    assert!(parse(&["balance", "--password", "x", "--password-file", "pw"]).is_err());
    assert!(parse(&["init", "--generate-password"]).is_ok());
    assert!(parse(&["init", "--generate-password", "--password", "x"]).is_err());
}

#[test]
fn the_menu_takes_a_wallet_file_and_a_service() {
    assert!(parse(&["interactive", "--file", "w.vault", "--service", "public"]).is_ok());
    assert!(parse(&["--network", "testnet"]).is_ok());
}

#[test]
fn trusted_genesis_is_global_and_private_requests_accept_stable_retry_ids() {
    for command in ["balance", "send", "daemon"] {
        let mut args = vec![
            "tenrai-wallet",
            "--genesis-manifest",
            "local-genesis.json",
            command,
        ];
        args.extend(VAULT);
        if command == "send" {
            args.extend(["--to", "dtrai1x", "--amount", "1"]);
        }
        let cli = Cli::try_parse_from(args).unwrap();
        assert_eq!(
            cli.genesis_manifest.unwrap(),
            PathBuf::from("local-genesis.json")
        );
    }
    for command in ["retry", "abort"] {
        let mut args = vec![
            "tenrai-wallet",
            "private",
            command,
            "--request-id",
            "original-1",
            "--genesis-manifest",
            "local-genesis.json",
        ];
        args.extend(VAULT);
        assert!(Cli::try_parse_from(args).is_ok());
    }
    let mut args = vec![
        "tenrai-wallet",
        "private",
        "enter",
        "--request-id",
        "original-1",
        "--amount",
        "1",
        "--genesis-manifest",
        "local-genesis.json",
    ];
    args.extend(VAULT);
    assert!(Cli::try_parse_from(args).is_ok());
}
