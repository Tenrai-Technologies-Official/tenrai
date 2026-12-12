use super::*;

// Unoptimized private commands need more stack on Windows than the runtime workers.
const COMMAND_STACK_BYTES: usize = 32 * 1024 * 1024;
const STACK_BYTES: usize = 8 * 1024 * 1024;

pub(super) fn main() -> ExitCode {
    let outcome = tenrai_transport::install_pinned_provider()
        .map_err(anyhow::Error::from)
        .and_then(|_| {
            std::thread::Builder::new()
                .name("tenrai-wallet".to_owned())
                .stack_size(COMMAND_STACK_BYTES)
                .spawn(start)
                .map_err(anyhow::Error::from)
                .and_then(|thread| {
                    thread
                        .join()
                        .unwrap_or_else(|_| Err(anyhow!("the wallet stopped unexpectedly")))
                })
        });
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Error: {}", output::error_text(&error));
            console::failure_exit()
        }
    }
}

pub(super) fn start() -> Result<()> {
    if let Some(Ok(network)) = net::typed(std::env::args()).map(|name| net::parse(&name)) {
        net::choose(network);
    }
    let cli = Cli::parse();
    net::choose(cli.network);
    private_scan::choose_manifest(cli.genesis_manifest.clone())?;
    let command = cli
        .command
        .unwrap_or_else(|| Command::Interactive(interactive::Start::default()));
    let daemon = matches!(command, Command::Daemon(_));
    if daemon || cli.log.debug || cli.log.log_file.is_some() {
        console::init(LogOptions {
            targets: &["tenrai_wallet"],
            debug: cli.log.debug,
            color: !cli.log.no_color,
            file: cli.log.log_file.as_deref(),
            stderr: !daemon,
        })
        .map_err(|error| anyhow!("cannot start logging: {error}"))?;
    }
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(STACK_BYTES)
        .build()?
        .block_on(run(command, cli.output.unwrap_or_else(Format::usual)))
}

pub(super) async fn locked(online: &Online) -> Result<(Session, OperationLock)> {
    let operation = OperationLock::acquire(&online.vault.file)?;
    let session = Session::open_for_operation(online, &operation).await?;
    Ok((session, operation))
}

pub(super) fn payload(payload: &Payload) -> Result<Vec<u8>> {
    transfer::payload(
        payload.payload_hex.as_deref(),
        payload.payload_text.as_deref(),
    )
}

pub(super) async fn run(command: Command, format: Format) -> Result<()> {
    match command {
        Command::Private { command } => private::run(command, format).await,
        Command::Native { command } => native::run(command, format).await,
        Command::Init {
            vault,
            generate_password,
        } => offline::init(&vault, generate_password, format),
        Command::Import {
            vault,
            mnemonic_file,
            from_vault,
        } => match (mnemonic_file, from_vault) {
            (Some(mnemonic_file), _) => offline::import(&vault, &mnemonic_file, format),
            (None, Some(from_vault)) => offline::import_vault(&vault, &from_vault, format),
            (None, None) => Err(anyhow!("--mnemonic-file or --from-vault is required")),
        },
        Command::ExportVault { vault, out } => offline::export_vault(&vault, &out, format),
        Command::AddressMode {
            file,
            account,
            mode,
        } => offline::address_mode(&file, account, &mode, format),
        Command::Address { path, index } => offline::address(&path, index, format),
        Command::Addresses { path, from, count } => offline::addresses(&path, from, count, format),
        Command::AddressWords { address } => proof::address_words(&address, format),
        Command::ProofRequest {
            address,
            valid_for,
            request,
        } => proof::request(&address, valid_for, &request, format),
        Command::ProveAddress {
            vault,
            account,
            request,
            proof: file,
        } => proof::prove(&vault, account, &request, &file, format),
        Command::VerifyAddressProof {
            proof: file,
            request,
        } => proof::verify_files(&file, request.as_deref(), format),
        Command::MultisigMember {
            vault,
            account,
            branch,
            index,
        } => multisig::member(
            &vault,
            multisig::Member {
                account,
                branch: &branch,
                index,
            },
            format,
        ),
        Command::MultisigCreate {
            threshold,
            member_keys,
            descriptor,
        } => multisig::create(threshold, &member_keys, &descriptor, format),
        Command::MultisigInspect { descriptor } => {
            multisig::inspect_descriptor(&descriptor, format)
        }
        Command::MultisigBuild {
            endpoint,
            descriptor,
            package,
            recipients,
            change,
            fee,
            payload: bytes,
        } => {
            multisig::build(
                &endpoint,
                &descriptor,
                &package,
                &recipients,
                &change,
                &fee,
                payload(&bytes)?,
                format,
            )
            .await
        }
        Command::MultisigConsolidateBuild {
            endpoint,
            descriptor,
            package,
            fee,
            max_inputs,
        } => {
            multisig::consolidate_build(&endpoint, &descriptor, &package, &fee, max_inputs, format)
                .await
        }
        Command::MultisigPackageInspect { package } => multisig::inspect_package(&package, format),
        Command::MultisigSign {
            vault,
            package,
            signed_package,
            account,
            branch,
            index,
            approve_template,
        } => multisig::sign(
            &vault,
            &package,
            &signed_package,
            multisig::Member {
                account,
                branch: &branch,
                index,
            },
            approve_template,
            format,
        ),
        Command::MultisigCombine {
            packages,
            combined_package,
        } => multisig::combine(&packages, &combined_package, format),
        Command::MultisigSubmit { endpoint, package } => {
            multisig::submit(&endpoint, &package, format).await
        }
        Command::ExportRecovery {
            vault,
            i_understand_this_exposes_my_recovery_phrase,
        } => offline::export_recovery(&vault, i_understand_this_exposes_my_recovery_phrase),
        Command::Receive { online, qr } => {
            session::receive(&mut Session::open(&online).await?, qr, format).await
        }
        Command::NewAddress { online, label, qr } => {
            let (mut session, operation) = locked(&online).await?;
            session::new_address(&mut session, &operation, label, qr, format).await
        }
        Command::Balance {
            online,
            funded,
            addresses,
        } => {
            session::balance(
                &mut Session::open(&online).await?,
                funded,
                &addresses,
                format,
            )
            .await
        }
        Command::Outputs {
            online,
            address,
            largest,
            after,
            limit,
        } => session::output_page(
            &Session::open(&online).await?,
            address.as_deref(),
            largest,
            after.as_deref(),
            limit,
            format,
        ),
        Command::History { online, limit } => {
            session::history(&mut Session::open(&online).await?, limit, format).await
        }
        Command::Received {
            online,
            since,
            change,
        } => session::received(&Session::open(&online).await?, since, change, format).await,
        Command::Send {
            online,
            to,
            amount,
            payload: bytes,
            request_id,
            subtract_fee,
            compound_first,
            mut submit,
        } => {
            submit.compound_first = compound_first;
            let bytes = payload(&bytes)?;
            let (mut session, operation) = locked(&online).await?;
            transfer::send(
                &mut session,
                &operation,
                &to,
                &amount,
                transfer::PaymentOptions {
                    payload: bytes,
                    request: request_id,
                    subtract_fee,
                },
                &submit,
                format,
            )
            .await
        }
        Command::SendMany {
            online,
            recipients,
            payload: bytes,
            request_id,
            subtract_fee,
            compound_first,
            mut submit,
        } => {
            submit.compound_first = compound_first;
            let bytes = payload(&bytes)?;
            let (mut session, operation) = locked(&online).await?;
            transfer::send_many(
                &mut session,
                &operation,
                &recipients,
                transfer::PaymentOptions {
                    payload: bytes,
                    request: request_id,
                    subtract_fee,
                },
                &submit,
                format,
            )
            .await
        }
        Command::Sweep {
            online,
            to,
            request_id,
            submit,
        } => {
            let (mut session, operation) = locked(&online).await?;
            transfer::sweep(
                &mut session,
                &operation,
                Some(&to),
                request_id,
                &submit,
                format,
            )
            .await
        }
        Command::Burn {
            online,
            amount,
            request_id,
            yes,
            submit,
        } => {
            let (mut session, operation) = locked(&online).await?;
            transfer::burn(
                &mut session,
                &operation,
                &amount,
                request_id,
                yes,
                &submit,
                format,
            )
            .await
        }
        Command::Compound { online, submit } => {
            let (mut session, operation) = locked(&online).await?;
            transfer::sweep(&mut session, &operation, None, None, &submit, format).await
        }
        Command::Stake {
            online,
            validator,
            amount,
            submit,
        } => {
            let (mut session, operation) = locked(&online).await?;
            staking::stake(
                &mut session,
                &operation,
                &validator,
                &amount,
                &submit,
                format,
            )
            .await
        }
        Command::Unstake {
            online,
            position,
            submit,
        } => {
            let (mut session, operation) = locked(&online).await?;
            let leave = staking::Leave::Unbond;
            staking::leave(&mut session, &operation, &position, leave, &submit, format).await
        }
        Command::Withdraw {
            online,
            position,
            submit,
        } => {
            let (mut session, operation) = locked(&online).await?;
            let leave = staking::Leave::Withdraw;
            staking::leave(&mut session, &operation, &position, leave, &submit, format).await
        }
        Command::Positions { online } => {
            staking::positions(&Session::open(&online).await?, format).await
        }
        Command::Validators { endpoint } => {
            let connected = connect::connect(&endpoint, None).await?;
            staking::validators(&connected.service, format).await
        }
        Command::ValidatorRegister {
            online,
            amount,
            commission_bps,
            consensus_key_index,
            overlay_endpoint_hex,
            reward_address,
            submit,
        } => {
            let (mut session, operation) = locked(&online).await?;
            staking::register(
                &mut session,
                &operation,
                staking::Registration {
                    amount: &amount,
                    commission_bps,
                    consensus_key_index,
                    overlay_endpoint_hex: &overlay_endpoint_hex,
                    reward_address: reward_address.as_deref(),
                },
                &submit,
                format,
            )
            .await
        }
        Command::ValidatorExit {
            online,
            validator,
            submit,
        } => {
            let (mut session, operation) = locked(&online).await?;
            staking::validator_exit(&mut session, &operation, &validator, &submit, format).await
        }
        Command::ValidatorHeartbeat {
            online,
            validator,
            consensus_key_index,
            submit,
        } => {
            let (mut session, operation) = locked(&online).await?;
            staking::heartbeat(
                &mut session,
                &operation,
                &validator,
                consensus_key_index,
                &submit,
                format,
            )
            .await
        }
        Command::ValidatorRotate {
            online,
            validator,
            consensus_key_index,
            overlay_endpoint_hex,
            submit,
        } => {
            let (mut session, operation) = locked(&online).await?;
            staking::rotate(
                &mut session,
                &operation,
                &validator,
                consensus_key_index,
                &overlay_endpoint_hex,
                &submit,
                format,
            )
            .await
        }
        Command::ValidatorEndpoint {
            online,
            validator,
            consensus_key_index,
            overlay_endpoint_hex,
            submit,
        } => {
            let (mut session, operation) = locked(&online).await?;
            staking::update_endpoint(
                &mut session,
                &operation,
                &validator,
                consensus_key_index,
                &overlay_endpoint_hex,
                &submit,
                format,
            )
            .await
        }
        Command::ValidatorCommission {
            online,
            validator,
            commission_bps,
            submit,
        } => {
            let (mut session, operation) = locked(&online).await?;
            staking::schedule_commission(
                &mut session,
                &operation,
                &validator,
                commission_bps,
                &submit,
                format,
            )
            .await
        }
        Command::RewardAddress {
            online,
            position,
            to,
            submit,
        } => {
            let (mut session, operation) = locked(&online).await?;
            staking::reward_address(&mut session, &operation, &position, &to, &submit, format).await
        }
        Command::ValidatorKeyExport {
            vault,
            account,
            consensus_key_index,
            validator_key_file,
            validator_key_password_file,
        } => staking::export_validator_key(
            &secrets::open_wallet(&vault)?,
            account,
            consensus_key_index,
            &validator_key_file,
            &secrets::password_file(&validator_key_password_file)?,
            format,
        ),
        Command::ValidatorHeartbeatFeeKeyExport {
            vault,
            account,
            heartbeat_fee_key_index,
            heartbeat_fee_key_file,
            heartbeat_fee_key_password_file,
        } => staking::export_heartbeat_fee_key(
            &secrets::open_wallet(&vault)?,
            account,
            heartbeat_fee_key_index,
            &heartbeat_fee_key_file,
            &secrets::password_file(&heartbeat_fee_key_password_file)?,
            net::address(),
            format,
        ),
        Command::ValidatorKeyCheck {
            validator_key_file,
            validator_key_password_file,
        } => staking::check_validator_key(
            &validator_key_file,
            &secrets::password_file(&validator_key_password_file)?,
            format,
        ),
        Command::ValidatorHeartbeatFeeKeyCheck {
            heartbeat_fee_key_file,
            heartbeat_fee_key_password_file,
        } => staking::check_heartbeat_fee_key(
            &heartbeat_fee_key_file,
            &secrets::password_file(&heartbeat_fee_key_password_file)?,
            net::address(),
            format,
        ),
        Command::Status {
            endpoint,
            transaction,
            wait,
        } => {
            let connected = connect::connect(&endpoint, None).await?;
            follow::status(
                &connected.service,
                &transaction,
                wait,
                connected.ignore_payloads,
                format,
            )
            .await
        }
        Command::Info { endpoint } => connect::info(&endpoint, format).await,
        Command::Watch { online } => live::watch(Session::open(&online).await?, format).await.1,
        Command::Daemon(arguments) => daemon::run(*arguments).await,
        Command::Interactive(start) => interactive::run(start).await,
    }
}
