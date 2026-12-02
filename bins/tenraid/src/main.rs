mod cli;
mod config;
mod history_recovery;
mod metrics;
mod overlay_endpoint;
mod paths;
mod peers;
mod process_memory;
mod run;
mod start;
mod status;
mod validator_heartbeat;
mod validator_signer;

use anyhow::{Result, bail};
use cli::{Command, LogArgs, ResetArgs};
use paths::{Chain, Reset, print_head};
use tenrai_mining::console::{self, LogOptions};
use tenrai_node::StorageConfig;

/// The node runs on a thread of its own: Windows gives the main thread 1 MiB of stack, and a
/// snapshot start checks and installs a whole state before its runtime spreads the work.
const NODE_THREAD_STACK_BYTES: usize = 16 * 1024 * 1024;

fn main() -> Result<()> {
    // Keep high-resolution timers active for QUIC pacing until shutdown.
    let _fine_timers = tenrai_platform::fine_timers();
    let node = std::thread::Builder::new()
        .name("tenraid".to_owned())
        .stack_size(NODE_THREAD_STACK_BYTES)
        .spawn(|| {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?
                .block_on(node_main())
        })?;
    node.join()
        .map_err(|_| anyhow::anyhow!("the tenraid thread panicked"))?
}

async fn node_main() -> Result<()> {
    tenrai_transport::install_pinned_provider()?;
    let cli = start::parse(std::env::args_os());
    let chain = match cli.command {
        Command::Run(args) => return Box::pin(run_command(*args, cli.log)).await,
        Command::Init(args) => ("initialized", args),
        Command::Inspect(args) => ("chain", args),
        Command::VerifyStore(args) => ("verified", args),
        Command::ResetDb(args) => return reset(&args, Reset::Database),
        Command::ResetPeers(args) => return reset(&args, Reset::PeerBook),
        Command::ValidatorEndpoint(args) => return overlay_endpoint::print(&args),
        Command::PrepareGenesisValidatorSigner(args) => {
            return validator_signer::prepare_genesis_validator_signer(&args);
        }
        Command::Genesis(args) => return paths::print_genesis(&Chain::locate(&args)?),
        Command::ResetIdentity(args) => return reset(&args, Reset::Identity),
    };
    init_logging(&cli.log)?;
    let (label, args) = chain;
    print_head(
        label,
        &Chain::locate(&args)?.open(StorageConfig::default())?,
    )
}

async fn run_command(args: cli::RunArgs, log: LogArgs) -> Result<()> {
    match run::run(args, log).await? {
        run::RunExit::Stopped => Ok(()),
        run::RunExit::RestartForHistoryRecovery => {
            eprintln!("tenraid recorded a history recovery handoff; restart required");
            std::process::exit(75);
        }
    }
}

fn reset(args: &ResetArgs, reset: Reset) -> Result<()> {
    let chain = Chain::locate(&args.chain)?;
    let files = chain.files(reset);
    let listed = files
        .iter()
        .map(|path| path.display().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    if !args.yes {
        bail!("this deletes {listed}; run again with --yes");
    }
    let deleted = chain.reset(reset)?;
    if deleted.is_empty() {
        println!("nothing to delete at {listed}");
    }
    for path in &deleted {
        println!("deleted {}", path.display());
    }
    if reset == Reset::Identity && !deleted.is_empty() {
        println!("the next start creates a new identity; share the new --peer value it logs");
    }
    Ok(())
}

pub(crate) fn init_logging(log: &LogArgs) -> Result<()> {
    console::init(LogOptions {
        targets: &["tenraid", "tenrai_node", "tenrai_traidag_storage"],
        debug: log.debug,
        color: !log.no_color,
        file: log.log_file.as_deref(),
        stderr: false,
    })?;
    Ok(())
}
