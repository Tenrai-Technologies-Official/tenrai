mod cache_settings;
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
mod trie_preload;
mod validator_heartbeat;
mod validator_signer;

use anyhow::{Result, bail};
use cli::{ChainArgs, Command, LogArgs, ResetArgs};
use paths::{Chain, Reset, print_head};
use std::{future::Future, io::Write};
use tenrai_mining::console::{self, LogOptions};
use tenrai_node::StorageConfig;

/// The node runs on a thread of its own: Windows gives the main thread 1 MiB of stack, and a
/// snapshot start checks and installs a whole state before its runtime spreads the work.
const NODE_THREAD_STACK_BYTES: usize = 16 * 1024 * 1024;
const HISTORY_RECOVERY_EXIT_CODE: u8 = 75;

fn main() {
    process_memory::bound_heap_arenas();
    // Keep high-resolution timers active for QUIC pacing until shutdown.
    let fine_timers = tenrai_platform::fine_timers();
    let code = run_on_node_thread(node_main).unwrap_or_else(|error| {
        eprintln!("Error: {error:?}");
        1
    });
    drop(fine_timers);
    leave(code)
}

/// Flush console output before the final process exit.
fn leave(code: u8) -> ! {
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    tenrai_platform::exit_now(i32::from(code))
}

fn run_on_node_thread<F>(run: impl FnOnce() -> F + Send + 'static) -> Result<u8>
where
    F: Future<Output = Result<u8>>,
{
    let node = std::thread::Builder::new()
        .name("tenraid".to_owned())
        .stack_size(NODE_THREAD_STACK_BYTES)
        .spawn(move || {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?
                .block_on(run())
        })?;
    node.join()
        .map_err(|_| anyhow::anyhow!("the tenraid thread panicked"))?
}

async fn node_main() -> Result<u8> {
    tenrai_transport::install_pinned_provider()?;
    let cli = start::parse(std::env::args_os());
    match cli.command {
        Command::Run(args) => return Box::pin(run_command(*args, cli.log)).await,
        Command::Init(args) => {
            init_logging(&cli.log)?;
            let store = Chain::locate(&args)?.open(StorageConfig::default())?;
            print_head("initialized", store.finalized_head()?);
            Ok(())
        }
        Command::Inspect(args) => print_command_head("chain", &args, &cli.log),
        Command::VerifyStore(args) => print_command_head("verified", &args, &cli.log),
        Command::ResetDb(args) => reset(&args, Reset::Database),
        Command::ResetPeers(args) => reset(&args, Reset::PeerBook),
        Command::ValidatorEndpoint(args) => overlay_endpoint::print(&args),
        Command::PrepareGenesisValidatorSigner(args) => {
            validator_signer::prepare_genesis_validator_signer(&args)
        }
        Command::Genesis(args) => paths::print_genesis(&Chain::locate(&args)?),
        Command::ResetIdentity(args) => reset(&args, Reset::Identity),
    }?;
    Ok(0)
}

fn print_command_head(label: &str, args: &ChainArgs, log: &LogArgs) -> Result<()> {
    init_logging(log)?;
    let chain = Chain::locate(args)?;
    let head = tenrai_node::TraiDagChainStore::inspect_head(&chain.data_dir, &chain.manifest)?;
    print_head(label, head);
    Ok(())
}

async fn run_command(args: cli::RunArgs, log: LogArgs) -> Result<u8> {
    match run::run(args, log).await? {
        run::RunExit::Stopped => Ok(0),
        run::RunExit::RestartForHistoryRecovery => {
            eprintln!("tenraid recorded a history recovery handoff; restart required");
            // Return through the runtime so active snapshot workers can finish.
            Ok(HISTORY_RECOVERY_EXIT_CODE)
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::mpsc, time::Duration};

    #[test]
    fn recovery_exit_waits_for_blocking_workers() -> Result<()> {
        let (finished, completion) = mpsc::channel();
        let status = run_on_node_thread(|| async move {
            let (sender, receiver) = mpsc::channel::<()>();
            tokio::spawn(async move {
                let _sender = sender;
                std::future::pending::<()>().await;
            });
            let (started, ready) = tokio::sync::oneshot::channel();
            tokio::task::spawn_blocking(move || {
                started.send(()).unwrap();
                assert_eq!(
                    receiver.recv_timeout(Duration::from_secs(5)),
                    Err(mpsc::RecvTimeoutError::Disconnected)
                );
                finished.send(()).unwrap();
            });
            ready.await?;
            Ok(HISTORY_RECOVERY_EXIT_CODE)
        })?;
        assert_eq!(status, HISTORY_RECOVERY_EXIT_CODE);
        completion.try_recv()?;
        Ok(())
    }
}
