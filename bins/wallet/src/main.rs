mod book;
mod connect;
mod daemon;
mod details;
mod follow;
mod home;
mod interactive;
mod journal;
mod live;
mod multisig;
mod native;
mod net;
mod offline;
mod output;
mod private;
mod private_pending;
mod private_scan;
mod proof;
mod qr;
mod ready;
mod refund_watch;
mod secrets;
mod session;
mod settings;
mod signing;
mod socket;
mod staking;
mod store;
mod transfer;
mod trust;

use anyhow::{Result, anyhow};
use clap::{Args, Parser, Subcommand};
use output::Format;
use session::{OperationLock, Session};
use std::{path::PathBuf, process::ExitCode};
use tenrai_client_api::Network;
use tenrai_mining::console::{self, LogOptions};
use tenrai_primitives::{Hash384, params::wallet::ADDRESS_PROOF_VALID_FOR};

mod cli;
pub(crate) use cli::*;
mod dispatch;
use dispatch::*;

#[derive(Parser)]
#[command(
    name = "tenrai-wallet",
    version,
    about = "Non-custodial Tenrai wallet for the command line",
    after_help = START_HELP
)]
struct Cli {
    /// Lines for reading (human), key=value lines (text) or JSON [default: human on a terminal, else text]
    #[arg(long, global = true, value_enum, help_heading = "General")]
    output: Option<Format>,
    /// mainnet, testnet, testnet100 or development; each has its own ports and wallet folder
    #[arg(
        long,
        global = true,
        default_value = "mainnet",
        value_parser = net::parse,
        help_heading = "General"
    )]
    network: Network,
    /// Trusted local test-network Genesis manifest; Mainnet uses its compiled root
    #[arg(long, global = true, value_name = "FILE", help_heading = "General")]
    genesis_manifest: Option<PathBuf>,
    #[command(flatten)]
    log: Log,
    #[command(subcommand)]
    command: Option<Command>,
}

#[cfg(test)]
mod tests;
