mod actions;
mod prompt;
mod start;

pub(crate) use prompt::{confirm, secret};

use crate::{home, net, output::trai, session::Session};
use anyhow::Result;
use prompt::{Menu, Stop};
use start::{create, elsewhere, new_file, open, restore, restore_vault};
use std::{
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

const REFRESH_AFTER: Duration = Duration::from_secs(15);
/// Main menu entries after which the balance may have changed.
const MOVES_FUNDS: [&str; 6] = ["4", "5", "7", "8", "11", "12"];

/// Options of the menu. Without any, the wallet of the chosen network opens.
#[derive(clap::Args, Clone, Debug, Default)]
pub(crate) struct Start {
    /// Wallet file to open or create [default: wallet.vault in the Tenrai folder of your user profile]
    #[arg(long, value_name = "FILE")]
    file: Option<PathBuf>,
    /// Node (this machine's node), public (the public Tenrai API) or a URL
    #[arg(long, value_name = "SERVICE")]
    service: Option<String>,
}

const FIRST: &Menu = &[
    ("1", "Create a new wallet"),
    ("2", "Restore a wallet from its recovery phrase"),
    ("3", "Restore a wallet from a wallet file"),
    ("4", "Open a wallet file somewhere else"),
    ("0", "Quit"),
];

const START: &Menu = &[
    ("1", "Open this wallet"),
    ("2", "Open another wallet file"),
    ("3", "Create another wallet"),
    ("4", "Restore a wallet from its recovery phrase"),
    ("5", "Restore a wallet from a wallet file"),
    ("0", "Quit"),
];

const MAIN: &Menu = &[
    ("1", "Balance"),
    ("2", "Receive address"),
    ("3", "New receive address"),
    ("4", "Send"),
    ("5", "Send to several recipients"),
    ("6", "Transactions"),
    ("7", "Sweep all funds to an address"),
    ("8", "Compound small outputs"),
    ("9", "Transaction status"),
    ("10", "Watch payments live"),
    ("11", "Staking"),
    ("12", "Tools"),
    ("0", "Close the wallet"),
];

const STAKING: &Menu = &[
    ("1", "Stake positions"),
    ("2", "Validators"),
    ("3", "Stake with a validator"),
    ("4", "Unstake a position"),
    ("5", "Withdraw an unbonded position"),
    ("6", "Change the reward address of a position"),
    ("7", "Register a validator"),
    ("8", "Request a validator exit"),
    ("9", "Rotate a validator key"),
    ("10", "Export a validator key for the node"),
    ("11", "Schedule validator commission"),
    ("12", "Publish a validator heartbeat"),
    ("13", "Schedule validator endpoint change"),
    ("0", "Back"),
];

const TOOLS: &Menu = &[
    ("1", "Addresses and labels"),
    ("2", "Label a receive address"),
    ("3", "Spendable outputs"),
    ("4", "Payments received since a height"),
    ("5", "Rescan addresses"),
    ("6", "Switch account"),
    ("7", "Service information"),
    ("8", "Show the recovery phrase"),
    ("9", "Export the wallet file"),
    ("10", "Address mode: one main address or fresh addresses"),
    ("11", "Node or API"),
    ("12", "Address verification words"),
    ("13", "Prove that you own an address"),
    ("14", "Check an address proof"),
    ("15", "Burn TRAI"),
    ("0", "Back"),
];

pub(crate) struct Open {
    pub(crate) session: Session,
    file: PathBuf,
    refreshed: Instant,
    stale: bool,
    /// Catch-up progress shown while the node is behind.
    behind: Option<String>,
}

pub(crate) async fn run(start: Start) -> Result<()> {
    println!(
        "Tenrai wallet {} on {}",
        env!("CARGO_PKG_VERSION"),
        net::name()
    );
    let home = start.file.clone().unwrap_or_else(home::wallet_file);
    let service = start.service.as_deref();
    let mut straight = true;
    loop {
        match begin(&home, service, std::mem::take(&mut straight)).await {
            Ok(Some(open)) => {
                if !menu(open).await? {
                    return Ok(());
                }
            }
            Ok(None) => return Ok(()),
            Err(error) if ended(&error) => return Ok(()),
            Err(error) => report(&error),
        }
    }
}

/// The wallet to work with, or `None` to quit. The first round goes straight to the wallet
/// that is there; a missing one offers to create it.
async fn begin(home: &Path, service: Option<&str>, straight: bool) -> Result<Option<Open>> {
    let file = home.to_owned();
    let opened = if !home.is_file() {
        println!("\nThere is no wallet yet at {}", home.display());
        match prompt::choose_or(FIRST, "1")? {
            "1" => create(file, service).await?,
            "2" => restore(file, service).await?,
            "3" => restore_vault(file, service).await?,
            "4" => open(elsewhere()?, service).await?,
            _ => return Ok(None),
        }
    } else if straight {
        println!("Wallet {}", home.display());
        open(file, service).await?
    } else {
        println!("\nWallet {}", home.display());
        match prompt::choose_or(START, "1")? {
            "1" => open(file, service).await?,
            "2" => open(elsewhere()?, service).await?,
            "3" => create(new_file(home)?, service).await?,
            "4" => restore(new_file(home)?, service).await?,
            "5" => restore_vault(new_file(home)?, service).await?,
            _ => return Ok(None),
        }
    };
    Ok(Some(opened))
}

fn ended(error: &anyhow::Error) -> bool {
    matches!(error.downcast_ref::<Stop>(), Some(Stop::Ended))
}

fn report(error: &anyhow::Error) {
    match error.downcast_ref::<Stop>() {
        Some(Stop::Cancelled) => println!("Cancelled."),
        Some(Stop::Ended) => {}
        None => println!("Error: {}", crate::output::error_text(error)),
    }
}

impl Open {
    pub(crate) async fn refresh(&mut self) -> Result<()> {
        let settled = self.session.refresh().await?;
        crate::session::announce(&settled.done);
        self.session.reconcile_incoming().await?;
        self.behind = crate::ready::behind(&self.session.service).await;
        self.refreshed = Instant::now();
        self.stale = false;
        Ok(())
    }

    fn header(&self) {
        let session = &self.session;
        let name = self.file.file_name().map_or_else(
            || self.file.display().to_string(),
            |name| name.to_string_lossy().into_owned(),
        );
        println!(
            "\n{name}, account {}, {} at height {}",
            session.account.account(),
            session.info.network.as_str(),
            session.tip()
        );
        let (Ok(total), Ok(available)) = (session.account.total(), session.available()) else {
            println!("Account inventory is incomplete; refresh before spending.");
            return;
        };
        let mut line = format!(
            "Balance {} TRAI, {} available",
            trai(total),
            trai(available)
        );
        if !session.incoming.is_complete() {
            line.push_str(", unconfirmed view incomplete");
        }
        if session.incoming.total() > 0 {
            line.push_str(&format!(", {} arriving", trai(session.incoming.total())));
        }
        match session.waiting().count() {
            0 => {}
            1 => line.push_str(", 1 send pending"),
            sends => line.push_str(&format!(", {sends} sends pending")),
        }
        println!("{line}");
        if let Some(progress) = &self.behind {
            println!(
                "The node is not synchronized yet ({progress}); balances may lag behind and sends wait for it."
            );
        }
    }
}

/// Returns false when input ended and the program should quit.
async fn menu(mut open: Open) -> Result<bool> {
    loop {
        if (open.stale || open.refreshed.elapsed() > REFRESH_AFTER)
            && let Err(error) = open.refresh().await
        {
            println!("Could not refresh: {}", crate::output::error_text(&error));
        }
        open.header();
        let choice = match prompt::choose(MAIN) {
            Ok(choice) => choice,
            Err(error) if ended(&error) => return Ok(false),
            Err(error) => return Err(error),
        };
        let result = match choice {
            "0" => return Ok(true),
            "10" => {
                let (session, result) = actions::watch(open.session).await;
                open.session = session;
                result
            }
            "11" => submenu(&mut open, STAKING, actions::staking).await,
            "12" => submenu(&mut open, TOOLS, actions::tools).await,
            key => actions::main(&mut open, key).await,
        };
        open.stale |= MOVES_FUNDS.contains(&choice);
        match result {
            Err(error) if ended(&error) => return Ok(false),
            Err(error) => report(&error),
            Ok(()) => {}
        }
    }
}

async fn submenu(
    open: &mut Open,
    menu: &Menu,
    act: impl AsyncFn(&mut Open, &str) -> Result<()>,
) -> Result<()> {
    loop {
        let choice = prompt::choose(menu)?;
        if choice == "0" {
            return Ok(());
        }
        match act(open, choice).await {
            Err(error) if ended(&error) => return Err(error),
            Err(error) => report(&error),
            Ok(()) => {}
        }
    }
}

pub(crate) fn path(label: &str) -> Result<PathBuf> {
    Ok(Path::new(&prompt::required(label)?).to_owned())
}

#[cfg(test)]
mod tests;
