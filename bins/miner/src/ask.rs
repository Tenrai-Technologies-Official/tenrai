use crate::cli::Cli;
use anyhow::{Result, bail};
use std::{
    io::{self, BufRead, IsTerminal, Write},
    path::Path,
};

const WHERE_FROM: &str = "tenrai-wallet shows your address under \"Receive address\"; it creates a wallet on its first start";

/// Missing payout address error for unattended starts.
pub(crate) fn missing(config: Option<&Path>) -> String {
    let file = config.map_or_else(String::new, |path| {
        format!(", or put it into \"mining-address\" in {}", path.display())
    });
    format!(
        "a mining address is needed, the address your rewards are paid to: pass --mining-address ADDRESS, set TENRAI_MINING_ADDRESS{file}. {WHERE_FROM}"
    )
}

/// A miner started without an address asks for it and offers to remember it in its config
/// file, so the next start needs nothing.
pub(crate) fn mining_address(cli: &mut Cli) -> Result<()> {
    if cli.mining_address.is_some() || cli.benchmark.is_some() || cli.list_devices {
        return Ok(());
    }
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        bail!("{}", missing(cli.config.as_deref()));
    }
    let config = cli.config.as_deref();
    cli.mining_address = Some(dialog(&mut io::stdin().lock(), &mut io::stdout(), config)?);
    Ok(())
}

fn dialog(
    input: &mut impl BufRead,
    output: &mut impl Write,
    config: Option<&Path>,
) -> Result<String> {
    writeln!(
        output,
        "tenrai-miner needs the address your mining rewards are paid to."
    )?;
    writeln!(output, "No address yet? {WHERE_FROM}.\n")?;
    let address = loop {
        let Some(answer) = ask(input, output, "Mining address (Enter to quit): ")? else {
            bail!("no mining address was given");
        };
        match tenrai_mining::parse_address(&answer) {
            Ok(address) => break address,
            Err(problem) => writeln!(output, "That is not a Tenrai address: {problem}.")?,
        }
    };
    if let Some(path) = config {
        let question = format!("Remember it in {}? [Y/n]: ", path.display());
        if ask(input, output, &question)?.is_none_or(|answer| answer.eq_ignore_ascii_case("y")) {
            match tenrai_mining::config::set(path, "mining-address", &address) {
                Ok(()) => writeln!(
                    output,
                    "Saved; from now on the miner starts without options.\n"
                )?,
                Err(error) => writeln!(output, "Not saved: {error}.\n")?,
            }
        }
    }
    Ok(address)
}

/// The trimmed answer; `None` for an empty one or the end of input.
fn ask(
    input: &mut impl BufRead,
    output: &mut impl Write,
    question: &str,
) -> io::Result<Option<String>> {
    write!(output, "{question}")?;
    output.flush()?;
    let mut line = String::new();
    input.read_line(&mut line)?;
    let answer = line.trim();
    Ok((!answer.is_empty()).then(|| answer.to_owned()))
}

#[cfg(test)]
#[path = "tests/ask.rs"]
mod tests;
