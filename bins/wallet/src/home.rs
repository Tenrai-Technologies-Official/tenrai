use crate::net;
use std::path::{Path, PathBuf};

const WALLET_FILE: &str = "wallet.vault";

/// The wallet a command uses when `--file` names none: one per network, beside the node's
/// folders. `%LOCALAPPDATA%\Tenrai\wallet\<network>` on Windows, `~/.tenrai/wallet/<network>`
/// elsewhere, and the working directory when the profile folder is unknown.
pub(crate) fn wallet_file() -> PathBuf {
    wallet_file_in(user_directory().as_deref(), net::name())
}

fn wallet_file_in(user_directory: Option<&Path>, network: &str) -> PathBuf {
    match user_directory {
        Some(directory) => directory.join("wallet").join(network).join(WALLET_FILE),
        None => PathBuf::from(WALLET_FILE),
    }
}

#[cfg(windows)]
fn user_directory() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA")
        .filter(|value| !value.is_empty())
        .map(|path| Path::new(&path).join("Tenrai"))
}

#[cfg(not(windows))]
fn user_directory() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .map(|path| Path::new(&path).join(".tenrai"))
}

/// The folder for what a wallet keeps apart from its own folder.
pub(crate) fn private_marks_directory() -> Option<PathBuf> {
    user_directory().map(|directory| directory.join("wallet").join("private-marks"))
}

/// The usual wallet when it exists. Commands that need no wallet, such as `info`, still follow
/// its service choice and its pinned identities.
pub(crate) fn existing_wallet_file() -> Option<PathBuf> {
    Some(wallet_file()).filter(|file| file.is_file())
}

/// The file `name` beside the wallet file, as in `wallet.vault.pass`.
pub(crate) fn beside(wallet_file: &Path, suffix: &str) -> PathBuf {
    let mut name = wallet_file.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

#[cfg(test)]
mod tests;
