use crate::{Vault, home, interactive::secret as ask, settings::Settings};
use anyhow::{Context, Result, bail};
use rand_core::{OsRng, RngCore};
use std::{
    io::{IsTerminal, Write},
    path::{Path, PathBuf},
};
use tenrai_wallet::{LockedWallet, Wallet, WalletError};
use zeroize::Zeroizing;

const MAX_PASSPHRASE_FILE_BYTES: u64 = 1_024;
const MAX_PASSWORD_FILE_BYTES: u64 = 4_096;
const MAX_MNEMONIC_FILE_BYTES: u64 = 4_096;
const MAX_VAULT_FILE_BYTES: u64 = 1_024;
pub(crate) const MIN_PASSWORD_BYTES: usize = 12;
const PASSWORD_ATTEMPTS: usize = 3;
/// A password kept beside the wallet, for wallets that have to open unattended.
pub(crate) const PASSWORD_SUFFIX: &str = ".pass";
pub(crate) const PASSWORD_ENV: &str = "TENRAI_WALLET_PASSWORD";

/// An opened wallet file. The password is asked for once; the wallet can be derived again,
/// as the daemon does each time it has to start its session over.
pub(crate) struct Unsealed {
    locked: LockedWallet,
    passphrase: Zeroizing<String>,
}

impl Unsealed {
    pub(crate) fn wallet(&self) -> Result<Wallet> {
        Ok(self.locked.unlock_with(&self.passphrase)?)
    }
}

pub(crate) fn unseal(vault: &Vault) -> Result<Unsealed> {
    require_wallet(&vault.file)?;
    let passphrase = passphrase(vault.passphrase_file.as_deref())?;
    let locked = match given_password(vault)? {
        Some(password) => Wallet::open(&vault.file, &password)?,
        None => ask_and_open(&vault.file)?,
    };
    let unsealed = Unsealed { locked, passphrase };
    Settings::recognise(&vault.file, &unsealed.wallet()?)?;
    Ok(unsealed)
}

pub(crate) fn open_wallet(vault: &Vault) -> Result<Wallet> {
    unseal(vault)?.wallet()
}

pub(crate) fn require_wallet(file: &Path) -> Result<()> {
    if file.is_file() {
        return Ok(());
    }
    bail!(
        "there is no wallet at {}. Start tenrai-wallet without a command to create one in the menu, or run `tenrai-wallet init`.",
        file.display()
    );
}

/// The password of an existing wallet: the first of `--password-file`, `--password` or
/// TENRAI_WALLET_PASSWORD, the file beside the wallet, and the keyboard.
pub(crate) fn password(vault: &Vault) -> Result<Zeroizing<Vec<u8>>> {
    if let Some(password) = given_password(vault)? {
        return Ok(password);
    }
    require_terminal()?;
    Ok(Zeroizing::new(
        ask(&format!("Password of {}", shown(&vault.file)))?
            .as_bytes()
            .to_vec(),
    ))
}

fn given_password(vault: &Vault) -> Result<Option<Zeroizing<Vec<u8>>>> {
    if let Some(path) = &vault.password_file {
        return password_file(path).map(Some);
    }
    if let Some(password) = &vault.password {
        if password.is_empty() {
            bail!("the password is empty");
        }
        return Ok(Some(Zeroizing::new(password.as_bytes().to_vec())));
    }
    kept_password(&vault.file)
}

/// A password this wallet opens with unattended: the environment, else the file beside it.
pub(crate) fn kept_password(wallet_file: &Path) -> Result<Option<Zeroizing<Vec<u8>>>> {
    if let Ok(password) = std::env::var(PASSWORD_ENV)
        && !password.is_empty()
    {
        return Ok(Some(Zeroizing::new(password.into_bytes())));
    }
    stored_password(wallet_file)
}

fn stored_password(wallet_file: &Path) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let stored = home::beside(wallet_file, PASSWORD_SUFFIX);
    if stored.is_file() {
        return password_file(&stored).map(Some);
    }
    Ok(None)
}

fn ask_and_open(file: &Path) -> Result<LockedWallet> {
    require_terminal()?;
    for attempt in 1..=PASSWORD_ATTEMPTS {
        let password = ask(&format!("Password of {}", shown(file)))?;
        match Wallet::open(file, password.as_bytes()) {
            Err(WalletError::Unlock) if attempt < PASSWORD_ATTEMPTS => {
                eprintln!("That password does not open the wallet. Try again.");
            }
            result => return Ok(result?),
        }
    }
    unreachable!("the last attempt returns")
}

/// The password for a wallet file that is being written: given, or typed twice.
pub(crate) fn new_password(vault: &Vault) -> Result<Zeroizing<Vec<u8>>> {
    if let Some(path) = &vault.password_file {
        return password_file(path);
    }
    if let Some(password) = &vault.password {
        return Ok(Zeroizing::new(password.as_bytes().to_vec()));
    }
    require_terminal()?;
    Ok(Zeroizing::new(choose_password()?.as_bytes().to_vec()))
}

pub(crate) fn choose_password() -> Result<Zeroizing<String>> {
    loop {
        let password = ask(&format!(
            "New password, at least {MIN_PASSWORD_BYTES} characters"
        ))?;
        if password.len() < MIN_PASSWORD_BYTES {
            println!("The password is too short.");
            continue;
        }
        if ask("Repeat the password")? != password {
            println!("The passwords differ. Try again.");
            continue;
        }
        return Ok(password);
    }
}

/// Writes a random password beside the wallet, readable by this user only.
pub(crate) fn generate_password(wallet_file: &Path) -> Result<(PathBuf, Zeroizing<Vec<u8>>)> {
    let path = home::beside(wallet_file, PASSWORD_SUFFIX);
    let mut bytes = Zeroizing::new([0_u8; 24]);
    OsRng.fill_bytes(bytes.as_mut());
    let password = Zeroizing::new(hex::encode(bytes.as_ref()).into_bytes());
    let mut file = tenrai_platform::create_private_file(&path)
        .with_context(|| format!("cannot create {}", path.display()))?;
    file.write_all(&password)?;
    file.sync_all()?;
    Ok((path, password))
}

fn require_terminal() -> Result<()> {
    if std::io::stdin().is_terminal() {
        return Ok(());
    }
    bail!(
        "the wallet needs its password: pass --password-file FILE, set TENRAI_WALLET_PASSWORD, or start it in a terminal and type it"
    );
}

fn shown(file: &Path) -> String {
    file.file_name().map_or_else(
        || file.display().to_string(),
        |name| name.to_string_lossy().into_owned(),
    )
}

pub(crate) fn password_file(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let mut value = read_bounded(path, MAX_PASSWORD_FILE_BYTES, "password")?;
    while matches!(value.last(), Some(b'\r' | b'\n')) {
        value.pop();
    }
    if value.is_empty() {
        bail!("password file is empty");
    }
    Ok(value)
}

pub(crate) fn passphrase(path: Option<&Path>) -> Result<Zeroizing<String>> {
    let Some(path) = path else {
        return Ok(Zeroizing::new(String::new()));
    };
    let bytes = read_bounded(path, MAX_PASSPHRASE_FILE_BYTES, "passphrase")?;
    let mut value = Zeroizing::new(
        std::str::from_utf8(&bytes)
            .context("passphrase file must contain UTF-8 text")?
            .to_owned(),
    );
    while matches!(value.chars().next_back(), Some('\r' | '\n')) {
        value.pop();
    }
    Ok(value)
}

pub(crate) fn mnemonic(path: &Path) -> Result<Zeroizing<String>> {
    let bytes = read_bounded(path, MAX_MNEMONIC_FILE_BYTES, "mnemonic")?;
    let phrase = Zeroizing::new(
        std::str::from_utf8(&bytes)
            .context("mnemonic file must contain UTF-8 text")?
            .to_owned(),
    );
    if phrase.trim().is_empty() {
        bail!("mnemonic file is empty");
    }
    Ok(phrase)
}

/// A wallet file from elsewhere is encrypted, so it is read without the private-file check.
pub(crate) fn foreign_vault(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    read_bounded(path, MAX_VAULT_FILE_BYTES, "wallet")
}

fn read_bounded(path: &Path, limit: u64, label: &str) -> Result<Zeroizing<Vec<u8>>> {
    let metadata =
        std::fs::metadata(path).with_context(|| format!("cannot read {}", path.display()))?;
    if !metadata.is_file() || metadata.len() > limit {
        bail!("{label} file must be a regular file no larger than {limit} bytes");
    }
    Ok(Zeroizing::new(std::fs::read(path).with_context(|| {
        format!("cannot read {}", path.display())
    })?))
}

#[cfg(test)]
mod tests;
