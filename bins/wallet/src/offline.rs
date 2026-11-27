use crate::{
    Offline, Vault,
    book::Book,
    net,
    output::{self, Doc, Format},
    proof, secrets,
    settings::Settings,
};
use anyhow::{Context, Result, anyhow, bail};
use std::path::Path;
use tenrai_primitives::AddressNetwork;
use tenrai_wallet::{AddressBranch, DerivationPath, MnemonicWords, Wallet, branch_name};
use zeroize::Zeroizing;

const MAX_LISTED_ADDRESSES: u16 = 1_000;
pub(crate) const WRITE_DOWN: &str = "Write these 24 words down in this order and keep them offline.\nAnyone who has them can spend this wallet's funds.";

/// Require a new path to protect the existing vault.
pub(crate) fn make_room(file: &Path) -> Result<()> {
    if file.exists() {
        bail!(
            "{} already exists; name another file with --file, or keep using this wallet",
            file.display()
        );
    }
    if let Some(folder) = file
        .parent()
        .filter(|folder| !folder.as_os_str().is_empty())
    {
        std::fs::create_dir_all(folder)
            .with_context(|| format!("cannot create {}", folder.display()))?;
    }
    Ok(())
}

pub(crate) fn parse_branch(branch: &str) -> Result<AddressBranch> {
    match branch {
        "receive" => Ok(AddressBranch::Receive),
        "change" => Ok(AddressBranch::Change),
        _ => bail!("--branch must be receive or change"),
    }
}

fn describe(wallet: &Wallet, path: DerivationPath, network: AddressNetwork) -> Result<Doc> {
    let address = wallet.address_at(path)?;
    Ok(Doc::new()
        .put("address", address.to_text(network))
        .put("payment_uri", address.to_payment_uri(network))
        .put("verification_words", proof::words(&address, network))
        .put("account", path.account())
        .put("branch", branch_name(path.branch()))
        .put("index", path.index()))
}

fn passphrase_notice(used: bool) {
    if used {
        output::note(
            "WARNING: this wallet uses a recovery passphrase. The 24 words alone do not restore it, and a wrong passphrase opens a different, empty wallet. Check the recovery fingerprint after every restore.",
        );
    } else {
        output::note(
            "NOTE: this wallet has no recovery passphrase. Anyone holding the 24 words can restore it.",
        );
    }
}

pub(crate) fn init(vault: &Vault, generate_password: bool, format: Format) -> Result<()> {
    make_room(&vault.file)?;
    let passphrase = secrets::passphrase(vault.passphrase_file.as_deref())?;
    let (password_file, password) = if generate_password {
        let (path, password) = secrets::generate_password(&vault.file)?;
        (Some(path), password)
    } else {
        (None, secrets::new_password(vault)?)
    };
    let created = Wallet::create(
        &vault.file,
        &password,
        MnemonicWords::TwentyFour,
        &passphrase,
    )?;
    let phrase = Zeroizing::new(created.recovery_phrase().to_owned());
    let wallet = created.into_wallet();
    let password_file = password_file.map(|path| path.display().to_string());
    let document = written(vault, &wallet)?;
    if format == Format::Human {
        output::print(format, &document.put("password_file", password_file));
        println!("\n{WRITE_DOWN}\n");
        output::print_words(&phrase);
        println!();
    } else {
        let document = document
            .put("recovery_phrase", phrase.as_str())
            .put("password_file", password_file);
        output::print(format, &document);
    }
    passphrase_notice(vault.passphrase_file.is_some());
    Ok(())
}

pub(crate) fn import(vault: &Vault, mnemonic_file: &Path, format: Format) -> Result<()> {
    make_room(&vault.file)?;
    let password = secrets::new_password(vault)?;
    let passphrase = secrets::passphrase(vault.passphrase_file.as_deref())?;
    let phrase = secrets::mnemonic(mnemonic_file)?;
    let wallet = Wallet::import_mnemonic(&vault.file, &password, &phrase, &passphrase)?;
    output::print(format, &written(vault, &wallet)?);
    passphrase_notice(vault.passphrase_file.is_some());
    output::note(
        "NOTE: run `balance` against a node or the external API to find every address this wallet has used.",
    );
    Ok(())
}

pub(crate) fn import_vault(vault: &Vault, source: &Path, format: Format) -> Result<()> {
    make_room(&vault.file)?;
    let password = secrets::password(vault)?;
    let passphrase = secrets::passphrase(vault.passphrase_file.as_deref())?;
    let sealed = secrets::foreign_vault(source)?;
    let wallet = Wallet::import_vault(&vault.file, &sealed, &password, &passphrase)?;
    output::print(format, &written(vault, &wallet)?);
    passphrase_notice(vault.passphrase_file.is_some());
    Ok(())
}

/// Saves the vault fingerprint before reporting the new wallet.
fn written(vault: &Vault, wallet: &Wallet) -> Result<Doc> {
    Settings::recognise(&vault.file, wallet)?;
    Ok(Doc::new()
        .put("wallet_file", vault.file.display().to_string())
        .put("network", net::name())
        .put("recovery_fingerprint", wallet.fingerprint())
        .put("recovery_passphrase_used", vault.passphrase_file.is_some())
        .doc(
            "first_address",
            describe(wallet, DerivationPath::DEFAULT, net::address())?,
        ))
}

pub(crate) fn address_mode(file: &Path, account: u32, mode: &str, format: Format) -> Result<()> {
    let fresh = match mode {
        "single" => false,
        "fresh" => true,
        _ => bail!("the address mode is single or fresh"),
    };
    let mut book = Book::load(&Book::path(file))?;
    book.set_fresh_addresses(account, fresh);
    book.save()?;
    output::print(
        format,
        &Doc::new().put("account", account).put("address_mode", mode),
    );
    Ok(())
}

pub(crate) fn export_vault(vault: &Vault, out: &Path, format: Format) -> Result<()> {
    secrets::require_wallet(&vault.file)?;
    let password = secrets::password(vault)?;
    let passphrase = secrets::passphrase(vault.passphrase_file.as_deref())?;
    let wallet = Wallet::open(&vault.file, &password)?.unlock(&passphrase)?;
    Settings::recognise(&vault.file, &wallet)?;
    wallet.export_vault(out, &password)?;
    let document = Doc::new()
        .put("recovery_fingerprint", wallet.fingerprint())
        .put("exported_file", out.display().to_string());
    output::print(format, &document);
    Ok(())
}

pub(crate) fn address(path: &Offline, index: u32, format: Format) -> Result<()> {
    let wallet = secrets::open_wallet(&path.vault)?;
    let network = net::address();
    let derivation = DerivationPath::new(path.account, parse_branch(&path.branch)?, index)?;
    output::print(format, &describe(&wallet, derivation, network)?);
    Ok(())
}

pub(crate) fn addresses(path: &Offline, from: u32, count: u16, format: Format) -> Result<()> {
    if count == 0 || count > MAX_LISTED_ADDRESSES {
        bail!("--count must be between 1 and {MAX_LISTED_ADDRESSES}");
    }
    let last = from
        .checked_add(u32::from(count) - 1)
        .ok_or_else(|| anyhow!("--from and --count reach past the last address index"))?;
    let wallet = secrets::open_wallet(&path.vault)?;
    let network = net::address();
    let branch = parse_branch(&path.branch)?;
    let mut rows = Vec::with_capacity(usize::from(count));
    for index in from..=last {
        rows.push(describe(
            &wallet,
            DerivationPath::new(path.account, branch, index)?,
            network,
        )?);
    }
    output::print(format, &Doc::new().list("addresses", rows));
    Ok(())
}

pub(crate) fn export_recovery(vault: &Vault, confirmed: bool) -> Result<()> {
    if !confirmed {
        bail!(
            "refusing to print the recovery phrase without --i-understand-this-exposes-my-recovery-phrase"
        );
    }
    let phrase = secrets::open_wallet(vault)?.recovery_phrase()?;
    println!("{}", phrase.as_str());
    Ok(())
}
