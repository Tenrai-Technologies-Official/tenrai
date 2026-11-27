use super::{Open, path, prompt, prompt::Stop};
use crate::{
    Endpoint,
    connect::{self, Connected},
    net, offline, output, secrets,
    session::Session,
    settings::{self, Settings},
};
use anyhow::{Result, bail};
use std::{
    path::{Path, PathBuf},
    time::Instant,
};
use tenrai_primitives::params::network::PUBLIC_API_URL;
use tenrai_wallet::{LockedWallet, MnemonicWords, Wallet, WalletError};
use zeroize::Zeroizing;

const ATTEMPTS: usize = 3;

pub(super) fn elsewhere() -> Result<PathBuf> {
    let file = path("Wallet file")?;
    if !file.is_file() {
        bail!("{} does not exist", file.display());
    }
    Ok(file)
}

pub(super) async fn open(file: PathBuf, service: Option<&str>) -> Result<Open> {
    let locked = unseal(&file)?;
    let wallet = unlock(&locked, &file)?;
    connect(wallet, file, service).await
}

/// Opens with the password kept for this wallet, else asks for it. An empty answer leaves the
/// dialog; a wrong password may be typed again.
fn unseal(file: &Path) -> Result<LockedWallet> {
    if let Some(password) = secrets::kept_password(file)? {
        match Wallet::open(file, &password) {
            Err(WalletError::Unlock) => {
                println!("The stored password does not open this wallet.");
            }
            result => return Ok(result?),
        }
    }
    for attempt in 1..=ATTEMPTS {
        let password = prompt::secret("Password")?;
        if password.is_empty() {
            return Err(Stop::Cancelled.into());
        }
        match Wallet::open(file, password.as_bytes()) {
            Err(WalletError::Unlock) if attempt < ATTEMPTS => {
                println!("That password does not open the wallet. Try again.");
            }
            result => return Ok(result?),
        }
    }
    Err(Stop::Cancelled.into())
}

/// Asks for the recovery passphrase only when the wallet has one. A wallet opened here before
/// is recognised by its fingerprint, so a mistyped passphrase cannot open an empty one.
fn unlock(locked: &LockedWallet, file: &Path) -> Result<Wallet> {
    let Some(known) = Settings::fingerprint_of(file)? else {
        let passphrase = prompt::secret("Recovery passphrase, or Enter if the wallet has none")?;
        if !passphrase.is_empty() && prompt::secret("Repeat the recovery passphrase")? != passphrase
        {
            bail!("the passphrases differ");
        }
        let wallet = locked.unlock_with(&passphrase)?;
        Settings::recognise(file, &wallet)?;
        println!("Recovery fingerprint {}", wallet.fingerprint());
        return Ok(wallet);
    };
    let plain = locked.unlock_with("")?;
    if plain.fingerprint() == known {
        return Ok(plain);
    }
    for _ in 0..ATTEMPTS {
        let passphrase = prompt::secret("Recovery passphrase")?;
        if passphrase.is_empty() {
            return Err(Stop::Cancelled.into());
        }
        let wallet = locked.unlock_with(&passphrase)?;
        if wallet.fingerprint() == known {
            return Ok(wallet);
        }
        println!("That passphrase opens another wallet than this file's. Try again.");
    }
    Err(Stop::Cancelled.into())
}

/// A free file name beside the wallet that is already there.
pub(super) fn new_file(home: &Path) -> Result<PathBuf> {
    let folder = home.parent().unwrap_or_else(|| Path::new(""));
    let free = (2..)
        .map(|number| folder.join(format!("wallet-{number}.vault")))
        .find(|candidate| !candidate.exists())
        .expect("some number is free");
    let file = PathBuf::from(prompt::with_default(
        "File for the new wallet",
        &free.display().to_string(),
    )?);
    if file.exists() {
        bail!(
            "{} already exists; choose another file name",
            file.display()
        );
    }
    Ok(file)
}

fn new_passphrase() -> Result<Zeroizing<String>> {
    if !prompt::yes_no(
        "Add a recovery passphrase? It is needed with the 24 words for every restore",
        false,
    )? {
        return Ok(Zeroizing::new(String::new()));
    }
    loop {
        let passphrase = prompt::secret("Recovery passphrase")?;
        if prompt::secret("Repeat the recovery passphrase")? == passphrase {
            return Ok(passphrase);
        }
        println!("The passphrases differ. Try again.");
    }
}

fn kept(file: &Path, wallet: &Wallet) -> Result<()> {
    Settings::recognise(file, wallet)?;
    println!("\nYour wallet file is {}", file.display());
    println!(
        "It opens with your password. Copy it to keep a backup; the 24 words restore the wallet without it."
    );
    Ok(())
}

pub(super) async fn create(file: PathBuf, service: Option<&str>) -> Result<Open> {
    offline::make_room(&file)?;
    let password = secrets::choose_password()?;
    let passphrase = new_passphrase()?;
    let created = Wallet::create(
        &file,
        password.as_bytes(),
        MnemonicWords::TwentyFour,
        &passphrase,
    )?;
    println!("\n{}\n", offline::WRITE_DOWN);
    output::print_words(created.recovery_phrase());
    let wallet = created.into_wallet();
    println!("\nRecovery fingerprint {}", wallet.fingerprint());
    if !passphrase.is_empty() {
        println!("The words alone do not restore this wallet; the passphrase is needed as well.");
    }
    kept(&file, &wallet)?;
    prompt::pause("\nPress Enter once the words are written down. ")?;
    connect(wallet, file, service).await
}

pub(super) async fn restore(file: PathBuf, service: Option<&str>) -> Result<Open> {
    offline::make_room(&file)?;
    let phrase = Zeroizing::new(prompt::required(
        "Recovery phrase, 24 words separated by spaces or commas",
    )?);
    let password = secrets::choose_password()?;
    let passphrase = prompt::secret("Recovery passphrase, or Enter if the wallet has none")?;
    let wallet = Wallet::import_mnemonic(&file, password.as_bytes(), &phrase, &passphrase)?;
    println!(
        "Restored. Recovery fingerprint {}; it must match the one shown when the wallet was created.",
        wallet.fingerprint()
    );
    kept(&file, &wallet)?;
    connect(wallet, file, service).await
}

pub(super) async fn restore_vault(file: PathBuf, service: Option<&str>) -> Result<Open> {
    offline::make_room(&file)?;
    let source = path("Wallet file to restore from, such as one exported by the web wallet")?;
    let sealed = secrets::foreign_vault(&source)?;
    let password = prompt::secret("Password of that file")?;
    let passphrase = prompt::secret("Recovery passphrase, or Enter if the wallet has none")?;
    let wallet = Wallet::import_vault(&file, &sealed, password.as_bytes(), &passphrase)?;
    println!(
        "Restored with the same password. Recovery fingerprint {}.",
        wallet.fingerprint()
    );
    kept(&file, &wallet)?;
    connect(wallet, file, service).await
}

pub(super) fn export_vault(wallet: &Wallet) -> Result<()> {
    let out = path("File to write")?;
    if out.exists() {
        bail!("{} already exists; choose another file name", out.display());
    }
    let password = secrets::choose_password()?;
    wallet.export_vault(&out, password.as_bytes())?;
    println!(
        "Wrote {}. It opens with the password just chosen and the recovery passphrase, if the wallet has one.",
        out.display()
    );
    Ok(())
}

/// Connects without a question: the saved choice, else this machine's node, else the public
/// API. Only a failure asks where to connect instead.
async fn connect(wallet: Wallet, file: PathBuf, service: Option<&str>) -> Result<Open> {
    let mut endpoint = endpoint(service);
    let connected = loop {
        println!("Connecting ...");
        match connect::connect(&endpoint, Some(&file)).await {
            Ok(connected) => break connected,
            Err(error) => {
                println!("Could not connect: {}", crate::output::error_text(&error));
                let service = choose_service(&file)?;
                remember(&file, &service)?;
                endpoint = self::endpoint(Some(&service));
            }
        }
    };
    println!(
        "Connected to {}. Scanning addresses ...",
        connected.service.key()
    );
    let mut session = Session::attach(wallet, connected, &file, 0, None).await?;
    session.reconcile_incoming().await?;
    let behind = crate::ready::behind(&session.service).await;
    Ok(Open {
        session,
        file,
        refreshed: Instant::now(),
        stale: false,
        behind,
    })
}

/// Offers this machine's node, the public API or another address, starting from the saved choice.
pub(super) fn choose_service(file: &Path) -> Result<String> {
    let ports = net::ports();
    let node_url = ports.rpc_url();
    let current = Settings::load(&Settings::path(file))?.service.map_or_else(
        || node_url.clone(),
        |saved| settings::service_url(&saved, ports),
    );
    let default = match current.as_str() {
        url if url == node_url => "1",
        PUBLIC_API_URL => "2",
        _ => "3",
    };
    let node = format!("This machine's node, {node_url}");
    let public = format!("The public Tenrai API, {PUBLIC_API_URL}");
    println!("\nConnect to");
    let menu = [
        ("1", node.as_str()),
        ("2", public.as_str()),
        ("3", "Another node or API address"),
        ("0", "Cancel"),
    ];
    Ok(match prompt::choose_or(&menu, default)? {
        "1" => settings::NODE.to_owned(),
        "2" => settings::PUBLIC.to_owned(),
        "3" if default == "3" => prompt::with_default("Node or API address", &current)?,
        "3" => prompt::required("Node or API address")?,
        _ => return Err(Stop::Cancelled.into()),
    })
}

/// Connects to the service chosen in the menu.
pub(super) async fn reach(service: &str, file: &Path) -> Result<Connected> {
    let endpoint = endpoint(Some(service));
    let targets = settings::targets(&endpoint, Some(file))?;
    println!("Connecting to {} ...", targets.service);
    connect::connect(&endpoint, Some(file)).await
}

/// Makes the choice this wallet's default, for the menu and for commands.
pub(super) fn remember(file: &Path, service: &str) -> Result<()> {
    let path = Settings::path(file);
    let mut saved = Settings::load(&path)?;
    let current = saved.service.as_deref().unwrap_or(settings::NODE);
    if current == service {
        return Ok(());
    }
    saved.service = Some(service.to_owned());
    saved.save(&path)?;
    println!(
        "From now on this wallet connects to {}; Tools, Node or API changes it.",
        settings::service_url(service, net::ports())
    );
    Ok(())
}

fn endpoint(service: Option<&str>) -> Endpoint {
    Endpoint {
        service: service.map(str::to_owned),
        fallback: None,
        identity: None,
        trust_file: None,
        ignore_payloads: false,
        send_when_not_synced: false,
        unattended: false,
    }
}
