use crate::{Endpoint, home, net, store};
use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};
use tenrai_primitives::{
    net::http_origin,
    params::{
        network::{PUBLIC_API_URL, Ports},
        wallet::SEND_SYNC_WAIT,
    },
};
use tenrai_wallet::Wallet;

pub(crate) const NODE: &str = "node";
pub(crate) const PUBLIC: &str = "public";
const NONE: &str = "none";
const MAX_FILE_BYTES: u64 = 16 * 1024;
const MAX_SERVICE_CHARS: usize = 2_048;

/// Per-vault settings. Command-line options take precedence.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Settings {
    #[serde(default)]
    pub(crate) service: Option<String>,
    /// Unset means the public API for commands and the menu, and none for the daemon.
    #[serde(default)]
    pub(crate) fallback: Option<String>,
    /// Payments arrive as always, but their payloads are neither read nor shown.
    #[serde(default)]
    pub(crate) ignore_payloads: bool,
    /// Sends go out while the node is not synchronized, as on a new chain or a lone test node.
    #[serde(default)]
    pub(crate) send_when_not_synced: bool,
    /// The wallet this file opens. A recovery passphrase that derives another one is a typo.
    #[serde(default)]
    pub(crate) fingerprint: Option<String>,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct Targets {
    pub(crate) service: String,
    pub(crate) fallback: Option<String>,
    pub(crate) ignore_payloads: bool,
    /// Maximum sync wait before sending. `None` allows unsynchronized sends.
    pub(crate) sync_wait: Option<Duration>,
}

impl Settings {
    pub(crate) fn path(wallet_file: &Path) -> PathBuf {
        home::beside(wallet_file, ".settings.json")
    }

    pub(crate) fn load(path: &Path) -> Result<Self> {
        let settings =
            store::read::<Self>(path, MAX_FILE_BYTES, "settings file")?.unwrap_or_default();
        for value in settings.service.iter().chain(&settings.fallback) {
            if value.trim().is_empty() || value.len() > MAX_SERVICE_CHARS {
                bail!("{} names an empty or overlong service", path.display());
            }
        }
        Ok(settings)
    }

    pub(crate) fn save(&self, path: &Path) -> Result<()> {
        store::write(path, self)
    }

    fn create_default(path: &Path) {
        if path.exists() {
            return;
        }
        let defaults = Self {
            service: Some(NODE.to_owned()),
            ..Self::default()
        };
        if let Ok(text) = serde_json::to_string_pretty(&defaults) {
            let _ = store::write_new(
                path,
                text.as_bytes(),
                MAX_FILE_BYTES as usize,
                "settings file",
            );
        }
    }

    pub(crate) fn fingerprint_of(wallet_file: &Path) -> Result<Option<String>> {
        Ok(Self::load(&Self::path(wallet_file))?.fingerprint)
    }

    /// Remembers which wallet a file opens and refuses another one from then on: a mistyped
    /// recovery passphrase opens a different, empty wallet without any error.
    pub(crate) fn recognise(wallet_file: &Path, wallet: &Wallet) -> Result<()> {
        let path = Self::path(wallet_file);
        Self::create_default(&path);
        let mut saved = Self::load(&path)?;
        let opened = wallet.fingerprint();
        match saved.fingerprint.as_deref() {
            Some(known) if known == opened => Ok(()),
            Some(known) => bail!(
                "the recovery passphrase does not fit {}: it opens wallet {opened}, and this file was last opened as {known}. Pass the right --passphrase-file. To use the other wallet on purpose, set \"fingerprint\" to null in {}.",
                wallet_file.display(),
                path.display()
            ),
            None => {
                saved.fingerprint = Some(opened);
                saved.save(&path)
            }
        }
    }
}

/// `node` is this machine's node, `public` the public Tenrai API; anything else a host or URL.
pub(crate) fn service_url(value: &str, ports: Ports) -> String {
    match value.trim() {
        NODE => ports.rpc_url(),
        PUBLIC => PUBLIC_API_URL.to_owned(),
        other => http_origin(other, ports.rpc),
    }
}

/// The command line wins over the wallet's settings, and those over this machine's node.
/// Without a named fallback, commands and the menu fall back to the public API, so a wallet
/// works on a machine without a node; the daemon never changes its service by itself.
pub(crate) fn targets(endpoint: &Endpoint, wallet_file: Option<&Path>) -> Result<Targets> {
    let saved = match wallet_file {
        Some(file) => {
            let path = Settings::path(file);
            if file.is_file() {
                Settings::create_default(&path);
            }
            Settings::load(&path)?
        }
        None => Settings::default(),
    };
    let ports = net::ports();
    let service = service_url(
        endpoint
            .service
            .as_deref()
            .or(saved.service.as_deref())
            .unwrap_or(NODE),
        ports,
    );
    let usual = (!endpoint.unattended).then_some(PUBLIC);
    let fallback = endpoint
        .fallback
        .as_deref()
        .or(saved.fallback.as_deref())
        .or(usual)
        .filter(|value| value.trim() != NONE)
        .map(|value| service_url(value, ports))
        .filter(|fallback| *fallback != service);
    Ok(Targets {
        service,
        fallback,
        ignore_payloads: endpoint.ignore_payloads || saved.ignore_payloads,
        sync_wait: if endpoint.send_when_not_synced || saved.send_when_not_synced {
            None
        } else if endpoint.unattended {
            // A waiting call would block the daemon's wallet for other requests.
            Some(Duration::ZERO)
        } else {
            Some(SEND_SYNC_WAIT)
        },
    })
}

#[cfg(test)]
mod tests;
