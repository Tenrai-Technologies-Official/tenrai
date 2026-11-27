use crate::store;
use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};
use tenrai_primitives::params::wallet::{GAP_LIMIT, RESTORE_GAP_LIMIT};
use tenrai_wallet::{Scan, is_unsafe_char};

const FORMAT: u16 = 1;
const MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;
const MAX_LABEL_CHARS: usize = 64;

/// Receive addresses handed out with `new-address`, their labels, and the last scan, per account.
#[derive(Debug)]
pub(crate) struct Book {
    path: PathBuf,
    accounts: BTreeMap<u32, Entry>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    issued: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    scanned: Option<Scanned>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    fresh_addresses: bool,
    labels: BTreeMap<u32, String>,
}

/// The highest index a scan found in use on each branch.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Scanned {
    receive: Option<u32>,
    change: Option<u32>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct File {
    format: u16,
    accounts: BTreeMap<u32, Entry>,
}

impl Book {
    pub(crate) fn path(wallet_file: &Path) -> PathBuf {
        let mut name = wallet_file.as_os_str().to_owned();
        name.push(".addresses.json");
        PathBuf::from(name)
    }

    pub(crate) fn load(path: &Path) -> Result<Self> {
        let accounts = match store::read::<File>(path, MAX_FILE_BYTES, "address book")? {
            None => BTreeMap::new(),
            Some(file)
                if file.format == FORMAT
                    && file
                        .accounts
                        .values()
                        .flat_map(|entry| entry.labels.values())
                        .all(|label| check_label(label).is_ok()) =>
            {
                file.accounts
            }
            Some(_) => bail!(
                "{} is not an address book this wallet can use",
                path.display()
            ),
        };
        Ok(Self {
            path: path.to_owned(),
            accounts,
        })
    }

    pub(crate) fn reload(&mut self) -> Result<()> {
        *self = Self::load(&self.path)?;
        Ok(())
    }

    pub(crate) fn save(&self) -> Result<()> {
        store::write(
            &self.path,
            &File {
                format: FORMAT,
                accounts: self.accounts.clone(),
            },
        )
    }

    pub(crate) fn issued(&self, account: u32) -> Option<u32> {
        self.accounts.get(&account).and_then(|entry| entry.issued)
    }

    /// An account never scanned before, such as right after a restore, gets the deep scan.
    pub(crate) fn scan(&self, account: u32) -> Scan {
        let entry = self.accounts.get(&account);
        let scanned = entry.and_then(|entry| entry.scanned);
        Scan {
            receive: entry
                .and_then(|entry| entry.issued)
                .max(scanned.and_then(|scanned| scanned.receive)),
            change: scanned.and_then(|scanned| scanned.change),
            gap: if scanned.is_some() {
                GAP_LIMIT
            } else {
                RESTORE_GAP_LIMIT
            },
        }
    }

    /// Returns whether the book changed and needs saving.
    pub(crate) fn record_scan(
        &mut self,
        account: u32,
        receive: Option<u32>,
        change: Option<u32>,
    ) -> bool {
        let entry = self.accounts.entry(account).or_default();
        let before = entry.scanned;
        let known = before.unwrap_or_default();
        entry.scanned = Some(Scanned {
            receive: known.receive.max(receive),
            change: known.change.max(change),
        });
        entry.scanned != before
    }

    /// False keeps payments and change on the main address.
    pub(crate) fn fresh_addresses(&self, account: u32) -> bool {
        self.accounts
            .get(&account)
            .is_some_and(|entry| entry.fresh_addresses)
    }

    pub(crate) fn set_fresh_addresses(&mut self, account: u32, fresh: bool) {
        self.accounts.entry(account).or_default().fresh_addresses = fresh;
    }

    pub(crate) fn issue(&mut self, account: u32, index: u32, label: Option<String>) {
        let entry = self.accounts.entry(account).or_default();
        entry.issued = entry.issued.max(Some(index));
        if let Some(label) = label {
            entry.labels.insert(index, label);
        }
    }

    pub(crate) fn label(&self, account: u32, index: u32) -> Option<&str> {
        self.accounts
            .get(&account)
            .and_then(|entry| entry.labels.get(&index))
            .map(String::as_str)
    }

    pub(crate) fn set_label(&mut self, account: u32, index: u32, label: Option<String>) {
        let entry = self.accounts.entry(account).or_default();
        match label {
            Some(label) => entry.labels.insert(index, label),
            None => entry.labels.remove(&index),
        };
    }
}

pub(crate) fn check_label(label: &str) -> Result<()> {
    if label.trim().is_empty()
        || label.chars().count() > MAX_LABEL_CHARS
        || label.chars().any(|c| c.is_control() || is_unsafe_char(c))
    {
        bail!("a label is 1 to {MAX_LABEL_CHARS} printable characters");
    }
    Ok(())
}

#[cfg(test)]
mod tests;
