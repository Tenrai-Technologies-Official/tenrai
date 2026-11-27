use crate::store;
use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, path::PathBuf};

const MAX_STORE_BYTES: u64 = 256 * 1024;
const MAX_ENTRIES: usize = 256;
const STORE_FORMAT: u16 = 1;
const IDENTITY_HEX_CHARS: usize = 64;

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct TrustStore {
    format: u16,
    nodes: BTreeMap<String, String>,
}

impl Default for TrustStore {
    fn default() -> Self {
        Self {
            format: STORE_FORMAT,
            nodes: BTreeMap::new(),
        }
    }
}

impl TrustStore {
    pub(crate) fn path(wallet_file: &std::path::Path) -> PathBuf {
        let mut name = wallet_file.as_os_str().to_owned();
        name.push(".nodes.json");
        PathBuf::from(name)
    }

    pub(crate) fn load(path: &std::path::Path) -> Result<Self> {
        let Some(store) = store::read::<Self>(path, MAX_STORE_BYTES, "trust store")? else {
            return Ok(Self::default());
        };
        if store.format != STORE_FORMAT || store.nodes.len() > MAX_ENTRIES {
            bail!("{} uses an unsupported trust store format", path.display());
        }
        for (url, identity) in &store.nodes {
            if url.is_empty() || !is_identity(identity) {
                bail!("{} contains an invalid node entry", path.display());
            }
        }
        Ok(store)
    }

    pub(crate) fn get(&self, url: &str) -> Option<&str> {
        self.nodes.get(url).map(String::as_str)
    }

    pub(crate) fn remember(&mut self, url: &str, identity: &str) -> Result<bool> {
        if !is_identity(identity) {
            bail!("node identity must be 64 lower-case hexadecimal characters");
        }
        match self.nodes.get(url) {
            Some(existing) if existing == identity => Ok(false),
            Some(_) => bail!(
                "node identity for {url} changed; refusing to replace a trusted identity \
                 automatically"
            ),
            None => {
                if self.nodes.len() >= MAX_ENTRIES {
                    bail!("the node trust store is full");
                }
                self.nodes.insert(url.to_owned(), identity.to_owned());
                Ok(true)
            }
        }
    }

    pub(crate) fn save(&self, path: &std::path::Path) -> Result<()> {
        store::write(path, self)
    }
}

fn is_identity(value: &str) -> bool {
    value.len() == IDENTITY_HEX_CHARS
        && value
            .chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
}

#[cfg(test)]
mod tests;
